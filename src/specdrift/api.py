"""FastAPI Control Plane and MCP Server for SpecDrift Sentinel."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from specdrift.drift_engine import SpecDriftEngine
from specdrift.patch_compiler import VerifiedPatchCompiler
from specdrift.storage import SentinelVault


class ScanRequest(BaseModel):
    code: str
    filename: str = "app.py"
    openapi_doc: str | dict[str, Any] | None = None
    llms_txt: str | None = None
    mcp_tools: str | dict[str, Any] | None = None
    include_sarif: bool = False


class FixPrRequest(BaseModel):
    code: str
    filename: str = "app.py"
    openapi_doc: str | dict[str, Any] | None = None
    llms_txt: str | None = None
    mcp_tools: str | dict[str, Any] | None = None
    max_strikes: int = 3


class LicenseVerifyRequest(BaseModel):
    license_key: str


class McpRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: int | str | None = 1
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


def _verify_mor_signature(
    raw_body: bytes,
    webhook_secret: str,
    x_mor_signature: str | None,
    paddle_signature: str | None,
) -> None:
    if paddle_signature:
        parts = dict(item.split("=", 1) for item in paddle_signature.split(";") if "=" in item)
        ts = parts.get("ts", "")
        h1 = parts.get("h1", "")
        signed_payload = f"{ts}:".encode() + raw_body
        expected_h1 = hmac.new(webhook_secret.encode(), signed_payload, hashlib.sha256).hexdigest()
        if h1 and hmac.compare_digest(expected_h1, h1):
            return
        raise HTTPException(status_code=403, detail="Invalid Paddle-Signature HMAC-SHA256")

    if not x_mor_signature:
        raise HTTPException(status_code=401, detail="Missing X-MoR-Signature or Paddle-Signature header")

    expected_sig = hmac.new(webhook_secret.encode(), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, x_mor_signature):
        raise HTTPException(status_code=403, detail="Invalid HMAC-SHA256 webhook signature")


def _dispatch_mcp_tools_list(req_id: int | str | None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "tools": [
                {
                    "name": "specdrift_scan",
                    "description": "Detect AST-to-OpenAPI, llms.txt, and MCP tool schema drift.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "code": {"type": "string"},
                            "filename": {"type": "string"},
                            "openapi_doc": {"type": ["string", "object"]},
                        },
                        "required": ["code"],
                    },
                },
                {
                    "name": "specdrift_compile_patch",
                    "description": "Compile and 3-strike exit-0 verify OpenAPI, llms.txt, and MCP manifests.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"code": {"type": "string"}, "filename": {"type": "string"}},
                        "required": ["code"],
                    },
                },
            ]
        },
    }


class _ControlPlaneService:
    """Encapsulates Control Plane handlers to keep FastAPI factory complexity minimal."""

    def __init__(
        self,
        vault: SentinelVault,
        webhook_secret: str,
        signing_secret: str,
        enforced: bool,
    ) -> None:
        self.vault = vault
        self.webhook_secret = webhook_secret
        self.signing_secret = signing_secret
        self.enforced = enforced
        self.engine = SpecDriftEngine()
        self.compiler = VerifiedPatchCompiler(engine=self.engine)

    def verify_pro_license(self, license_token: str | None) -> None:
        if not self.enforced:
            return
        if not license_token or not self.vault.verify_license_token(
            license_token, signing_secret=self.signing_secret
        ):
            raise HTTPException(
                status_code=402,
                detail=(
                    "Commercial license required (>=200 employees, SARIF gating, or Fix-PR compiler). "
                    "Pass a valid X-SpecDrift-License key provisioned via MoR checkout."
                ),
            )

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "specdrift",
            "version": "1.0.2",
            "licensing_mode": "commercial_enforced" if self.enforced else "community_seed_under_200",
            "worm_chain_valid": self.vault.verify_worm_chain(),
        }

    def scan_drift(self, req: ScanRequest, license_key: str | None) -> dict[str, Any]:
        if req.include_sarif:
            self.verify_pro_license(license_key)
        report = self.engine.scan(
            code=req.code,
            filename=req.filename,
            openapi_doc=req.openapi_doc,
            llms_txt=req.llms_txt,
            mcp_tools=req.mcp_tools,
        )
        self.vault.record_scan(report)
        out = report.to_dict()
        if req.include_sarif:
            out["sarif"] = report.to_sarif()
        return out

    def fix_pr(self, req: FixPrRequest, license_key: str | None) -> dict[str, Any]:
        self.verify_pro_license(license_key)
        report = self.engine.scan(
            code=req.code,
            filename=req.filename,
            openapi_doc=req.openapi_doc,
            llms_txt=req.llms_txt,
            mcp_tools=req.mcp_tools,
        )
        result = self.compiler.compile_and_verify(
            code=req.code,
            filename=req.filename,
            openapi_doc=req.openapi_doc,
            llms_txt=req.llms_txt,
            mcp_tools=req.mcp_tools,
            max_strikes=req.max_strikes,
        )
        self.vault.record_scan(report, verdict=result.verdict)
        return result.to_dict()

    def telemetry_summary(self, license_key: str | None) -> dict[str, Any]:
        self.verify_pro_license(license_key)
        return self.vault.get_summary().to_dict()

    def verify_license(self, req: LicenseVerifyRequest) -> dict[str, bool]:
        return {"valid": self.vault.verify_license_token(req.license_key, signing_secret=self.signing_secret)}

    def handle_mor_webhook(
        self,
        raw_body: bytes,
        x_mor_signature: str | None,
        paddle_signature: str | None,
    ) -> dict[str, Any]:
        _verify_mor_signature(
            raw_body=raw_body,
            webhook_secret=self.webhook_secret,
            x_mor_signature=x_mor_signature,
            paddle_signature=paddle_signature,
        )
        payload = json.loads(raw_body.decode())
        return self.vault.record_webhook_event(
            event_id=str(payload["event_id"]),
            customer_email=str(payload.get("customer_email", "unknown@example.com")),
            plan_tier=str(payload.get("plan_tier", "pro-59")),
            amount_cents=int(payload.get("amount_cents", 5900)),
            event_type=str(payload.get("event_type", "subscription.activated")),
            target_token=payload.get("api_token"),
        )

    def handle_mcp(self, req: McpRequest, license_key: str | None) -> dict[str, Any]:
        if req.method == "tools/list":
            return _dispatch_mcp_tools_list(req.id)
        if req.method == "tools/call":
            self.verify_pro_license(license_key)
            return self._call_mcp_tool(req.id, req.params)
        return {"jsonrpc": "2.0", "id": req.id, "error": {"code": -32601, "message": "Method not found"}}

    def _call_mcp_tool(self, req_id: int | str | None, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        args = params.get("arguments", {})
        if name == "specdrift_scan":
            rep = self.engine.scan(
                code=str(args.get("code", "")),
                filename=str(args.get("filename", "app.py")),
                openapi_doc=args.get("openapi_doc"),
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": rep.to_dict()}
        if name == "specdrift_compile_patch":
            patch = self.compiler.compile_and_verify(
                code=str(args.get("code", "")),
                filename=str(args.get("filename", "app.py")),
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": patch.to_dict()}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Unknown tool"}}


def create_app(
    db_path: Path | None = None,
    webhook_secret: str | None = None,
    signing_secret: str | None = None,
    require_license_for_pro: bool | None = None,
) -> FastAPI:
    """Create the FastAPI Control Plane application instance."""
    resolved_db = db_path or (Path(tempfile.gettempdir()) / "specdrift.db")
    resolved_webhook_secret = (
        webhook_secret or os.environ.get("SPECDRIFT_WEBHOOK_SECRET") or secrets.token_hex(16)
    )
    resolved_signing_secret = (
        signing_secret or os.environ.get("SPECDRIFT_SIGNING_SECRET") or secrets.token_hex(16)
    )
    enforced = (
        require_license_for_pro
        if require_license_for_pro is not None
        else (os.environ.get("SPECDRIFT_ENFORCE_LICENSE", "0") == "1")
    )

    svc = _ControlPlaneService(
        vault=SentinelVault(resolved_db),
        webhook_secret=resolved_webhook_secret,
        signing_secret=resolved_signing_secret,
        enforced=enforced,
    )
    application = FastAPI(
        title="SpecDrift Sentinel API & MCP Control Plane",
        version="1.0.2",
        description="Deterministic AST-to-OpenAPI, llms.txt, and MCP drift detector with 3-strike patch compiler.",
    )

    @application.get("/health")
    def health() -> dict[str, Any]:
        return svc.health()

    @application.post("/v1/drift/scan")
    def scan_drift(req: ScanRequest, x_specdrift_license: str | None = Header(default=None)) -> dict[str, Any]:
        return svc.scan_drift(req, x_specdrift_license)

    @application.post("/v1/drift/fix-pr")
    def fix_pr(req: FixPrRequest, x_specdrift_license: str | None = Header(default=None)) -> dict[str, Any]:
        return svc.fix_pr(req, x_specdrift_license)

    @application.get("/v1/telemetry/summary")
    def telemetry_summary(x_specdrift_license: str | None = Header(default=None)) -> dict[str, Any]:
        return svc.telemetry_summary(x_specdrift_license)

    @application.post("/v1/license/verify")
    def verify_license(req: LicenseVerifyRequest) -> dict[str, bool]:
        return svc.verify_license(req)

    @application.post("/v1/webhooks/mor")
    async def mor_webhook(
        request: Request,
        x_mor_signature: str | None = Header(default=None),
        paddle_signature: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return svc.handle_mor_webhook(await request.body(), x_mor_signature, paddle_signature)

    @application.post("/mcp")
    def mcp_endpoint(req: McpRequest, x_specdrift_license: str | None = Header(default=None)) -> dict[str, Any]:
        return svc.handle_mcp(req, x_specdrift_license)

    return application
