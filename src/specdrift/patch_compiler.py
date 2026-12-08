"""3-Strike Exit-0 Verified Patch Compiler for OpenAPI, llms.txt, and MCP manifests."""

from __future__ import annotations

import json
from typing import Any

from specdrift.drift_engine import SpecDriftEngine
from specdrift.extractor import SpecAndCodeExtractor
from specdrift.models import (
    DriftKind,
    McpToolSignature,
    PatchVerdict,
    RouteSignature,
    VerifiedPatchResult,
)

_BLOCKING_KINDS = frozenset({DriftKind.SYNTAX_WARNING, DriftKind.HIDDEN_UNICODE})


def _extract_openapi_info(openapi_doc: str | dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
    default_version = "3.1.0"
    default_info: dict[str, Any] = {"title": "API Service", "version": "1.0.0"}
    if openapi_doc is None:
        return default_version, default_info
    parsed: Any = openapi_doc
    if isinstance(openapi_doc, str):
        try:
            parsed = json.loads(openapi_doc)
        except json.JSONDecodeError:
            return default_version, default_info
    if not isinstance(parsed, dict):
        return default_version, default_info
    version = str(parsed.get("openapi", default_version))
    info = parsed.get("info")
    if isinstance(info, dict):
        return version, dict(info)
    return version, default_info


def _build_openapi_json(
    routes: list[RouteSignature],
    openapi_version: str,
    info: dict[str, Any],
) -> str:
    paths: dict[str, dict[str, Any]] = {}
    for route in sorted(routes, key=lambda r: (r.path, r.method)):
        params = [
            {"name": p, "in": "path", "required": True, "schema": {"type": "string"}}
            for p in route.path_params
        ] + [
            {"name": q, "in": "query", "required": False, "schema": {"type": "string"}}
            for q in route.query_params
        ]
        op: dict[str, Any] = {
            "operationId": route.handler_name or f"{route.method.lower()}_{route.normalized_path.strip('/')}",
            "responses": {"200": {"description": "Successful response"}},
        }
        if params:
            op["parameters"] = params
        paths.setdefault(route.path, {})[route.method.lower()] = op

    doc = {"openapi": openapi_version, "info": info, "paths": paths}
    return json.dumps(doc, indent=2, sort_keys=False)


def _build_llms_txt(routes: list[RouteSignature], title: str) -> str:
    lines = [f"# {title}", "", "## Endpoints"]
    for route in sorted(routes, key=lambda r: (r.path, r.method)):
        lines.append(f"- {route.method} {route.path}")
    return "\n".join(lines) + "\n"


def _build_mcp_tools_json(tools: list[McpToolSignature]) -> str:
    items = [
        {
            "name": tool.name,
            "description": tool.description or f"MCP tool {tool.name}",
            "inputSchema": {
                "type": "object",
                "properties": {prop: {"type": "string"} for prop in tool.properties},
                "required": list(tool.required_params),
            },
        }
        for tool in sorted(tools, key=lambda t: t.name)
    ]
    return json.dumps({"tools": items}, indent=2)


def _validate_openapi_invariants(openapi_json: str) -> bool:
    try:
        doc = json.loads(openapi_json)
    except json.JSONDecodeError:
        return False
    return (
        isinstance(doc, dict)
        and isinstance(doc.get("openapi"), str)
        and isinstance(doc.get("info"), dict)
        and isinstance(doc.get("paths"), dict)
    )


class VerifiedPatchCompiler:
    """Compiles updated specs from AST ground truth and verifies zero drift in a 3-strike sandbox."""

    def __init__(
        self,
        extractor: SpecAndCodeExtractor | None = None,
        engine: SpecDriftEngine | None = None,
    ) -> None:
        self.extractor = extractor or SpecAndCodeExtractor()
        self.engine = engine or SpecDriftEngine(extractor=self.extractor)

    def compile_and_verify(
        self,
        code: str,
        filename: str = "app.py",
        openapi_doc: str | dict[str, Any] | None = None,
        llms_txt: str | None = None,
        mcp_tools: str | dict[str, Any] | None = None,
        max_strikes: int = 3,
    ) -> VerifiedPatchResult:
        """Compile OpenAPI, llms.txt, and MCP JSON from AST and verify 0 residual drift."""
        routes, tools, code_findings = self.extractor.extract_code(code, filename=filename)
        blocking = [f for f in code_findings if f.kind in _BLOCKING_KINDS]
        if blocking:
            return self._abstain(0, blocking[0].message)

        if max_strikes <= 0:
            return self._abstain(0, "Verification budget exhausted (max_strikes <= 0).")

        if self._is_already_clean(code, filename, openapi_doc, llms_txt, mcp_tools):
            version, info = _extract_openapi_info(openapi_doc)
            return VerifiedPatchResult(
                verdict=PatchVerdict.NO_DRIFT_CLEAN,
                confidence=1.0,
                attempts_used=1,
                openapi_json=_build_openapi_json(routes, version, info),
                llms_txt=_build_llms_txt(routes, str(info.get("title", "API Service"))),
                mcp_tools_json=_build_mcp_tools_json(tools),
                residual_drift_count=0,
                reason="All provided specifications match AST ground truth with zero drift.",
            )

        return self._run_strike_loop(code, filename, routes, tools, openapi_doc, max_strikes)

    def _is_already_clean(
        self,
        code: str,
        filename: str,
        openapi_doc: str | dict[str, Any] | None,
        llms_txt: str | None,
        mcp_tools: str | dict[str, Any] | None,
    ) -> bool:
        if openapi_doc is None and llms_txt is None and mcp_tools is None:
            return False
        report = self.engine.scan(
            code=code,
            filename=filename,
            openapi_doc=openapi_doc,
            llms_txt=llms_txt,
            mcp_tools=mcp_tools,
        )
        return len(report.findings) == 0

    def _run_strike_loop(
        self,
        code: str,
        filename: str,
        routes: list[RouteSignature],
        tools: list[McpToolSignature],
        openapi_doc: str | dict[str, Any] | None,
        max_strikes: int,
    ) -> VerifiedPatchResult:
        version, info = _extract_openapi_info(openapi_doc)
        title = str(info.get("title", "API Service"))

        for attempt in range(1, max_strikes + 1):
            compiled_openapi = _build_openapi_json(routes, version, info)
            compiled_llms = _build_llms_txt(routes, title)
            compiled_mcp = _build_mcp_tools_json(tools)

            if not _validate_openapi_invariants(compiled_openapi):
                continue

            re_scan = self.engine.scan(
                code=code,
                filename=filename,
                openapi_doc=compiled_openapi,
                llms_txt=compiled_llms,
                mcp_tools=compiled_mcp,
            )
            if len(re_scan.findings) == 0:
                return VerifiedPatchResult(
                    verdict=PatchVerdict.VERIFIED_EXIT_0_READY,
                    confidence=0.98,
                    attempts_used=attempt,
                    openapi_json=compiled_openapi,
                    llms_txt=compiled_llms,
                    mcp_tools_json=compiled_mcp,
                    residual_drift_count=0,
                    reason="Compiled specs passed JSON schema invariants and 0-drift re-scan.",
                )

        return self._abstain(max_strikes, "3-strike verification sandbox failed to reach 0 residual drift.")

    @staticmethod
    def _abstain(attempts_used: int, reason: str) -> VerifiedPatchResult:
        return VerifiedPatchResult(
            verdict=PatchVerdict.ABSTAINED_VALIDATION_FAILED,
            confidence=0.0,
            attempts_used=attempts_used,
            openapi_json="",
            llms_txt="",
            mcp_tools_json="",
            residual_drift_count=1,
            reason=reason,
        )
