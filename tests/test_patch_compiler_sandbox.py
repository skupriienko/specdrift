"""Tests for the 3-strike exit-0 VerifiedPatchCompiler sandbox."""

from __future__ import annotations

import json

from specdrift.drift_engine import SpecDriftEngine
from specdrift.models import PatchVerdict
from specdrift.patch_compiler import VerifiedPatchCompiler

DRIFTED_API = '''
from fastapi import FastAPI

app = FastAPI()

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

@app.post("/v1/orders/{order_id}")
def update_order(order_id: str, dry_run: bool = False) -> dict[str, str]:
    return {"order_id": order_id}

@mcp.tool()
def cancel_order(order_id: str, reason: str = "requested") -> dict[str, str]:
    """Cancel an active order."""
    return {"status": "canceled"}
'''


def test_patch_compiler_achieves_zero_residual_drift_and_verifies_exit_0() -> None:
    stale_openapi = {
        "openapi": "3.1.0",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "paths": {"/legacy/v0": {"get": {"responses": {"200": {"description": "old"}}}}},
    }
    stale_llms = "# Orders API\n- GET /legacy/v0\n"
    stale_mcp = {"tools": [{"name": "old_tool", "inputSchema": {"type": "object", "properties": {}, "required": []}}]}

    compiler = VerifiedPatchCompiler()
    result = compiler.compile_and_verify(
        code=DRIFTED_API,
        filename="orders.py",
        openapi_doc=stale_openapi,
        llms_txt=stale_llms,
        mcp_tools=stale_mcp,
    )
    assert result.verdict == PatchVerdict.VERIFIED_EXIT_0_READY
    assert result.confidence >= 0.85
    assert result.residual_drift_count == 0
    assert 1 <= result.attempts_used <= 3

    compiled_openapi = json.loads(result.openapi_json)
    assert compiled_openapi["openapi"] == "3.1.0"
    assert "/health" in compiled_openapi["paths"]
    assert "/v1/orders/{order_id}" in compiled_openapi["paths"]
    assert "/legacy/v0" not in compiled_openapi["paths"]

    re_scan = SpecDriftEngine().scan(
        code=DRIFTED_API,
        filename="orders.py",
        openapi_doc=result.openapi_json,
        llms_txt=result.llms_txt,
        mcp_tools=result.mcp_tools_json,
    )
    assert len(re_scan.findings) == 0
    assert re_scan.drift_score == 0.0


def test_patch_compiler_returns_no_drift_clean_when_already_synced() -> None:
    code = """
from fastapi import FastAPI
app = FastAPI()

@app.get("/ping")
def ping() -> dict[str, str]:
    return {"ok": "true"}
"""
    compiler = VerifiedPatchCompiler()
    first = compiler.compile_and_verify(code=code, filename="app.py")
    second = compiler.compile_and_verify(
        code=code,
        filename="app.py",
        openapi_doc=first.openapi_json,
        llms_txt=first.llms_txt,
        mcp_tools=first.mcp_tools_json,
    )
    assert second.verdict == PatchVerdict.NO_DRIFT_CLEAN
    assert second.residual_drift_count == 0


def test_patch_compiler_abstains_on_syntax_error() -> None:
    broken_code = "def broken(:\n    pass\n"
    result = VerifiedPatchCompiler().compile_and_verify(code=broken_code, filename="broken.py")
    assert result.verdict == PatchVerdict.ABSTAINED_VALIDATION_FAILED
    assert result.confidence < 0.85
    assert "syntax" in result.reason.lower()


def test_patch_compiler_abstains_on_hidden_unicode() -> None:
    poisoned_code = (
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/ok')\n"
        "def ok() -> dict[str, str]:\n"
        "    return {'v': '\u202ehidden'}\n"
    )
    result = VerifiedPatchCompiler().compile_and_verify(code=poisoned_code, filename="poison.py")
    assert result.verdict == PatchVerdict.ABSTAINED_VALIDATION_FAILED


def test_patch_compiler_abstains_when_max_strikes_exhausted() -> None:
    result = VerifiedPatchCompiler().compile_and_verify(code=DRIFTED_API, filename="orders.py", max_strikes=0)
    assert result.verdict == PatchVerdict.ABSTAINED_VALIDATION_FAILED
    assert result.attempts_used == 0


def test_patch_compiler_preserves_existing_openapi_metadata() -> None:
    existing = {
        "openapi": "3.0.3",
        "info": {"title": "Custom Service", "version": "2.4.1"},
        "paths": {},
    }
    result = VerifiedPatchCompiler().compile_and_verify(code=DRIFTED_API, filename="orders.py", openapi_doc=existing)
    compiled = json.loads(result.openapi_json)
    assert compiled["info"]["title"] == "Custom Service"
    assert compiled["info"]["version"] == "2.4.1"
