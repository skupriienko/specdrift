"""Unit tests for SpecAndCodeExtractor and SpecDriftEngine."""

from __future__ import annotations

import json

from specdrift.drift_engine import SpecDriftEngine
from specdrift.extractor import SpecAndCodeExtractor, normalize_route_path
from specdrift.models import DriftKind, Severity

SAMPLE_FASTAPI_CODE = '''
from fastapi import APIRouter, FastAPI

app = FastAPI()
router = APIRouter(prefix="/v1")

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

@router.get("/items/{item_id}")
def get_item(item_id: str, expand: bool = False) -> dict[str, str]:
    return {"id": item_id}

@router.post("/items")
def create_item(name: str) -> dict[str, str]:
    return {"name": name}

@mcp.tool()
def search_catalog(query: str, limit: int = 10) -> list[str]:
    """Search catalog entries."""
    return []
'''


def test_normalize_route_path_unifies_param_syntaxes() -> None:
    assert normalize_route_path("/items/{item_id}/") == "/items/{}"
    assert normalize_route_path("/items/{id}") == "/items/{}"
    assert normalize_route_path("/items/:id") == "/items/{}"
    assert normalize_route_path("/items/<int:item_id>") == "/items/{}"
    assert normalize_route_path("/") == "/"


def test_extract_python_routes_and_mcp_tools() -> None:
    extractor = SpecAndCodeExtractor()
    routes, tools, findings = extractor.extract_code(SAMPLE_FASTAPI_CODE, filename="app.py")
    assert not findings
    route_pairs = {(r.method, r.normalized_path) for r in routes}
    assert ("GET", "/health") in route_pairs
    assert ("GET", "/v1/items/{}") in route_pairs
    assert ("POST", "/v1/items") in route_pairs
    assert len(tools) == 1
    assert tools[0].name == "search_catalog"
    assert tools[0].required_params == ("query",)
    assert tools[0].properties == ("query", "limit")


def test_extract_ts_express_and_go_routes() -> None:
    ts_code = """
    app.get("/api/users/:id", getUser);
    router.post('/api/users', createUser);
    """
    go_code = """
    r.GET("/api/orders/:orderId", getOrder)
    mux.HandleFunc("/healthz", healthHandler)
    """
    extractor = SpecAndCodeExtractor()
    ts_routes, _, ts_findings = extractor.extract_code(ts_code, filename="routes.ts")
    go_routes, _, go_findings = extractor.extract_code(go_code, filename="main.go")
    assert not ts_findings
    assert not go_findings
    assert {r.normalized_path for r in ts_routes} == {"/api/users/{}", "/api/users"}
    assert {r.normalized_path for r in go_routes} == {"/api/orders/{}", "/healthz"}


def test_drift_engine_detects_undocumented_and_ghost_routes() -> None:
    openapi_doc = {
        "openapi": "3.1.0",
        "info": {"title": "Demo", "version": "1.0.0"},
        "paths": {
            "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/legacy/removed": {"delete": {"responses": {"204": {"description": "gone"}}}},
        },
    }
    engine = SpecDriftEngine()
    report = engine.scan(code=SAMPLE_FASTAPI_CODE, filename="app.py", openapi_doc=openapi_doc)
    kinds = {f.kind for f in report.findings}
    assert DriftKind.UNDOCUMENTED_ROUTE in kinds
    assert DriftKind.GHOST_SPEC_ROUTE in kinds
    assert report.drift_score > 0.0
    assert len(report.digest_sha256) == 64


def test_drift_engine_normalizes_param_names_without_false_positive() -> None:
    code = """
from fastapi import FastAPI
app = FastAPI()

@app.get("/items/{item_id}")
def read_item(item_id: str) -> dict[str, str]:
    return {"id": item_id}
"""
    openapi_doc = {
        "openapi": "3.1.0",
        "info": {"title": "Demo", "version": "1.0.0"},
        "paths": {
            "/items/{id}": {
                "get": {
                    "parameters": [{"name": "id", "in": "path", "required": True}],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    engine = SpecDriftEngine()
    report = engine.scan(code=code, filename="app.py", openapi_doc=openapi_doc)
    assert report.findings == ()
    assert report.drift_score == 0.0


def test_drift_engine_detects_parameter_drift_and_llms_txt_missing() -> None:
    code = """
from fastapi import FastAPI
app = FastAPI()

@app.get("/search")
def search(query: str, region: str = "us") -> dict[str, str]:
    return {"q": query}
"""
    openapi_doc = {
        "openapi": "3.1.0",
        "info": {"title": "Search", "version": "1.0.0"},
        "paths": {
            "/search": {
                "get": {
                    "parameters": [{"name": "q", "in": "query", "required": True}],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    llms_txt = "# Search API\n- GET /other-route\n"
    engine = SpecDriftEngine()
    report = engine.scan(code=code, filename="app.py", openapi_doc=openapi_doc, llms_txt=llms_txt)
    kinds = {f.kind for f in report.findings}
    assert DriftKind.PARAMETER_DRIFT in kinds
    assert DriftKind.MISSING_IN_LLMS_TXT in kinds


def test_drift_engine_detects_mcp_tool_schema_drift() -> None:
    mcp_tools = json.dumps(
        {
            "tools": [
                {
                    "name": "search_catalog",
                    "description": "Search catalog",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"q": {"type": "string"}},
                        "required": ["q"],
                    },
                }
            ]
        }
    )
    engine = SpecDriftEngine()
    report = engine.scan(code=SAMPLE_FASTAPI_CODE, filename="app.py", mcp_tools=mcp_tools)
    assert any(f.kind == DriftKind.MCP_TOOL_SCHEMA_DRIFT for f in report.findings)


def test_drift_report_sarif_export_structure() -> None:
    openapi_doc = {"openapi": "3.1.0", "info": {"title": "Demo", "version": "1.0.0"}, "paths": {}}
    report = SpecDriftEngine().scan(code=SAMPLE_FASTAPI_CODE, filename="app.py", openapi_doc=openapi_doc)
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    runs = sarif["runs"]
    assert len(runs) == 1
    assert runs[0]["tool"]["driver"]["name"] == "specdrift"
    assert len(runs[0]["results"]) == len(report.findings)
    assert any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in report.findings)
