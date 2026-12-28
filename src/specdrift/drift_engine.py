"""Deterministic SpecDriftEngine comparing code AST against OpenAPI, llms.txt, and MCP specs."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from specdrift.extractor import SpecAndCodeExtractor
from specdrift.models import (
    DriftFinding,
    DriftKind,
    DriftReport,
    McpToolSignature,
    RouteSignature,
    Severity,
)

_SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 18.0,
    Severity.MEDIUM: 10.0,
    Severity.LOW: 4.0,
}


def _route_key(route: RouteSignature) -> tuple[str, str]:
    return (route.method, route.normalized_path)


def _compare_openapi_routes(
    code_routes: list[RouteSignature],
    spec_routes: list[RouteSignature],
) -> list[DriftFinding]:
    findings: list[DriftFinding] = []
    code_map = {_route_key(r): r for r in code_routes}
    spec_map = {_route_key(r): r for r in spec_routes}

    for key, route in code_map.items():
        if key not in spec_map:
            findings.append(
                DriftFinding(
                    kind=DriftKind.UNDOCUMENTED_ROUTE,
                    severity=Severity.HIGH,
                    message=f"Undocumented route in code: {route.method} {route.path}",
                    method=route.method,
                    path=route.path,
                    line_number=route.line_number,
                    remediation=f"Add {route.method} {route.path} to OpenAPI paths.",
                )
            )
            continue
        spec_route = spec_map[key]
        if set(route.query_params) != set(spec_route.query_params):
            findings.append(
                DriftFinding(
                    kind=DriftKind.PARAMETER_DRIFT,
                    severity=Severity.MEDIUM,
                    message=(
                        f"Query parameter drift on {route.method} {route.path}: "
                        f"code={list(route.query_params)} vs spec={list(spec_route.query_params)}"
                    ),
                    method=route.method,
                    path=route.path,
                    line_number=route.line_number,
                    remediation="Synchronize OpenAPI query parameters with handler signature.",
                )
            )

    for key, spec_route in spec_map.items():
        if key not in code_map:
            findings.append(
                DriftFinding(
                    kind=DriftKind.GHOST_SPEC_ROUTE,
                    severity=Severity.HIGH,
                    message=f"Ghost route in OpenAPI spec not found in code: {spec_route.method} {spec_route.path}",
                    method=spec_route.method,
                    path=spec_route.path,
                    remediation=f"Remove stale {spec_route.method} {spec_route.path} from OpenAPI spec.",
                )
            )
    return findings


def _compare_llms_txt(
    code_routes: list[RouteSignature],
    llms_routes: list[RouteSignature],
) -> list[DriftFinding]:
    llms_keys = {_route_key(r) for r in llms_routes}
    findings: list[DriftFinding] = []
    for route in code_routes:
        if _route_key(route) not in llms_keys:
            findings.append(
                DriftFinding(
                    kind=DriftKind.MISSING_IN_LLMS_TXT,
                    severity=Severity.MEDIUM,
                    message=f"Route missing from llms.txt: {route.method} {route.path}",
                    method=route.method,
                    path=route.path,
                    line_number=route.line_number,
                    remediation=f"Document '- {route.method} {route.path}' in llms.txt.",
                )
            )
    return findings


def _compare_mcp_tools(
    code_tools: list[McpToolSignature],
    spec_tools: list[McpToolSignature],
) -> list[DriftFinding]:
    findings: list[DriftFinding] = []
    code_map = {t.name: t for t in code_tools}
    spec_map = {t.name: t for t in spec_tools}

    for name, tool in code_map.items():
        if name not in spec_map:
            findings.append(
                DriftFinding(
                    kind=DriftKind.MCP_TOOL_SCHEMA_DRIFT,
                    severity=Severity.HIGH,
                    message=f"MCP tool '{name}' missing from tools/list manifest.",
                    path=name,
                    line_number=tool.line_number,
                    remediation=f"Add MCP tool '{name}' to tools/list JSON.",
                )
            )
            continue
        spec_tool = spec_map[name]
        if set(tool.properties) != set(spec_tool.properties) or set(tool.required_params) != set(
            spec_tool.required_params
        ):
            findings.append(
                DriftFinding(
                    kind=DriftKind.MCP_TOOL_SCHEMA_DRIFT,
                    severity=Severity.HIGH,
                    message=(
                        f"MCP tool '{name}' schema drift: "
                        f"code props={list(tool.properties)} vs spec props={list(spec_tool.properties)}"
                    ),
                    path=name,
                    line_number=tool.line_number,
                    remediation=f"Update inputSchema for MCP tool '{name}'.",
                )
            )

    for name in spec_map:
        if name not in code_map:
            findings.append(
                DriftFinding(
                    kind=DriftKind.MCP_TOOL_SCHEMA_DRIFT,
                    severity=Severity.MEDIUM,
                    message=f"Ghost MCP tool '{name}' in tools/list manifest not found in code.",
                    path=name,
                    remediation=f"Remove stale MCP tool '{name}' from manifest.",
                )
            )
    return findings


def _compute_drift_score(findings: list[DriftFinding]) -> float:
    raw = sum(_SEVERITY_WEIGHTS[f.severity] for f in findings)
    return round(min(100.0, raw), 2)


def _compute_digest(findings: list[DriftFinding], filename: str) -> str:
    payload = json.dumps(
        {"filename": filename, "findings": [f.to_dict() for f in findings]},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


class SpecDriftEngine:
    """Deterministic engine comparing code AST against OpenAPI, llms.txt, and MCP manifests."""

    def __init__(self, extractor: SpecAndCodeExtractor | None = None) -> None:
        self.extractor = extractor or SpecAndCodeExtractor()

    def scan(
        self,
        code: str,
        filename: str = "app.py",
        openapi_doc: str | dict[str, Any] | None = None,
        llms_txt: str | None = None,
        mcp_tools: str | dict[str, Any] | None = None,
    ) -> DriftReport:
        """Scan source code against optional OpenAPI, llms.txt, and MCP tool manifests."""
        code_routes, code_tools, findings = self.extractor.extract_code(code, filename=filename)

        spec_routes: list[RouteSignature] = []
        if openapi_doc is not None:
            spec_routes, spec_findings = self.extractor.extract_openapi(openapi_doc)
            findings.extend(spec_findings)
            findings.extend(_compare_openapi_routes(code_routes, spec_routes))

        llms_routes: list[RouteSignature] = []
        if llms_txt is not None:
            llms_routes = self.extractor.extract_llms_txt(llms_txt)
            findings.extend(_compare_llms_txt(code_routes, llms_routes))

        spec_tools: list[McpToolSignature] = []
        if mcp_tools is not None:
            spec_tools, mcp_findings = self.extractor.extract_mcp_tools(mcp_tools)
            findings.extend(mcp_findings)
            findings.extend(_compare_mcp_tools(code_tools, spec_tools))

        return DriftReport(
            findings=tuple(findings),
            code_routes_count=len(code_routes),
            spec_routes_count=len(spec_routes),
            llms_routes_count=len(llms_routes),
            code_tools_count=len(code_tools),
            spec_tools_count=len(spec_tools),
            drift_score=_compute_drift_score(findings),
            digest_sha256=_compute_digest(findings, filename),
            filename=filename,
        )
