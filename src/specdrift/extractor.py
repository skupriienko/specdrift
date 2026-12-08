"""Deterministic polyglot code, OpenAPI 3.x, llms.txt, and MCP tool schema extractor."""

from __future__ import annotations

import ast
import json
import re
from typing import Any

from specdrift.models import (
    DriftFinding,
    DriftKind,
    McpToolSignature,
    RouteSignature,
    Severity,
)

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "options", "head"})
_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_PARAM_CURLY_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)(?::[^}]*)?\}")
_PARAM_COLON_RE = re.compile(r":([a-zA-Z_][a-zA-Z0-9_]*)")
_PARAM_ANGLE_RE = re.compile(r"<(?:[a-zA-Z_]+:)?([a-zA-Z_][a-zA-Z0-9_]*)>")
_TS_ROUTE_RE = re.compile(
    r"""\b[a-zA-Z_][a-zA-Z0-9_]*\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_GO_ROUTE_RE = re.compile(
    r"""\b[a-zA-Z_][a-zA-Z0-9_]*\.(GET|POST|PUT|PATCH|DELETE|HandleFunc)\s*\(\s*"([^"]+)\"""",
)
_LLMS_ROUTE_RE = re.compile(
    r"""(?:^|\s)(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(/[A-Za-z0-9_./{}:<>-]*)""",
    re.MULTILINE,
)


def normalize_route_path(path: str) -> str:
    """Normalize route paths and unify path parameter syntax into canonical `{}`."""
    cleaned = path.strip()
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"
    if len(cleaned) > 1 and cleaned.endswith("/"):
        cleaned = cleaned.rstrip("/")
    cleaned = _PARAM_CURLY_RE.sub("{}", cleaned)
    cleaned = _PARAM_ANGLE_RE.sub("{}", cleaned)
    return _PARAM_COLON_RE.sub("{}", cleaned)


def extract_path_params(path: str) -> tuple[str, ...]:
    """Extract ordered path parameter names from a route template."""
    params: list[str] = []
    for regex in (_PARAM_CURLY_RE, _PARAM_COLON_RE, _PARAM_ANGLE_RE):
        for match in regex.finditer(path):
            name = match.group(1)
            if name not in params:
                params.append(name)
    return tuple(params)


def scan_hidden_unicode(text: str, label: str = "input") -> list[DriftFinding]:
    """Detect zero-width or bidirectional override Unicode characters."""
    findings: list[DriftFinding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if _HIDDEN_UNICODE_RE.search(line):
            findings.append(
                DriftFinding(
                    kind=DriftKind.HIDDEN_UNICODE,
                    severity=Severity.CRITICAL,
                    message=f"Hidden zero-width or bidi Unicode character detected in {label} at line {idx}.",
                    line_number=idx,
                    remediation="Remove invisible Unicode control characters before compiling specs.",
                )
            )
    return findings


def _str_literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_methods_kw(call: ast.Call) -> list[str]:
    for kw in call.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            items = [_str_literal(elt) for elt in kw.value.elts]
            return [m.upper() for m in items if m]
    return ["GET"]


def _extract_func_params(func: ast.FunctionDef | ast.AsyncFunctionDef, path_params: tuple[str, ...]) -> tuple[str, ...]:
    ignore = set(path_params) | {"self", "cls", "request", "response", "req", "res"}
    query: list[str] = []
    for arg in func.args.args:
        if arg.arg not in ignore:
            query.append(arg.arg)
    return tuple(query)


def _extract_mcp_params(func: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[tuple[str, ...], tuple[str, ...]]:
    all_args = [a.arg for a in func.args.args if a.arg not in {"self", "cls"}]
    defaults_count = len(func.args.defaults)
    required_count = max(0, len(all_args) - defaults_count)
    return tuple(all_args[:required_count]), tuple(all_args)


def _join_prefix(prefix: str, path: str) -> str:
    if not prefix:
        return path
    clean_prefix = prefix.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if clean_path == "/":
        return clean_prefix or "/"
    return f"{clean_prefix}{clean_path}"


class _PythonRouteVisitor(ast.NodeVisitor):
    """AST visitor extracting router prefixes, HTTP endpoints, and @mcp.tool() handlers."""

    def __init__(self) -> None:
        self.router_prefixes: dict[str, str] = {}
        self.routes: list[RouteSignature] = []
        self.tools: list[McpToolSignature] = []

    def visit_Assign(self, node: ast.Assign) -> None:
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            self._capture_router_prefix(node.targets[0].id, node.value)
        self.generic_visit(node)

    def _capture_router_prefix(self, target_name: str, value: ast.AST) -> None:
        if not isinstance(value, ast.Call):
            return
        func_name = value.func.id if isinstance(value.func, ast.Name) else ""
        if func_name != "APIRouter":
            return
        for kw in value.keywords:
            if kw.arg == "prefix":
                prefix = _str_literal(kw.value)
                if prefix:
                    self.router_prefixes[target_name] = prefix

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._inspect_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._inspect_function(node)

    def _inspect_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                self._handle_decorator(dec, node)

    def _handle_decorator(self, dec: ast.Call, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        attr = dec.func
        if not isinstance(attr, ast.Attribute):
            return
        owner = attr.value.id if isinstance(attr.value, ast.Name) else ""
        method_name = attr.attr.lower()

        if owner == "mcp" and method_name == "tool":
            req_params, props = _extract_mcp_params(node)
            doc = ast.get_docstring(node) or ""
            self.tools.append(
                McpToolSignature(
                    name=node.name,
                    description=doc.splitlines()[0] if doc else "",
                    required_params=req_params,
                    properties=props,
                    source="code",
                    line_number=node.lineno,
                )
            )
            return

        raw_path = _str_literal(dec.args[0]) if dec.args else None
        if not raw_path:
            return
        full_path = _join_prefix(self.router_prefixes.get(owner, ""), raw_path)
        methods = self._resolve_methods(method_name, dec)
        if not methods:
            return
        path_params = extract_path_params(full_path)
        query_params = _extract_func_params(node, path_params)
        norm = normalize_route_path(full_path)
        for m in methods:
            self.routes.append(
                RouteSignature(
                    method=m,
                    path=full_path,
                    normalized_path=norm,
                    path_params=path_params,
                    query_params=query_params,
                    source="code",
                    line_number=node.lineno,
                    handler_name=node.name,
                )
            )

    @staticmethod
    def _resolve_methods(method_name: str, dec: ast.Call) -> list[str]:
        if method_name in _HTTP_METHODS:
            return [method_name.upper()]
        if method_name in {"route", "api_route"}:
            return _extract_methods_kw(dec)
        return []


class SpecAndCodeExtractor:
    """Extracts routes and tool schemas from Python, TS/JS, Go, OpenAPI, llms.txt, and MCP JSON."""

    def extract_code(
        self, source: str, filename: str = "app.py"
    ) -> tuple[list[RouteSignature], list[McpToolSignature], list[DriftFinding]]:
        """Extract routes, MCP tools, and hygiene/syntax findings from source code."""
        findings = scan_hidden_unicode(source, label=filename)
        if not source.strip():
            return [], [], findings
        if filename.endswith((".ts", ".tsx", ".js", ".jsx", ".go")):
            routes = self.extract_ts_go_routes(source, filename=filename)
            return routes, [], findings
        routes, tools, syntax_findings = self.extract_python_code(source, filename=filename)
        return routes, tools, findings + syntax_findings

    def extract_python_code(
        self, source: str, filename: str = "app.py"
    ) -> tuple[list[RouteSignature], list[McpToolSignature], list[DriftFinding]]:
        """Parse Python AST for FastAPI/Flask routes and @mcp.tool() handlers."""
        try:
            tree = ast.parse(source, filename=filename)
        except SyntaxError as exc:
            finding = DriftFinding(
                kind=DriftKind.SYNTAX_WARNING,
                severity=Severity.HIGH,
                message=f"Python syntax error in {filename} line {exc.lineno or 1}: {exc.msg}",
                line_number=exc.lineno or 1,
                remediation="Fix Python syntax errors before running drift verification.",
            )
            return [], [], [finding]
        visitor = _PythonRouteVisitor()
        visitor.visit(tree)
        return visitor.routes, visitor.tools, []

    def extract_ts_go_routes(self, source: str, filename: str = "routes.ts") -> list[RouteSignature]:
        """Scan Express/Hono TypeScript/JS or Gin/Chi/net-http Go routes."""
        regex = _GO_ROUTE_RE if filename.endswith(".go") else _TS_ROUTE_RE
        routes: list[RouteSignature] = []
        for idx, line in enumerate(source.splitlines(), start=1):
            for match in regex.finditer(line):
                raw_method = match.group(1).upper()
                method = "GET" if raw_method == "HANDLEFUNC" else raw_method
                path = match.group(2)
                routes.append(
                    RouteSignature(
                        method=method,
                        path=path,
                        normalized_path=normalize_route_path(path),
                        path_params=extract_path_params(path),
                        source="code",
                        line_number=idx,
                    )
                )
        return routes

    def extract_openapi(
        self, openapi_doc: str | dict[str, Any]
    ) -> tuple[list[RouteSignature], list[DriftFinding]]:
        """Parse OpenAPI 3.x JSON string or dict into normalized RouteSignatures."""
        parsed, findings = self._load_json_doc(openapi_doc, label="openapi.json")
        if parsed is None:
            return [], findings
        paths_obj = parsed.get("paths")
        if not isinstance(paths_obj, dict):
            return [], findings
        routes: list[RouteSignature] = []
        for path, ops in paths_obj.items():
            if isinstance(ops, dict):
                routes.extend(self._extract_openapi_path_ops(str(path), ops))
        return routes, findings

    @staticmethod
    def _extract_openapi_path_ops(path: str, ops: dict[str, Any]) -> list[RouteSignature]:
        found: list[RouteSignature] = []
        for method, spec in ops.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(spec, dict):
                continue
            params = spec.get("parameters", [])
            q_params = tuple(
                str(p["name"])
                for p in params
                if isinstance(p, dict) and p.get("in") == "query" and "name" in p
            )
            found.append(
                RouteSignature(
                    method=method.upper(),
                    path=path,
                    normalized_path=normalize_route_path(path),
                    path_params=extract_path_params(path),
                    query_params=q_params,
                    source="openapi",
                )
            )
        return found

    def extract_llms_txt(self, llms_txt: str) -> list[RouteSignature]:
        """Extract documented HTTP method + path pairs from an llms.txt markdown file."""
        routes: list[RouteSignature] = []
        for idx, line in enumerate(llms_txt.splitlines(), start=1):
            for match in _LLMS_ROUTE_RE.finditer(line):
                method = match.group(1).upper()
                path = match.group(2)
                routes.append(
                    RouteSignature(
                        method=method,
                        path=path,
                        normalized_path=normalize_route_path(path),
                        path_params=extract_path_params(path),
                        source="llms_txt",
                        line_number=idx,
                    )
                )
        return routes

    def extract_mcp_tools(
        self, mcp_doc: str | dict[str, Any]
    ) -> tuple[list[McpToolSignature], list[DriftFinding]]:
        """Parse MCP tools/list JSON into normalized McpToolSignatures."""
        parsed, findings = self._load_json_doc(mcp_doc, label="mcp_tools.json")
        if parsed is None:
            return [], findings
        raw_tools = parsed.get("tools", [])
        if not isinstance(raw_tools, list):
            return [], findings
        tools: list[McpToolSignature] = []
        for item in raw_tools:
            if not isinstance(item, dict) or "name" not in item:
                continue
            schema = item.get("inputSchema", {})
            props_dict = schema.get("properties", {}) if isinstance(schema, dict) else {}
            req_list = schema.get("required", []) if isinstance(schema, dict) else []
            tools.append(
                McpToolSignature(
                    name=str(item["name"]),
                    description=str(item.get("description", "")),
                    required_params=tuple(str(r) for r in req_list),
                    properties=tuple(str(k) for k in props_dict),
                    source="mcp_spec",
                )
            )
        return tools, findings

    @staticmethod
    def _load_json_doc(
        doc: str | dict[str, Any], label: str
    ) -> tuple[dict[str, Any] | None, list[DriftFinding]]:
        if isinstance(doc, dict):
            return doc, []
        findings = scan_hidden_unicode(doc, label=label)
        if not doc.strip():
            return None, findings
        try:
            loaded = json.loads(doc)
        except json.JSONDecodeError as exc:
            findings.append(
                DriftFinding(
                    kind=DriftKind.SYNTAX_WARNING,
                    severity=Severity.HIGH,
                    message=f"Invalid JSON in {label} at line {exc.lineno}: {exc.msg}",
                    line_number=exc.lineno,
                    remediation=f"Provide valid JSON for {label}.",
                )
            )
            return None, findings
        if not isinstance(loaded, dict):
            return None, findings
        return loaded, findings
