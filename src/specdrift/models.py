"""Core immutable data models, enums, and SARIF v2.1.0 serializer for SpecDrift Sentinel."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Severity levels aligned with SARIF v2.1.0 and CI gating."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DriftKind(StrEnum):
    """Deterministic drift and hygiene finding categories."""

    UNDOCUMENTED_ROUTE = "UNDOCUMENTED_ROUTE"
    GHOST_SPEC_ROUTE = "GHOST_SPEC_ROUTE"
    PARAMETER_DRIFT = "PARAMETER_DRIFT"
    MISSING_IN_LLMS_TXT = "MISSING_IN_LLMS_TXT"
    MCP_TOOL_SCHEMA_DRIFT = "MCP_TOOL_SCHEMA_DRIFT"
    HIDDEN_UNICODE = "HIDDEN_UNICODE"
    SYNTAX_WARNING = "SYNTAX_WARNING"


class PatchVerdict(StrEnum):
    """Outcome of the 3-strike exit-0 verification sandbox."""

    VERIFIED_EXIT_0_READY = "VERIFIED_EXIT_0_READY"
    ABSTAINED_VALIDATION_FAILED = "ABSTAINED_VALIDATION_FAILED"
    NO_DRIFT_CLEAN = "NO_DRIFT_CLEAN"


@dataclass(frozen=True, slots=True)
class RouteSignature:
    """Normalized HTTP route signature extracted from code, OpenAPI, or llms.txt."""

    method: str
    path: str
    normalized_path: str
    path_params: tuple[str, ...] = ()
    query_params: tuple[str, ...] = ()
    source: str = "code"
    line_number: int = 0
    handler_name: str = ""


@dataclass(frozen=True, slots=True)
class McpToolSignature:
    """Normalized MCP tool schema signature extracted from Python code or tools/list JSON."""

    name: str
    description: str = ""
    required_params: tuple[str, ...] = ()
    properties: tuple[str, ...] = ()
    source: str = "code"
    line_number: int = 0


@dataclass(frozen=True, slots=True)
class DriftFinding:
    """Single actionable spec-drift or input-hygiene finding."""

    kind: DriftKind
    severity: Severity
    message: str
    method: str = ""
    path: str = ""
    line_number: int = 0
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "kind": self.kind.value,
            "severity": self.severity.value,
            "message": self.message,
            "method": self.method,
            "path": self.path,
            "line_number": self.line_number,
            "remediation": self.remediation,
        }


def _severity_to_sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


@dataclass(frozen=True, slots=True)
class DriftReport:
    """Aggregated drift report with SHA-256 digest and SARIF v2.1.0 export."""

    findings: tuple[DriftFinding, ...]
    code_routes_count: int
    spec_routes_count: int
    llms_routes_count: int
    code_tools_count: int
    spec_tools_count: int
    drift_score: float
    digest_sha256: str
    filename: str = "app.py"

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-compatible dictionary."""
        return {
            "filename": self.filename,
            "code_routes_count": self.code_routes_count,
            "spec_routes_count": self.spec_routes_count,
            "llms_routes_count": self.llms_routes_count,
            "code_tools_count": self.code_tools_count,
            "spec_tools_count": self.spec_tools_count,
            "drift_score": self.drift_score,
            "digest_sha256": self.digest_sha256,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        """Export findings in SARIF v2.1.0 format for GitHub Code Scanning."""
        results = [
            {
                "ruleId": f.kind.value,
                "level": _severity_to_sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": self.filename},
                            "region": {"startLine": max(1, f.line_number)},
                        }
                    }
                ],
            }
            for f in self.findings
        ]
        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "specdrift",
                            "version": "1.0.2",
                            "informationUri": "https://github.com/skupriienko/specdrift",
                        }
                    },
                    "results": results,
                }
            ],
        }


@dataclass(frozen=True, slots=True)
class VerifiedPatchResult:
    """Output of VerifiedPatchCompiler after 3-strike exit-0 sandbox checks."""

    verdict: PatchVerdict
    confidence: float
    attempts_used: int
    openapi_json: str
    llms_txt: str
    mcp_tools_json: str
    residual_drift_count: int
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize patch result into a JSON-compatible dictionary."""
        return {
            "verdict": self.verdict.value,
            "confidence": self.confidence,
            "attempts_used": self.attempts_used,
            "openapi_json": self.openapi_json,
            "llms_txt": self.llms_txt,
            "mcp_tools_json": self.mcp_tools_json,
            "residual_drift_count": self.residual_drift_count,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class TelemetrySummary:
    """Aggregated telemetry and WORM chain integrity status."""

    total_scans: int
    total_findings: int
    patches_verified: int
    patches_abstained: int
    worm_chain_valid: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize telemetry summary into a JSON-compatible dictionary."""
        return {
            "total_scans": self.total_scans,
            "total_findings": self.total_findings,
            "patches_verified": self.patches_verified,
            "patches_abstained": self.patches_abstained,
            "worm_chain_valid": self.worm_chain_valid,
        }
