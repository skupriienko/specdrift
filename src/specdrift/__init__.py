"""SpecDrift Sentinel public exports."""

from specdrift.drift_engine import SpecDriftEngine
from specdrift.extractor import SpecAndCodeExtractor, normalize_route_path
from specdrift.models import (
    DriftFinding,
    DriftKind,
    DriftReport,
    McpToolSignature,
    PatchVerdict,
    RouteSignature,
    Severity,
    TelemetrySummary,
    VerifiedPatchResult,
)
from specdrift.patch_compiler import VerifiedPatchCompiler
from specdrift.storage import (
    SentinelVault,
    mint_offline_license_token,
    verify_offline_license_token,
)

__version__ = "1.0.2"

__all__ = [
    "DriftFinding",
    "DriftKind",
    "DriftReport",
    "McpToolSignature",
    "PatchVerdict",
    "RouteSignature",
    "SentinelVault",
    "Severity",
    "SpecAndCodeExtractor",
    "SpecDriftEngine",
    "TelemetrySummary",
    "VerifiedPatchCompiler",
    "VerifiedPatchResult",
    "mint_offline_license_token",
    "normalize_route_path",
    "verify_offline_license_token",
]
