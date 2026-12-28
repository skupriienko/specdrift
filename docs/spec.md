# `specdrift` Specification

## 1. Scope & Problem

`specdrift` detects and repairs specification drift across:
- **OpenAPI 3.x** (`openapi.json`)
- **`llms.txt`** agent route indexes
- **MCP `tools/list`** JSON manifests

## 2. Core Components

### Extractor (`extractor.py`)
- **Python:** `ast.NodeVisitor` extracting FastAPI, `APIRouter`, Flask routes, query parameters, and `@mcp.tool()` definitions.
- **TypeScript / JavaScript:** Express / Hono route and parameter extraction.
- **Go:** `net/http`, Gin, and Chi route extraction.
- **Canonical Parameter Normalization:** `normalize_route_path()` normalizes `/items/{item_id}`, `/items/{id}`, `/items/:id`, and `/items/<int:id>` to a canonical path form while preserving real query/parameter drift.

### Drift Engine (`drift_engine.py`)
- Computes set-diff drift (`DriftFinding`, `DriftKind`, `Severity`, `drift_score`) between extracted code signatures and target specs.
- Detects hidden Unicode / bidi spoofing characters in route/tool definitions.
- Exports SARIF v2.1.0 (`to_sarif()`) and deterministic SHA-256 report digests.

### 3-Strike Verified Patch Compiler (`patch_compiler.py`)
- Compiles synchronized `openapi.json`, `llms.txt`, and `mcp_tools.json` from AST ground truth.
- Re-scans generated artifacts in an isolated verification sandbox up to 3 strikes until `residual_drift_count == 0` and confidence `>= 0.85` (`PatchVerdict.VERIFIED_EXIT_0`), or abstains safely on syntax/Unicode errors.

### Storage, Control Plane & Rust Core
- `SentinelVault` (`storage.py`): SQLite WAL (`0600`) WORM hash-chained audit ledger, Paddle/MoR webhook idempotency, and HMAC-SHA256 offline VPC license tokens.
- `api.py`: FastAPI Control Plane (`/health`, `/v1/drift/scan`, `/v1/drift/fix-pr`, `/v1/telemetry/summary`, `/v1/license/verify`, `/v1/webhooks/mor`, `/mcp`).
- `rust/src/{lib.rs,main.rs}` (`specdrift-rs` / `specdrift_rs`): Zero-dependency Rust 2021 route canonicalizer, SplitMix64 spec fingerprinter, and set-diff drift scorer.
