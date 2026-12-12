# Changelog

All notable changes to `specdrift` are documented in this file.

## [1.0.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.0.1] - 2026-12-08

### Changed
- Renamed package and repository from `specdrift-sentinel` (`specdrift_sentinel`) to `specdrift` (`specdrift`), including `pyproject.toml`, `rust/Cargo.toml` (`specdrift-rs` / `specdrift_rs`), `conda-recipe/meta.yaml`, tests, and examples.
- Added `docs/spec.md`, `[tool.mutmut]` config, and refreshed `README.md` with pain-first framing, verified examples, technical architecture reference, and maintainer metadata.
- Patch-bumped version to `1.0.1`.

## [1.0.0] - 2026-11-27

### Added
- Polyglot `SpecAndCodeExtractor` supporting Python (`ast.NodeVisitor` for FastAPI, Flask, APIRouter, and `@mcp.tool()`), TypeScript/Express/Hono, Go, OpenAPI 3.x JSON, `llms.txt` markdown, and MCP `tools/list` JSON.
- `SpecDriftEngine` with canonical path parameter normalization (`/items/{item_id}` == `/items/{id}` == `/items/:id`), query parameter drift checks, hidden Unicode detection, SARIF v2.1.0 export, and SHA-256 report digests.
- `VerifiedPatchCompiler` with 3-strike `exit 0` verification sandbox asserting zero residual drift and confidence `>= 0.85` (or abstaining on invalid input).
- `SentinelVault` SQLite WAL (`0600`) WORM hash-chained audit ledger, Paddle/MoR webhook idempotency, and HMAC-SHA256 offline VPC license tokens.
- FastAPI Control Plane (`api.py`) and MCP JSON-RPC 2.0 server (`POST /mcp`).
- Zero-dependency Rust crate (`specdrift-rs` / `specdrift-rs`) for route canonicalization, SplitMix64 spec fingerprinting, and set-diff drift scoring.
