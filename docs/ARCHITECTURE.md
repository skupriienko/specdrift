# Architecture — `specdrift`

`specdrift` (`v1.0.1`) detects OpenAPI 3.x, `llms.txt`, and MCP `tools/list` specification drift directly from source ASTs (Python, TypeScript, Go) and compiles `exit 0`-verified patches that prove zero residual drift. It runs with **zero mandatory Python runtime dependencies**, backed by a `std`-only Rust 2021 core (`specdrift-rs` / `specdrift_rs`), a SQLite WAL WORM audit ledger, and an optional FastAPI control plane (`[api]` extra).

## Drift-Scan & Verified-Patch Pipeline

```text
  Source Code (Python / TS / Go)    +    Specs (OpenAPI 3.x / llms.txt / MCP)
                   |                                      |
                   v                                      v
  +-------------------------------------------------------------------+
  |  extractor.py (Polyglot AST & Spec Extractor)                     |
  |  Python ast.NodeVisitor (FastAPI, APIRouter, Flask, @mcp.tool())  |
  |  TypeScript (Express, Hono) | Go (net/http, Gin, Chi)             |
  +-------------------------------------------------------------------+
                                    |
                                    v
  +-------------------------------------------------------------------+
  |  drift_engine.py + rust/src/lib.rs (specdrift-rs, std-only)       |
  |  Path normalization (/items/{item_id} == /items/:id == <int:id>)  |
  |  Query/param diff | Hidden Unicode check | SARIF v2.1.0 | SHA-256 |
  +-------------------------------------------------------------------+
                                    |
                 +------------------+------------------+
                 |                                     |
                 v                                     v
  +-----------------------------+       +-----------------------------+
  |  patch_compiler.py          |       |  storage.py + api.py        |
  |  3-Strike Exit-0 Sandbox    |       |  SQLite WAL (0600) WORM     |
  |  residual_drift == 0        |       |  /v1/drift/scan, /fix-pr    |
  |  confidence >= 0.85         |       |  /mcp, HMAC VPC license     |
  +-----------------------------+       +-----------------------------+
```

## Module Breakdown (`src/specdrift/` & `rust/`)

| Component | Module | Core Responsibilities & Symbols |
| :--- | :--- | :--- |
| Polyglot Extractor | `extractor.py` | Parses Python `ast.NodeVisitor` (FastAPI, APIRouter, Flask, `@mcp.tool()`), TypeScript/Express/Hono, Go (`net/http`, Gin, Chi), OpenAPI 3.x, `llms.txt`, and MCP `tools/list` |
| Drift Engine | `drift_engine.py` | `SpecDriftEngine`, canonical path parameter normalization, query/parameter drift, hidden Unicode detection, SARIF v2.1.0 export, SHA-256 report digests |
| Patch Compiler | `patch_compiler.py` | `VerifiedPatchCompiler`, 3-strike `exit 0` verification sandbox proving `residual_drift_count == 0` and confidence `>= 0.85` (or safe abstention on invalid input) |
| Vault & Control Plane | `storage.py`, `api.py` | SQLite WAL (`0600`) WORM hash-chained audit ledger, FastAPI routes (`/v1/drift/scan`, `/v1/drift/fix-pr`, `/mcp`), HMAC-SHA256 offline VPC license tokens |
| Rust Core | `rust/src/lib.rs` | Zero-dependency `std`-only Rust 2021 (`specdrift-rs` / `specdrift_rs`) route canonicalizer, `SplitMix64` spec fingerprinter, and set-diff drift scorer |

## Path Normalization & Verification Semantics

1. **Canonical Route Equivalence:** Normalizes framework-specific parameter syntaxes so `/items/{item_id}`, `/items/{id}`, `/items/:id`, and `/items/<int:id>` resolve to a single canonical signature before set-diff comparison.
2. **3-Strike Exit-0 Patch Compiler:** `VerifiedPatchCompiler.compile_and_verify()` iteratively synthesizes specification patches and re-scans inside an isolated verification loop. A patch is emitted only when `residual_drift_count == 0` and confidence `>= 0.85`; otherwise it safely abstains.
3. **Hidden Unicode Detection:** Flags invisible Unicode characters inside route specs or `llms.txt` files that could spoof agent indexing or bypass review.
4. **SARIF v2.1.0 & SHA-256 Receipts:** `specdrift scan --sarif` emits GitHub Code Scanning-compatible SARIF v2.1.0 while stamping every report with a deterministic SHA-256 digest.

## Failure Modes & Effects Analysis (AIAG-VDA FMEA)

| ID | Failure Mode | Effect | S | O | D | AP | Mitigation |
| :--- | :--- | :--- | :-: | :-: | :-: | :-: | :--- |
| SD-01 | Dynamically registered routes at runtime | Undetected drift vs live server | 7 | 4 | 3 | Med | Document static AST scope; pair with runtime contract tester |
| SD-02 | Patch rewrite introduces secondary drift | Broken OpenAPI / `llms.txt` / MCP | 9 | 3 | 2 | High | 3-strike sandbox requires `residual_drift_count == 0` |
| SD-03 | Unverified low-confidence patch emitted | Hallucinated route or parameter | 8 | 3 | 2 | High | Confidence gate `>= 0.85`; safe abstention fallback |
| SD-04 | Framework param syntax mismatch (`:id` vs `{id}`) | False-positive route drift | 6 | 4 | 2 | Low | `specdrift-rs` canonical route normalizer |
| SD-05 | World-readable SQLite audit ledger | Exposed API metadata | 7 | 2 | 2 | Low | SQLite WAL initialized with `0600` permissions |
| SD-06 | Hidden Unicode spoofing in `llms.txt` | Agent tool confusion | 8 | 2 | 2 | Med | Built-in hidden Unicode check in `drift_engine.py` |

## Control Plane Endpoints (`[api]` extra)

- `POST /v1/drift/scan` — Scans source ASTs against OpenAPI 3.x, `llms.txt`, and MCP `tools/list`.
- `POST /v1/drift/fix-pr` — Runs `VerifiedPatchCompiler` and returns verified patch artifacts.
- `POST /mcp` — Exposes deterministic drift checks over MCP.
- Served via `uvicorn specdrift.api:create_app --factory --host 0.0.0.0 --port 8080`.

## Operational Runbook

```bash
# Install editable + test Rust core
pip install -e .
cargo test --manifest-path rust/Cargo.toml

# Scan source code against OpenAPI & llms.txt (CI gate)
specdrift scan --code app.py --openapi openapi.json --llms-txt llms.txt --fail-on-drift

# Export SARIF v2.1.0 for code scanning
specdrift scan --code app.py --openapi openapi.json --sarif > specdrift.sarif

# Compile and verify a zero-residual-drift patch
specdrift fix --code app.py --openapi openapi.json --json

# Run local throughput benchmark
specdrift benchmark --samples 200 --json
```

## Explicit Architectural Non-Goals

- **No Runtime HTTP Payload Fuzzing:** `specdrift` analyzes static ASTs and specification documents; pair with live schema conformance testers for runtime payload fuzzing.
- **No Reflection-Based Route Discovery:** Routes generated dynamically from database rows or metaprogramming at runtime are outside static AST visibility.
- **No LLM Narrative Rewriting:** Guarantees structural route and parameter parity deterministically without hallucinating prose descriptions.

## Licensing

Open-core dual-licensed: Apache-2.0 core CLI & engine (`LICENSE`) + Common Paper SLA v1.0 (`$0/mo` Community Seed `< 200` employees; `$59.00/mo` Pro / `$129.00/mo` Enterprise via `LICENSE-COMMERCIAL.md`).

## Related Documentation

- [README](../README.md)
- [Specification](spec.md)
- [Architecture & First-Principles Rationale](ARCHITECTURE_AND_USAGE.md)
- [Competitive Research](COMPETITIVE_RESEARCH.md)
- [Commercial License](../LICENSE-COMMERCIAL.md)

## Compatibility & Testing Summary

- Python `3.10+` with zero mandatory third-party runtime dependencies; optional `[api]` extra enables FastAPI/Uvicorn control plane.
- Zero-dependency `std`-only Rust 2021 core (`specdrift-rs` / `specdrift_rs`) compiled via `cargo test --manifest-path rust/Cargo.toml`.
- Deterministic canonical route normalization across FastAPI, APIRouter, Flask, Express, Hono, `net/http`, Gin, and Chi.
- Verified quickstart runnable offline via `python examples/demo_scan_and_fix.py`.
- GitHub Code Scanning integration supported out of the box via `--sarif` (SARIF v2.1.0).
