# `specdrift`

![Version](https://img.shields.io/badge/version-1.0.1-blue)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Rust: Std-Only](https://img.shields.io/badge/rust-std--only-orange.svg)](rust/src/lib.rs)

**Stop shipping broken OpenAPI, `llms.txt`, and MCP tool schemas every time an engineer renames a route or parameter.** `specdrift` detects specification drift directly from source ASTs and compiles exit-0 verified patches—with zero mandatory Python runtime dependencies.

---

## The Problem

API documentation, `llms.txt` agent indexes, and MCP `tools/list` manifests silently rot the moment a developer adds a route, renames a query parameter, or changes an `@mcp.tool()` signature. Manual updates fall behind, and unverified LLM rewrites hallucinate paths.

`specdrift` parses Python (`ast.NodeVisitor`), TypeScript, and Go routes deterministically, normalizes path parameters (`/items/{item_id}` == `/items/{id}` == `/items/:id` == `/items/<int:id>`), gates CI with SARIF v2.1.0, and runs a **3-Strike Exit-0 Verified Patch Compiler** that proves zero residual drift before emitting updated specs.

---

## Quickstart

### Installation

```bash
pip install -e .
cargo test --manifest-path rust/Cargo.toml
```

### Python API (`examples/demo_scan_and_fix.py`)

```python
from specdrift import SpecDriftEngine, VerifiedPatchCompiler

engine = SpecDriftEngine()
report = engine.scan(code=CODE, filename="users_api.py", openapi_doc=STALE_OPENAPI)
print(f"Initial drift_score={report.drift_score}, findings={len(report.findings)}")

patch = VerifiedPatchCompiler(engine=engine).compile_and_verify(
    code=CODE,
    filename="users_api.py",
    openapi_doc=STALE_OPENAPI,
)
print(f"Patch verdict={patch.verdict.value}, residual_drift={patch.residual_drift_count}")
```

Run the verified example script:

```bash
python examples/demo_scan_and_fix.py
```

### CLI & Control Plane API (`[api]` extra)

```bash
specdrift scan --code app.py --openapi openapi.json --llms-txt llms.txt --fail-on-drift
specdrift scan --code app.py --openapi openapi.json --sarif > specdrift.sarif
specdrift fix --code app.py --openapi openapi.json --json
specdrift benchmark --samples 200 --json
uvicorn specdrift.api:create_app --factory --host 0.0.0.0 --port 8080
```

---

## Technical Architecture & Specialist Reference

| Component | Module | Capabilities |
| :--- | :--- | :--- |
| **Polyglot Extractor** | `extractor.py` | Python `ast.NodeVisitor` (FastAPI, APIRouter, Flask, `@mcp.tool()`), TypeScript/Express/Hono, Go (`net/http`, Gin, Chi), OpenAPI 3.x, `llms.txt`, MCP `tools/list`. |
| **Drift Engine** | `drift_engine.py` | Canonical path parameter normalization, query/parameter drift, hidden Unicode detection, SARIF v2.1.0 export, SHA-256 report digests. |
| **Patch Compiler** | `patch_compiler.py` | 3-strike `exit 0` verification sandbox proving zero residual drift and confidence `>= 0.85` (or safe abstention on invalid input). |
| **Vault & Control Plane** | `storage.py`, `api.py` | SQLite WAL (`0600`) WORM hash-chained audit ledger, FastAPI control plane (`/v1/drift/scan`, `/v1/drift/fix-pr`, `/mcp`), HMAC-SHA256 offline VPC license tokens. |
| **Rust Core** | `rust/src/lib.rs` | Zero-dependency `std`-only Rust 2021 (`specdrift-rs` / `specdrift_rs`) route canonicalizer, SplitMix64 spec fingerprinter, and set-diff drift scorer. |

- [Specification](docs/spec.md)
- [Architecture & First-Principles Rationale](docs/ARCHITECTURE_AND_USAGE.md)
- [Commercial License & Community Grant](LICENSE-COMMERCIAL.md)

---

## Competitive Comparison Matrix

| Dimension | `specdrift` | `oasdiff` | `Optic` (Archived) | `Buf` (`buf breaking`) |
| :--- | :---: | :---: | :---: | :---: |
| **Source AST -> Spec Drift** | Yes (Py/TS/Go) | No (spec-to-spec) | Archived Jan 2026 | No (Protobuf only) |
| **`llms.txt` & MCP `tools/list`** | Yes | No | No | No |
| **3-Strike Verified Patch Compiler** | Yes (`exit 0`) | No | Defunct | No |
| **SARIF v2.1.0 CI Output** | Yes | JSON/YAML/Text | Defunct | Yes |
| **Runtime Dependencies** | Zero (`stdlib` + Rust) | Go binary | Abandoned (Node) | Go binary |

See [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full details and verified citations.

## When NOT to Use

Do **not** use `specdrift` as a standalone solution if:
1. Your routes are **dynamically registered at runtime** via reflection or database tables without statically analyzable Python/TS/Go AST definitions.
2. You need **runtime HTTP request/response payload fuzzing** or schema-conformance testing against a live server (use a runtime contract tester alongside `specdrift`).
3. You want **arbitrary prose/narrative rewriting** in OpenAPI descriptions—`specdrift` guarantees structural, route, and parameter parity deterministically without LLM hallucination.

---

## Licensing

Open-core dual-licensed: Apache-2.0 core CLI & engine ([LICENSE](LICENSE)) + Common Paper SLA v1.0 (`$0/mo` Community Seed `< 200` employees; `$59.00/mo` Pro / `$129.00/mo` Enterprise via [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).

---

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/
