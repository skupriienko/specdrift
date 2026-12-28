# Competitive Research — `specdrift` (`v1.0.1`)

## Executive Summary

API drift detection splits into two fundamentally different problems: **spec-to-spec diffing** (comparing `base.yaml` vs. `head.yaml` for breaking changes) and **source-to-spec drift** (catching routes and parameters added or renamed in code while `openapi.json`, `llms.txt`, and MCP `tools/list` stay stale). **`oasdiff`** (`oasdiff/oasdiff`) is the undisputed open-source leader for OpenAPI spec-to-spec diffing; **`Optic`** (`opticdev/optic`), which previously pioneered traffic-driven API governance, was archived in January 2026; and **`Buf`** (`bufbuild/buf`) dominates Protocol Buffers / gRPC rather than REST/OpenAPI. `specdrift` solves the **polyglot source-AST -> OpenAPI 3.x + `llms.txt` + MCP `tools/list` drift** problem with zero mandatory Python dependencies, a `std`-only Rust core (`specdrift-rs`), SARIF v2.1.0 output, and a 3-strike `exit 0`-verified patch compiler.

## Key Research Findings

1. **`oasdiff` Is the Gold Standard for OpenAPI Spec-to-Spec Diffing:** Written in Go under Apache-2.0 (`https://github.com/oasdiff/oasdiff`), `oasdiff` enforces 400+ breaking-change rules (`ERR`, `WARN`, `INFO`) across OpenAPI 3.0 and 3.1 via CLI, Docker, and GitHub Actions (`--fail-on ERR`). However, because it compares two OpenAPI files only, it cannot detect when developers change FastAPI/Express/Gin route code without updating the YAML/JSON spec.
2. **`Optic` Was Officially Archived (January 2026):** Historically, `opticdev/optic` led traffic-driven API capture and OpenAPI drift checks. Following acquisition by Atlassian and repository archival, it no longer receives security patches or dependency updates and is unsafe for new production pipelines.
3. **`Buf` (`buf breaking`) Dominates Protobuf / gRPC, Not OpenAPI:** `bufbuild/buf` (`https://github.com/bufbuild/buf`) pioneered schema-breaking CI gates for `.proto` files with deep AST-level compatibility checks and the Buf Schema Registry (BSR). It does not parse REST OpenAPI YAML/JSON, `llms.txt`, or MCP `tools/list` manifests.
4. **AI-Agent Manifests (`llms.txt` & MCP `tools/list`) Introduce New Drift Surfaces:** Modern Python/TS/Go backends increasingly expose `@mcp.tool()` definitions and `llms.txt` indexes alongside HTTP routes. Traditional OpenAPI diff tools have zero visibility into MCP tool signatures or hidden Unicode spoofing inside `llms.txt`.
5. **Unverified LLM Patching Causes Hallucinated Endpoints:** Teams asking generic coding assistants to "update `openapi.json`" frequently introduce subtly renamed parameters or dropped query options. `specdrift`'s `VerifiedPatchCompiler` closes that loop by requiring `residual_drift_count == 0` and confidence `>= 0.85` inside a 3-strike `exit 0` verification sandbox.
6. **SARIF v2.1.0 Standardizes CI Security & Drift Reporting:** Emitting SARIF v2.1.0 (`https://sarifweb.azurewebsites.net/`) lets `specdrift` integrate natively with GitHub Code Scanning alongside static analyzers without building custom webhook dashboards.

## Competitor Profiles

### 1. `oasdiff` (`oasdiff/oasdiff`, Open Source, Apache-2.0)
- **URL:** `https://github.com/oasdiff/oasdiff`
- **Strengths:** Active Go CLI/Docker/GitHub Action with 400+ granular OpenAPI 3.0/3.1 breaking-change rules separating `ERR`, `WARN`, and `INFO`.
- **Limitations vs `specdrift`:** Strictly spec-to-spec; does not parse Python/TS/Go source ASTs, detect `llms.txt` or MCP `tools/list` drift, or compile verified patches.

### 2. `Optic` (`opticdev/optic`, Archived / Abandoned)
- **URL:** `https://github.com/opticdev/optic`
- **Strengths:** Historically pioneered traffic-observed spec generation and diffing.
- **Limitations vs `specdrift`:** Archived in January 2026 with no ongoing maintenance or security fixes. Teams migrating off Optic adopt `oasdiff` (spec-to-spec) or `specdrift` (source-to-spec).

### 3. `Buf` (`bufbuild/buf`)
- **URL:** `https://github.com/bufbuild/buf`
- **Strengths:** Unmatched breaking-change detection, linting, and schema registry (BSR) for Protocol Buffers and gRPC.
- **Limitations vs `specdrift`:** Protobuf/gRPC only; cannot parse OpenAPI 3.x, `llms.txt`, or MCP `tools/list`.

### 4. Spectral (`stoplightio/spectral`, Open Source, Apache-2.0)
- **URL:** `https://github.com/stoplightio/spectral`
- **Strengths:** Flexible JSON/YAML linting ruleset engine for enforcing OpenAPI style guides and naming conventions.
- **Limitations vs `specdrift`:** Lints static OpenAPI documents in isolation; does not compare source code ASTs against specs or repair drift.

## Multi-Dimensional Comparison Matrix

| Dimension | `specdrift` | `oasdiff` | `Optic` (Archived) | `Buf` (`buf breaking`) | `Spectral` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Active Maintenance** | Yes | Yes | No (Archived) | Yes | Yes |
| **Source AST -> Spec Drift** | Yes (Py/TS/Go) | No | No (traffic) | No (`.proto`) | No |
| **OpenAPI Spec-to-Spec Breaking Diff** | Route/param | Yes (400+ rules) | Defunct | No | No |
| **`llms.txt` & MCP `tools/list` Drift** | Yes | No | No | No | No |
| **3-Strike Verified Patch Compiler** | Yes (`exit 0`) | No | No | No | No |
| **Hidden Unicode Check** | Yes | No | No | No | No |
| **SARIF v2.1.0 Output** | Yes | Text/JSON/YAML | Defunct | Yes | JSON/JUnit |
| **Protobuf / gRPC Support** | No | No | No | Yes | No |
| **OpenAPI Style Linting** | Drift focus | Breaking focus | Defunct | `.proto` lint | Yes |
| **SQLite WORM Audit Ledger** | Yes (`0600` WAL) | No | No | BSR (remote) | No |

## When Competitors Are Strictly Superior

- **Choose `oasdiff`** when you already keep OpenAPI 3.0/3.1 specs in sync with code and need **400+ granular spec-to-spec breaking-change rules** (`--fail-on ERR`) in GitHub Actions.
- **Choose `Buf` (`buf breaking`)** when your services use **Protocol Buffers / gRPC** rather than REST/OpenAPI.
- **Choose `Spectral`** when enforcing **OpenAPI style-guide rules** (naming conventions, mandatory tags, descriptions) across static YAML/JSON documents.
- **Do not choose `Optic`** for new projects due to its January 2026 repository archival.

## Recommended Complementary CI Pipeline

1. **`specdrift scan --fail-on-drift --sarif`** — Verify source ASTs (`FastAPI`, `Express`, `Hono`, `Gin`, `Chi`, `@mcp.tool()`) match `openapi.json`, `llms.txt`, and MCP `tools/list`.
2. **`oasdiff breaking base.yaml head.yaml --fail-on ERR`** — Verify the updated OpenAPI spec introduces zero unintended breaking changes for external consumers.
3. **`spectral lint openapi.json`** — Enforce API style and documentation conventions.

## Frequently Asked Questions

- **Does `specdrift` replace `oasdiff`?** No. `specdrift` catches **code-to-spec** drift (including `llms.txt` and MCP `tools/list`) and compiles verified patches; `oasdiff` catches **spec-to-spec** breaking changes with 400+ rules.
- **What languages does `specdrift` parse statically?** Python (`FastAPI`, `APIRouter`, `Flask`, `@mcp.tool()`), TypeScript (`Express`, `Hono`), and Go (`net/http`, `Gin`, `Chi`).
- **How does `VerifiedPatchCompiler` prevent hallucinated routes?** It re-scans every candidate patch inside a 3-strike `exit 0` verification sandbox and emits output only when `residual_drift_count == 0` and confidence `>= 0.85`.
- **Is `specdrift` free for small teams?** Yes. Open-core Apache-2.0 (`LICENSE`) plus `$0/mo` Community Seed (`< 200` employees) under `LICENSE-COMMERCIAL.md`.

## Primary Sources

- `oasdiff/oasdiff`: https://github.com/oasdiff/oasdiff
- `opticdev/optic` (archived): https://github.com/opticdev/optic
- `bufbuild/buf`: https://github.com/bufbuild/buf
- `stoplightio/spectral`: https://github.com/stoplightio/spectral
- SARIF v2.1.0 specification: https://sarifweb.azurewebsites.net/
- OpenAPI Specification 3.1: https://spec.openapis.org/oas/latest.html

## Research Methodology

- Competitor statuses (including `Optic`'s January 2026 archival) and feature sets were verified via targeted web searches.
- All `specdrift` module names (`extractor.py`, `drift_engine.py`, `patch_compiler.py`, `storage.py`, `api.py`, `rust/src/lib.rs`), symbols (`SpecDriftEngine`, `VerifiedPatchCompiler`), and licensing terms reflect the repository's `README.md`.
- Zero unverified benchmark figures or synthetic speedups are claimed in this document.

## Layer-by-Layer Positioning

| Layer | `specdrift` Role | Complementary Tool |
| :--- | :--- | :--- |
| Source AST -> Spec Drift | Core strength (Py/TS/Go, `llms.txt`, MCP) | N/A |
| Spec-to-Spec Breaking Changes | Basic route/param coverage | `oasdiff/oasdiff` (400+ rules) |
| Protobuf / gRPC Compatibility | Out of scope | `bufbuild/buf` |
| Static OpenAPI Style Linting | Out of scope | `stoplightio/spectral` |
| Runtime HTTP Fuzzing | Out of scope | Live contract testers |

## Related Documentation

- [README](../README.md)
- [Architecture](ARCHITECTURE.md)
- [Specification](spec.md)
- [Architecture & First-Principles Rationale](ARCHITECTURE_AND_USAGE.md)
- [Commercial License](../LICENSE-COMMERCIAL.md)

## Framework Route Normalization Matrix

| Framework / Spec | Raw Parameter Syntax | Canonical `specdrift` Form |
| :--- | :--- | :--- |
| FastAPI / OpenAPI 3.x | `/items/{item_id}` | `/items/{param}` |
| Express / Hono / Gin | `/items/:id` | `/items/{param}` |
| Flask | `/items/<int:id>` | `/items/{param}` |
| Go `net/http` / Chi | `/items/{id}` | `/items/{param}` |
| MCP `tools/list` | `@mcp.tool()` signature | normalized tool schema |

## Decision Summary

| Primary Need | Recommended Tool | Why |
| :--- | :--- | :--- |
| Source AST -> OpenAPI/`llms.txt`/MCP drift + verified patches | `specdrift` (`v1.0.1`) | Zero-dep Py/TS/Go AST scan + 3-strike `exit 0` compiler |
| Spec-to-spec OpenAPI 3.0/3.1 breaking-change diff | `oasdiff/oasdiff` | 400+ granular `ERR`/`WARN`/`INFO` rules |
| Protobuf / gRPC breaking-change detection | `bufbuild/buf` | Industry-standard `.proto` AST & BSR checks |
| Static OpenAPI YAML/JSON style linting | `stoplightio/spectral` | Flexible custom style rulesets |
| Legacy traffic-capture OpenAPI tool | Avoid `opticdev/optic` | Archived Jan 2026; migrate to `oasdiff` / `specdrift` |

## Glossary

- **AST Drift:** Divergence between routes/parameters declared in source code ASTs and committed OpenAPI/`llms.txt`/MCP specs.
- **3-Strike Verified Patch:** Iterative patch synthesis that re-scans after each edit and succeeds only when `residual_drift_count == 0` and confidence `>= 0.85`.
- **SARIF v2.1.0:** Static Analysis Results Interchange Format supported by GitHub Code Scanning.
- **Hidden Unicode:** Invisible characters embedded in documentation/specs that can spoof tool indexing or code review.
- **Canonical Route Signature:** Framework-agnostic path representation enabling deterministic set-diff comparison.
- **MCP `tools/list`:** JSON-RPC 2.0 tool discovery manifest exposed by Model Context Protocol servers.
- **WORM Ledger:** Write-Once, Read-Many SQLite WAL (`0600`) hash-chained audit table inside `storage.py`.
