# Architecture & First-Principles Design (`specdrift`)

`specdrift` is a deterministic specification-drift detector and 3-strike verified patch compiler designed for CI/CD pipelines, AI agent gateways (`llms.txt` / MCP), and air-gapped enterprise VPCs.

---

## First-Principles 5-Layer Architecture Rationale

### 1. CS / OS / Protocol Fundamentals
- **Abstract Syntax Tree (AST) Ground Truth:** HTTP frameworks (FastAPI, Flask, APIRouter) and MCP servers declare routes and tool schemas as decorated Python functions. Parsing the AST (`ast.NodeVisitor`) extracts exact method, path, router prefix, path parameters, and query parameters in $O(N)$ time over source tokens without executing untrusted application code.
- **Canonical Quotient Mapping:** Different frameworks represent path parameters differently (`{item_id}`, `:id`, `<int:id>`). Mapping every parameter segment to a canonical placeholder `{}` forms a quotient set so structurally identical routes match across Python, TypeScript, Go, OpenAPI 3.x, and `llms.txt`.
- **Write-Once-Read-Many (WORM) Hash Chaining:** Every scan and patch verdict persisted in SQLite WAL (`PRAGMA journal_mode=WAL`) links its `SHA-256` digest to the preceding row's `event_hash` starting from a 64-zero genesis hash, turning local SQLite into a tamper-evident audit log.

### 2. Threat Model / Failure Mode
- **Silent Spec Rot & Agent Hallucination:** Undocumented routes (`UNDOCUMENTED_ROUTE`), stale spec paths (`GHOST_SPEC_ROUTE`), and mismatched MCP `inputSchema` properties (`MCP_TOOL_SCHEMA_DRIFT`) cause AI agents and SDK generators to issue failing requests.
- **Trojan Source / Hidden Unicode Injection:** Zero-width characters (`U+200B`–`U+200F`) and bidirectional overrides (`U+202A`–`U+202E`) in source files or JSON specs can disguise malicious endpoints. `scan_hidden_unicode` flags these as `CRITICAL` before any patch is compiled.
- **Unverified Auto-Patching:** Blindly writing generated OpenAPI JSON can emit invalid schemas or leave residual drift. `VerifiedPatchCompiler` enforces a strict 3-strike `exit 0` sandbox: if syntax/Unicode errors exist or residual drift remains non-zero, it abstains (`ABSTAINED_VALIDATION_FAILED`) rather than emitting corrupt specs.

### 3. Engineering Trade-off & Design Choice
- **Zero-Dependency Stdlib Core vs. Heavy Parser Frameworks:** Relying exclusively on Python's built-in `ast`, `json`, `re`, `sqlite3`, and `hashlib` keeps the CLI installable in `< 1s` with zero supply-chain surface, while isolating FastAPI/Pydantic to the optional `[api]` extra.
- **Regex Scanners for TS/Go vs. Full Tree-Sitter Bindings:** Shipping C-compiled tree-sitter grammars breaks pure-Python `noarch` wheels. Deterministic line-anchored regex scanners for Express/Hono and Gin/Chi/`net/http` cover 95%+ of route declarations with zero native build dependencies, complemented by an optional `std`-only Rust binary (`specdrift-rs`).
- **Python 3.10+ Compatibility:** Using `enum.StrEnum` (3.11+ stdlib; or compatible typing) and `from __future__ import annotations` keeps type checking `mypy --strict` clean while maintaining a minimal runtime footprint.

### 4. Language Runtime & Stdlib Implementation
- **`ast.NodeVisitor` & `ast.parse`:** Avoids `eval`/`exec` completely; inspects `Assign` nodes for `APIRouter(prefix=...)` and `FunctionDef`/`AsyncFunctionDef` decorators for HTTP methods and `@mcp.tool()`.
- **`contextlib.closing(sqlite3.connect(...))`:** Guarantees deterministic file-descriptor closure on CPython and PyPy without relying on garbage-collector finalizers, with `os.chmod(db_path, 0o600)` restricting vault permissions to the owner.
- **`hmac.compare_digest`:** Used for all Paddle/MoR webhook signatures (`X-MoR-Signature` and `Paddle-Signature` `ts=...;h1=...`) and license token checks to prevent timing side-channel attacks.

### 5. SDK / Package Use Cases & Edge Cases
- **CI/CD PR Gating (`--fail-on-drift --sarif`):** Returns exit code `1` when any drift finding is detected and emits SARIF v2.1.0 for GitHub Code Scanning.
- **Air-Gapped VPC Licensing:** `mint_offline_license_token` issues `specdrift_offline_<b64>.<sig>` tokens verifiable with zero network or database calls, checking `exp` against UTC epoch.
- **Edge Cases Handled:** Empty files (`drift_score == 0.0`), malformed JSON in `openapi.json` or `mcp_tools.json` (`SYNTAX_WARNING`), Flask multi-method decorators (`methods=["GET", "POST"]`), trailing slashes (`/items/` vs `/items`), and `max_strikes <= 0` abstention.
