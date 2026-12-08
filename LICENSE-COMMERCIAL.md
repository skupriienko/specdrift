# Commercial License & Community Grant (`LICENSE-COMMERCIAL.md`)

**Copyright (c) 2026 Serhii Kupriienko (`specdrift`). All rights reserved.**

This repository operates under an **Open-Core Dual-Contour Model** combining an open-source core (**`Apache-2.0`**, [`LICENSE`](LICENSE)) with a commercial **Common Paper Software License Agreement (Version 1.0)** Cover Page and API Governance Additional Conditions (`$59.00/mo` Pro and `$129.00/mo` Enterprise tiers).

---

## 1. Permanently Open-Source Core (`Apache-2.0`)

The following core components remain permanently free and open-source under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)), including for distribution via **PyPI**, **conda-forge**, and open-source CI pipelines:

- Local CLI commands (`specdrift scan`, `fix`, `verify-license`, `benchmark`)
- Polyglot AST & route extractor (`SpecAndCodeExtractor`) and drift engine (`SpecDriftEngine`)
- 3-Strike Exit-0 Verified Patch Compiler (`VerifiedPatchCompiler`)
- Zero-dependency Rust crate (`rust/src/lib.rs`, `specdrift_rs`)

---

## 2. Common Paper Software License Agreement (v1.0) — Cover Page & Commercial Tiers

For all commercial, enterprise, and Control Plane usage outside Section 1, this document serves as the **Cover Page** incorporating by reference the **Common Paper Software License Agreement Standard Terms Version 1.0** (`https://commonpaper.com/standards/software-license-agreement/1.0/`, the *"Standard Terms"*). In the event of any conflict, this Cover Page and the Additional Conditions in Section 3 prevail over the Standard Terms.

### 2.1 Community Seed Grant (`$0/mo`, `< 200` Employees — Free)
Subject to compliance with this Agreement, Licensor grants a **no-cost Community Seed License** for self-hosted internal use of the FastAPI Control Plane (`api.py`) and local `SentinelVault` (`storage.py`) (`SPECDRIFT_ENFORCE_LICENSE=0`) exclusively to:
1. Individual developers, open-source maintainers, and non-profit academic researchers; OR
2. Commercial organizations that, together with all corporate affiliates, employ **strictly fewer than 200 employees** (`< 200` total headcount) AND generate **less than $10M USD** in annual gross revenue, provided the deployment is for internal API governance use only and is **not** resold as a hosted SaaS or multi-tenant compliance gateway.

### 2.2 Commercial Subscriptions (`$59.00/mo` Pro / `$129.00/mo` Enterprise)
A paid commercial subscription (**`$59.00/month` Pro** or **`$129.00/month` Enterprise** per workspace/gateway, provisioned via Merchant-of-Record `/v1/webhooks/mor` with an active `specdrift_live_...` or `specdrift_offline_...` token supplied in header `X-SpecDrift-License` when `SPECDRIFT_ENFORCE_LICENSE=1`) is **mandatory** where ANY of the following applies:
1. **200+ Employee Threshold:** Customer (including parent, subsidiary, or affiliated entities) has **200 or more employees** (`>= 200`) or **`>= $10M USD`** annual gross revenue.
2. **Pro/Enterprise Control Plane & Automated Fix-PR:** Production use of SARIF v2.1.0 CI gating (`include_sarif: true`), automated Fix-PR compilation (`POST /v1/drift/fix-pr`), Paid MCP tool execution (`POST /mcp` `tools/call`), or SHA-256 WORM audit reports (`/v1/telemetry/summary`).
3. **Commercial Multi-Tenant / Managed Hosting:** Offering `specdrift` Control Plane or drift-gating APIs to third parties as a hosted SaaS or embedded governance service.

### 2.3 General Cap Amount (Limitation of Liability)
To the maximum extent permitted by applicable law, Licensor's total cumulative liability arising out of or relating to this Agreement or the Software shall not exceed the **General Cap Amount**, equal to **100% of the subscription fees actually paid by Customer to Licensor (or its Merchant-of-Record) in the twelve (12) months immediately preceding the event giving rise to liability** (or **$100.00 USD** aggregate for `$0` Community Seed or evaluation use).

### 2.4 Enforcement & Fulfillment
- Unlicensed commercial calls to Pro/Enterprise endpoints under `SPECDRIFT_ENFORCE_LICENSE=1` return `HTTP 402 Payment Required`.
- Subscriptions are processed automatically through our **Merchant-of-Record (Paddle; `$59.00/mo` Pro, `$129.00/mo` Enterprise, global VAT/Sales Tax handled automatically)**, which triggers a signed `HMAC-SHA256` webhook (`/v1/webhooks/mor`) to issue an instant `specdrift_live_...` license key with zero manual onboarding.
- Supported verification modes include online key validation (`POST /v1/license/verify`) and offline cryptographically signed tokens (`specdrift_offline_...`) for air-gapped VPCs.

---

## 3. Additional Conditions (API Governance Non-Reliance & `"AS IS"` Disclaimer)

1. **Technical Guardrail Aid Only:** `specdrift` is an automated static analyzer and specification patch compiler. Customer remains solely responsible for reviewing generated OpenAPI, `llms.txt`, and MCP manifests before deploying to production gateways.
2. **Warranty Disclaimer (`"AS IS"`):** THE SOFTWARE IS PROVIDED **`"AS IS"`** AND `"AS AVAILABLE"` WITHOUT WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, OR NON-INFRINGEMENT.
3. **Exclusion of Consequential Damages:** IN NO EVENT SHALL LICENSOR BE LIABLE FOR ANY **API DOWNTIME, BROKEN CLIENT INTEGRATIONS, LOST PROFITS, LOST REVENUE, OR INDIRECT, INCIDENTAL, SPECIAL, OR CONSEQUENTIAL DAMAGES**, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

---

## 4. Attribution (`CC BY 4.0`)

The Commercial Cover Page framework in Section 2 incorporates the **Common Paper Software License Agreement Standard Terms Version 1.0** by **Common Paper, Inc.** (`https://commonpaper.com`), licensed under **CC BY 4.0** (`https://creativecommons.org/licenses/by/4.0/`). Sections 1, 2.1-2.4, and 3 constitute Licensor's Cover Page selections and Additional Conditions.
