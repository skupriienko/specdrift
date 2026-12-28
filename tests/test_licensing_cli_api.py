"""Tests for SQLite WORM vault, MoR webhooks, offline licensing, FastAPI Control Plane, and CLI."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
import warnings
from pathlib import Path

from specdrift.api import create_app
from specdrift.cli import main as cli_main
from specdrift.storage import (
    SentinelVault,
    mint_offline_license_token,
    verify_offline_license_token,
)

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    from fastapi.testclient import TestClient


def test_offline_license_mint_and_verify_expiry() -> None:
    secret = "test-signing-secret"
    future_exp = int(time.time()) + 3600
    past_exp = int(time.time()) - 10
    valid_token = mint_offline_license_token(org="acme", tier="pro-59", exp_epoch=future_exp, signing_secret=secret)
    expired_token = mint_offline_license_token(org="acme", tier="pro-59", exp_epoch=past_exp, signing_secret=secret)

    assert valid_token.startswith("specdrift_offline_")
    assert verify_offline_license_token(valid_token, signing_secret=secret)
    assert not verify_offline_license_token(expired_token, signing_secret=secret)
    assert not verify_offline_license_token(valid_token + "tamper", signing_secret=secret)


def test_vault_worm_chain_detects_tampering(tmp_path: Path) -> None:
    from specdrift.drift_engine import SpecDriftEngine

    db_path = tmp_path / "vault.db"
    vault = SentinelVault(db_path)
    report = SpecDriftEngine().scan(
        code="from fastapi import FastAPI\napp = FastAPI()\n" + "@app.get('/a')\ndef a(): return {}\n",
        openapi_doc={"openapi": "3.1.0", "info": {"title": "T", "version": "1.0.0"}, "paths": {}},
    )
    vault.record_scan(report)
    vault.record_scan(report)
    assert vault.verify_worm_chain() is True

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE audit_events SET findings_count = 999 WHERE id = 1")
        conn.commit()
    finally:
        conn.close()

    assert vault.verify_worm_chain() is False


def test_mor_webhook_provisions_and_revokes_license(tmp_path: Path) -> None:
    webhook_secret = "whsec_test_123"
    app = create_app(
        db_path=tmp_path / "api.db",
        webhook_secret=webhook_secret,
        signing_secret="sign_test_123",
        require_license_for_pro=True,
    )
    client = TestClient(app)

    # Free scan works without license, SARIF requires Pro (402)
    code = "from fastapi import FastAPI\napp = FastAPI()\n" + "@app.get('/x')\ndef x(): return {}\n"
    free_resp = client.post("/v1/drift/scan", json={"code": code, "include_sarif": False})
    assert free_resp.status_code == 200

    gated_resp = client.post("/v1/drift/scan", json={"code": code, "include_sarif": True})
    assert gated_resp.status_code == 402

    # Provision license via signed Paddle/MoR webhook
    body = json.dumps(
        {
            "event_id": "evt_001",
            "event_type": "subscription.activated",
            "customer_email": "cto@example.com",
            "plan_tier": "pro-59",
            "amount_cents": 5900,
        }
    ).encode()
    sig = hmac.new(webhook_secret.encode(), body, hashlib.sha256).hexdigest()
    wh_resp = client.post("/v1/webhooks/mor", content=body, headers={"X-MoR-Signature": sig})
    assert wh_resp.status_code == 200
    token = wh_resp.json()["api_token"]
    assert token.startswith("specdrift_live_")

    # Replay is idempotent
    replay_resp = client.post("/v1/webhooks/mor", content=body, headers={"X-MoR-Signature": sig})
    assert replay_resp.status_code == 200
    assert replay_resp.json()["idempotent_replay"] is True

    # Licensed SARIF & fix-pr succeed
    sarif_resp = client.post(
        "/v1/drift/scan",
        json={"code": code, "include_sarif": True},
        headers={"X-SpecDrift-License": token},
    )
    assert sarif_resp.status_code == 200
    assert "sarif" in sarif_resp.json()

    fix_resp = client.post(
        "/v1/drift/fix-pr",
        json={"code": code},
        headers={"X-SpecDrift-License": token},
    )
    assert fix_resp.status_code == 200
    assert fix_resp.json()["verdict"] == "VERIFIED_EXIT_0_READY"

    # Cancellation revokes token
    cancel_body = json.dumps(
        {
            "event_id": "evt_002",
            "event_type": "subscription.canceled",
            "customer_email": "cto@example.com",
            "plan_tier": "pro-59",
            "amount_cents": 0,
            "api_token": token,
        }
    ).encode()
    cancel_sig = hmac.new(webhook_secret.encode(), cancel_body, hashlib.sha256).hexdigest()
    cancel_resp = client.post("/v1/webhooks/mor", content=cancel_body, headers={"X-MoR-Signature": cancel_sig})
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == "revoked"

    revoked_resp = client.post(
        "/v1/drift/scan",
        json={"code": code, "include_sarif": True},
        headers={"X-SpecDrift-License": token},
    )
    assert revoked_resp.status_code == 402


def test_paddle_signature_header_verification(tmp_path: Path) -> None:
    webhook_secret = "paddle_secret_abc"
    app = create_app(db_path=tmp_path / "paddle.db", webhook_secret=webhook_secret, require_license_for_pro=True)
    client = TestClient(app)

    raw_body = json.dumps({"event_id": "pad_1", "customer_email": "a@example.com", "plan_tier": "ent-129"}).encode()
    ts = "1730000000"
    h1 = hmac.new(webhook_secret.encode(), f"{ts}:".encode() + raw_body, hashlib.sha256).hexdigest()
    resp = client.post("/v1/webhooks/mor", content=raw_body, headers={"Paddle-Signature": f"ts={ts};h1={h1}"})
    assert resp.status_code == 200
    assert resp.json()["api_token"].startswith("specdrift_live_")


def test_mcp_jsonrpc_list_and_call(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "mcp.db", require_license_for_pro=False)
    client = TestClient(app)

    list_resp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert list_resp.status_code == 200
    names = {t["name"] for t in list_resp.json()["result"]["tools"]}
    assert names == {"specdrift_scan", "specdrift_compile_patch"}

    call_resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "specdrift_scan",
                "arguments": {
                    "code": "from fastapi import FastAPI\napp = FastAPI()\n" + "@app.get('/m')\ndef m(): return {}\n",
                    "openapi_doc": {"openapi": "3.1.0", "info": {"title": "M", "version": "1.0.0"}, "paths": {}},
                },
            },
        },
    )
    assert call_resp.status_code == 200
    assert call_resp.json()["result"]["drift_score"] > 0.0


def test_cli_scan_fix_and_benchmark(tmp_path: Path) -> None:
    code_file = tmp_path / "app.py"
    code_file.write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n" + "@app.get('/cli')\ndef cli(): return {}\n",
        encoding="utf-8",
    )
    openapi_file = tmp_path / "openapi.json"
    openapi_file.write_text(
        json.dumps({"openapi": "3.1.0", "info": {"title": "CLI", "version": "1.0.0"}, "paths": {}}),
        encoding="utf-8",
    )

    rc_drift = cli_main(["scan", "--code", str(code_file), "--openapi", str(openapi_file), "--fail-on-drift", "--json"])
    assert rc_drift == 1

    rc_fix = cli_main(["fix", "--code", str(code_file), "--openapi", str(openapi_file), "--json"])
    assert rc_fix == 0

    rc_bench = cli_main(["benchmark", "--samples", "20", "--json"])
    assert rc_bench == 0


def test_cli_verify_license_command() -> None:
    secret = "cli-secret"
    token = mint_offline_license_token("org", "pro-59", int(time.time()) + 600, secret)
    assert cli_main(["verify-license", "--token", token, "--secret", secret]) == 0
    assert cli_main(["verify-license", "--token", "bad_token", "--secret", secret]) == 1
