"""SQLite WAL WORM Telemetry Vault, MoR Webhook Idempotency, and Offline License Tokens."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from specdrift.models import DriftReport, PatchVerdict, TelemetrySummary

_GENESIS_HASH = "0" * 64
_OFFLINE_PREFIX = "specdrift_offline_"
_LIVE_PREFIX = "specdrift_live_"


def mint_offline_license_token(
    org: str,
    tier: str,
    exp_epoch: int,
    signing_secret: str,
) -> str:
    """Mint an offline-verifiable signed license token for air-gapped VPC deployments."""
    payload = json.dumps({"org": org, "tier": tier, "exp": exp_epoch}, separators=(",", ":"), sort_keys=True)
    b64 = base64.urlsafe_b64encode(payload.encode()).decode("ascii").rstrip("=")
    sig = hmac.new(signing_secret.encode(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{_OFFLINE_PREFIX}{b64}.{sig}"


def verify_offline_license_token(
    token: str,
    signing_secret: str,
    now_epoch: int | None = None,
) -> bool:
    """Verify an offline signed license token without network or database calls."""
    if not token or not token.startswith(_OFFLINE_PREFIX):
        return False
    body = token[len(_OFFLINE_PREFIX) :]
    if "." not in body:
        return False
    b64, sig = body.rsplit(".", 1)
    expected_sig = hmac.new(signing_secret.encode(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig):
        return False

    padded = b64 + "=" * (-len(b64) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode())
    except Exception:
        return False

    exp = claims.get("exp")
    if not isinstance(exp, int):
        return False
    current = int(time.time()) if now_epoch is None else now_epoch
    return exp > current


class SentinelVault:
    """SQLite WAL storage with SHA-256 WORM hash-chaining and MoR license provisioning."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        with contextlib.suppress(OSError):
            os.chmod(self.db_path, 0o600)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    findings_count INTEGER NOT NULL,
                    drift_score REAL NOT NULL,
                    verdict TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_events (
                    event_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    customer_email TEXT NOT NULL,
                    plan_tier TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    api_token TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active'
                );
                """
            )

    @staticmethod
    def _compute_worm_hash(
        created_at: str,
        filename: str,
        findings_count: int,
        drift_score: float,
        verdict: str,
        prev_hash: str,
    ) -> str:
        payload = f"{created_at}|{filename}|{findings_count}|{drift_score:.2f}|{verdict}|{prev_hash}"
        return hashlib.sha256(payload.encode()).hexdigest()

    def record_scan(self, report: DriftReport, verdict: PatchVerdict | None = None) -> str:
        """Append a WORM hash-chained drift scan or patch event to SQLite WAL."""
        created_at = datetime.now(UTC).isoformat()
        verdict_str = verdict.value if verdict is not None else "SCAN_ONLY"
        findings_count = len(report.findings)
        with contextlib.closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = str(row["event_hash"]) if row is not None else _GENESIS_HASH
            event_hash = self._compute_worm_hash(
                created_at=created_at,
                filename=report.filename,
                findings_count=findings_count,
                drift_score=report.drift_score,
                verdict=verdict_str,
                prev_hash=prev_hash,
            )
            conn.execute(
                """
                INSERT INTO audit_events (
                    created_at, filename, findings_count, drift_score, verdict, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (created_at, report.filename, findings_count, report.drift_score, verdict_str, prev_hash, event_hash),
            )
        return event_hash

    def verify_worm_chain(self) -> bool:
        """Verify cryptographic continuity of every audit event in the WORM chain."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT created_at, filename, findings_count, drift_score, verdict, prev_hash, event_hash
                FROM audit_events
                ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = _GENESIS_HASH
        for row in rows:
            if str(row["prev_hash"]) != expected_prev:
                return False
            recomputed = self._compute_worm_hash(
                created_at=str(row["created_at"]),
                filename=str(row["filename"]),
                findings_count=int(row["findings_count"]),
                drift_score=float(row["drift_score"]),
                verdict=str(row["verdict"]),
                prev_hash=expected_prev,
            )
            if recomputed != str(row["event_hash"]):
                return False
            expected_prev = recomputed
        return True

    def get_summary(self) -> TelemetrySummary:
        """Aggregate scan counts, patch verdicts, and WORM integrity from SQLite WAL."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute("SELECT findings_count, verdict FROM audit_events").fetchall()

        total_findings = sum(int(row["findings_count"]) for row in rows)
        verified = sum(1 for row in rows if str(row["verdict"]) == PatchVerdict.VERIFIED_EXIT_0_READY.value)
        abstained = sum(1 for row in rows if str(row["verdict"]) == PatchVerdict.ABSTAINED_VALIDATION_FAILED.value)
        return TelemetrySummary(
            total_scans=len(rows),
            total_findings=total_findings,
            patches_verified=verified,
            patches_abstained=abstained,
            worm_chain_valid=self.verify_worm_chain(),
        )

    def record_webhook_event(
        self,
        event_id: str,
        customer_email: str,
        plan_tier: str,
        amount_cents: int,
        event_type: str = "subscription.activated",
        target_token: str | None = None,
    ) -> dict[str, Any]:
        """Idempotently provision or revoke a commercial license key from a MoR webhook."""
        with contextlib.closing(self._connect()) as conn, conn:
            existing = conn.execute(
                "SELECT event_id, event_type, customer_email, plan_tier, amount_cents, api_token, status "
                "FROM webhook_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if existing is not None:
                return {
                    "event_id": str(existing["event_id"]),
                    "event_type": str(existing["event_type"]),
                    "customer_email": str(existing["customer_email"]),
                    "plan_tier": str(existing["plan_tier"]),
                    "amount_cents": int(existing["amount_cents"]),
                    "api_token": str(existing["api_token"]),
                    "status": str(existing["status"]),
                    "idempotent_replay": True,
                }

            token, status = self._apply_webhook_mutation(conn, event_type, customer_email, target_token)
            received_at = datetime.now(UTC).isoformat()
            conn.execute(
                """
                INSERT INTO webhook_events (
                    event_id, received_at, event_type, customer_email, plan_tier, amount_cents, api_token, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, received_at, event_type, customer_email, plan_tier, amount_cents, token, status),
            )
            return {
                "event_id": event_id,
                "event_type": event_type,
                "customer_email": customer_email,
                "plan_tier": plan_tier,
                "amount_cents": amount_cents,
                "api_token": token,
                "status": status,
                "idempotent_replay": False,
            }

    @staticmethod
    def _apply_webhook_mutation(
        conn: sqlite3.Connection,
        event_type: str,
        customer_email: str,
        target_token: str | None,
    ) -> tuple[str, str]:
        if event_type in {"subscription.canceled", "subscription.past_due"}:
            if target_token:
                conn.execute("UPDATE webhook_events SET status = 'revoked' WHERE api_token = ?", (target_token,))
            else:
                conn.execute("UPDATE webhook_events SET status = 'revoked' WHERE customer_email = ?", (customer_email,))
            return (target_token or ""), "revoked"
        return f"{_LIVE_PREFIX}{secrets.token_hex(16)}", "active"

    def verify_license_token(self, token: str, signing_secret: str | None = None) -> bool:
        """Verify either an online provisioned key or an offline signed VPC token."""
        if not token:
            return False
        if signing_secret and token.startswith(_OFFLINE_PREFIX):
            return verify_offline_license_token(token, signing_secret=signing_secret)
        if not token.startswith(_LIVE_PREFIX):
            return False
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT api_token, status FROM webhook_events WHERE api_token = ? AND status = 'active'",
                (token,),
            ).fetchone()
        if row is None:
            return False
        return hmac.compare_digest(str(row["api_token"]), token)
