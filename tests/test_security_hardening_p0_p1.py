# SPDX-License-Identifier: Apache-2.0
"""Security hardening & remediation unit tests for OLP PMNM 2026 audit findings (P0-1..P0-4, P1-1..P1-4)."""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import types
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.auth import AuthContext, decode_bearer_claims, get_auth_context
from app.main import app

REPO_ROOT = Path(__file__).resolve().parent.parent
backend_client = TestClient(app)

_VALID_RSA_PRIV = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_VALID_RSA_PUB = _VALID_RSA_PRIV.public_key()
_ATTACKER_RSA_PRIV = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _sign_rs256(payload: dict[str, Any], priv_key: Any = _VALID_RSA_PRIV) -> str:
    body = {
        "iss": "http://keycloak:8080/realms/itasset-core",
        "exp": int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp()),
        **payload,
    }
    return jwt.encode(body, priv_key, algorithm="RS256", headers={"kid": "test-kid"})


def _load_plugin_module(module_name: str, rel_path: str, stub_modules: list[str] | None = None) -> Any:
    """Load a hyphenated plugin main.py cleanly without requiring optional plugin-only packages."""
    inserted: list[str] = []
    for mod_name in stub_modules or []:
        if mod_name not in sys.modules:
            stub = types.ModuleType(mod_name)
            if mod_name == "docker":
                errors_mod = types.ModuleType("docker.errors")
                errors_mod.DockerException = type("DockerException", (Exception,), {})
                errors_mod.APIError = type("APIError", (Exception,), {})
                errors_mod.ImageNotFound = type("ImageNotFound", (Exception,), {})
                errors_mod.NotFound = type("NotFound", (Exception,), {})
                stub.errors = errors_mod
                stub.DockerClient = MagicMock
                stub.from_env = MagicMock()
                sys.modules["docker.errors"] = errors_mod
                inserted.append("docker.errors")
            elif mod_name == "fastembed":
                stub.TextEmbedding = MagicMock()
            elif mod_name == "qdrant_client":
                stub.QdrantClient = MagicMock()
            sys.modules[mod_name] = stub
            inserted.append(mod_name)

    try:
        spec = importlib.util.spec_from_file_location(module_name, REPO_ROOT / rel_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for mod_name in inserted:
            sys.modules.pop(mod_name, None)


# ============================================================================
# P0-1: Independent RS256 Signature Verification & Fail-Closed DB User Lookup
# ============================================================================


def test_p0_1_rejects_forged_jwt_signed_with_wrong_rsa_key():
    forged = _sign_rs256(
        {"sub": "kc-admin", "preferred_username": "admin01", "realm_access": {"roles": ["IT_Admin"]}},
        priv_key=_ATTACKER_RSA_PRIV,
    )
    with patch("app.auth._get_signing_key", return_value=_VALID_RSA_PUB):
        with pytest.raises(HTTPException) as exc_info:
            decode_bearer_claims(f"Bearer {forged}")
    assert exc_info.value.status_code == 401


def test_p0_1_rejects_unsigned_alg_none_jwt():
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "attacker",
                    "preferred_username": "admin01",
                    "iss": "http://keycloak:8080/realms/itasset-core",
                    "realm_access": {"roles": ["IT_Admin"]},
                }
            ).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    unsigned_token = f"{header}.{payload}."
    with patch("app.auth._get_signing_key", return_value=_VALID_RSA_PUB):
        with pytest.raises(HTTPException) as exc_info:
            decode_bearer_claims(f"Bearer {unsigned_token}")
    assert exc_info.value.status_code == 401


def test_p0_1_rejects_hs256_algorithm_confusion_jwt():
    hs_token = jwt.encode(
        {
            "sub": "attacker",
            "iss": "http://keycloak:8080/realms/itasset-core",
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp()),
        },
        "some-symmetric-secret",
        algorithm="HS256",
    )
    with patch("app.auth._get_signing_key", return_value=_VALID_RSA_PUB):
        with pytest.raises(HTTPException) as exc_info:
            decode_bearer_claims(f"Bearer {hs_token}")
    assert exc_info.value.status_code == 401


def test_p0_1_rejects_untrusted_issuer():
    bad_iss_token = _sign_rs256({"sub": "u1", "iss": "https://evil.example.com/realms/fake"})
    with patch("app.auth._get_signing_key", return_value=_VALID_RSA_PUB):
        with pytest.raises(HTTPException) as exc_info:
            decode_bearer_claims(f"Bearer {bad_iss_token}")
    assert exc_info.value.status_code == 401


def test_p0_1_fail_closed_403_when_user_not_registered_in_db():
    valid_token = _sign_rs256(
        {
            "sub": "kc-unknown-user",
            "preferred_username": "ghost_user",
            "realm_access": {"roles": ["IT_Admin"]},
        }
    )

    @contextmanager
    def _empty_db_conn(*_args: Any, **_kwargs: Any):
        cur = MagicMock()
        cur.fetchone.return_value = None
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    with patch("app.auth._get_signing_key", return_value=_VALID_RSA_PUB), patch(
        "app.auth.psycopg.connect", _empty_db_conn
    ):
        with pytest.raises(HTTPException) as exc_info:
            get_auth_context(authorization=f"Bearer {valid_token}")
    assert exc_info.value.status_code == 403


# ============================================================================
# P0-2 & P0-3: Per-Service Plugin Auth, Poka-yoke Quotas & Sandbox Hardening
# ============================================================================


def test_p0_2_iam_plugin_requires_webhook_secret_and_deduplicates_event_id(monkeypatch):
    iam_mod = _load_plugin_module("plugin_iam_test", "plugins/iam-lifecycle/main.py")
    monkeypatch.setenv("IAM_WEBHOOK_SECRET", "iam-secret-test-value")
    iam_client = TestClient(iam_mod.app)

    payload = {"event_id": "evt-001", "payload": {"user_id": "u-1", "username": "alice"}}

    # Missing secret -> 401
    r_missing = iam_client.post("/webhooks/hr-offboard", json=payload)
    assert r_missing.status_code == 401

    # Wrong secret -> 403
    r_wrong = iam_client.post(
        "/webhooks/hr-offboard",
        json=payload,
        headers={"X-DXOS-Webhook-Secret": "wrong-secret"},
    )
    assert r_wrong.status_code == 403

    # Replay protection: valid secret succeeds once, second call returns duplicate_ignored
    with patch.object(
        iam_mod,
        "_disable_and_logout_keycloak_user",
        new=AsyncMock(return_value={"keycloak_user_id": "kc-1", "enabled": False, "sessions_revoked": True}),
    ), patch.object(
        iam_mod,
        "_mark_assets_orphaned_via_backend",
        new=AsyncMock(return_value={"updated_count": 2, "audit_hash": "abc"}),
    ), patch.object(
        iam_mod,
        "_send_n8n_alert",
        new=AsyncMock(return_value={"status": "skipped"}),
    ):
        r_ok = iam_client.post(
            "/webhooks/hr-offboard",
            json=payload,
            headers={"X-DXOS-Webhook-Secret": "iam-secret-test-value"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["status"] == "completed"

        r_dup = iam_client.post(
            "/webhooks/hr-offboard",
            json=payload,
            headers={"X-DXOS-Webhook-Secret": "iam-secret-test-value"},
        )
        assert r_dup.status_code == 200
        assert r_dup.json()["status"] == "already_processed"


def test_p0_2_and_p0_3_provisioner_auth_quotas_force_sweep_and_hardening(monkeypatch):
    prov_mod = _load_plugin_module(
        "plugin_infra_test",
        "plugins/infra-provisioner/main.py",
        stub_modules=["docker"],
    )
    monkeypatch.setenv("PROVISIONER_WEBHOOK_SECRET", "prov-secret-test")
    monkeypatch.setenv("PROVISIONER_ADMIN_TOKEN", "prov-admin-test")
    monkeypatch.setenv("ALLOW_FORCE_SWEEP", "false")
    prov_client = TestClient(prov_mod.app)

    # 1) Missing secret -> 401
    r_unauth = prov_client.post("/webhooks/provision-approved", json={"payload": {"asset_id": "a1"}})
    assert r_unauth.status_code == 401

    # 2) Poka-yoke bounds enforced independently at provisioner (cpu > 4 -> 422)
    r_over_quota = prov_client.post(
        "/webhooks/provision-approved",
        json={"payload": {"asset_id": "a1", "cpu_limit": 16, "memory_mb": 512, "ttl_days": 7}},
        headers={"X-DXOS-Webhook-Secret": "prov-secret-test"},
    )
    assert r_over_quota.status_code == 422

    # 3) force_all_expired=true blocked by default (ALLOW_FORCE_SWEEP=false) -> 403
    r_force_denied = prov_client.post(
        "/jobs/sweep-expired?force_all_expired=true",
        headers={"X-DXOS-Webhook-Secret": "prov-secret-test"},
    )
    assert r_force_denied.status_code == 403

    # 4) Verify hardened Docker container flags & sandbox network isolation
    fake_container = MagicMock()
    fake_container.id = "abcdef1234567890"
    fake_docker = MagicMock()
    fake_docker.containers.list.return_value = []
    fake_docker.containers.run.return_value = fake_container

    with patch.object(prov_mod, "_get_docker_client", return_value=fake_docker), patch.object(
        prov_mod, "_notify_backend_provisioned", new=AsyncMock(return_value={"status": "ok"})
    ):
        r_prov = prov_client.post(
            "/webhooks/provision-approved",
            json={
                "payload": {
                    "asset_id": "asset-uuid-01",
                    "request_id": "req-uuid-01",
                    "asset_name": "eng-sandbox-01",
                    "owner": "staff01",
                    "cpu_limit": 1.0,
                    "memory_mb": 256,
                    "ttl_days": 3,
                }
            },
            headers={"X-DXOS-Webhook-Secret": "prov-secret-test"},
        )
    assert r_prov.status_code == 200
    run_kwargs = fake_docker.containers.run.call_args.kwargs
    assert run_kwargs["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in run_kwargs["security_opt"]
    assert run_kwargs["pids_limit"] == 64
    assert run_kwargs["read_only"] is True
    assert run_kwargs["network"] == "dxos-sandbox-net"
    assert run_kwargs["user"] == "101:101"

    # 5) Idempotent reclaim-sandbox when container already absent -> verified=True
    with patch.object(prov_mod, "_get_docker_client", return_value=fake_docker):
        fake_docker.containers.get.side_effect = prov_mod.NotFound("gone")
        r_reclaim = prov_client.post(
            "/webhooks/reclaim-sandbox",
            json={"asset_id": "asset-uuid-01", "container_id": "missing123", "reason": "finops"},
            headers={"X-DXOS-Webhook-Secret": "prov-secret-test"},
        )
    assert r_reclaim.status_code == 200
    assert r_reclaim.json()["verified"] is True
    assert r_reclaim.json()["status"] == "already_removed"


# ============================================================================
# P1-1 & P1-2: FinOps NOW() Telemetry Freshness/Coverage & Honest RAG Fallback
# ============================================================================


def test_p1_1_telemetry_window_rejects_stale_and_recent_spike_and_accepts_fresh_idle(monkeypatch):
    finops_mod = _load_plugin_module(
        "plugin_finops_test",
        "plugins/finops-ai/main.py",
        stub_modules=["fastembed", "qdrant_client"],
    )
    now = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)

    # Case A: Fresh 14-day low-CPU telemetry -> eligible=True
    fresh_idle_samples = [(now - timedelta(days=d), 1.2) for d in range(14)]
    res_ok = finops_mod.evaluate_idle_telemetry_window(fresh_idle_samples, now=now)
    assert res_ok["eligible"] is True
    assert res_ok["active_days"] == 14

    # Case B: Historical-only stale telemetry (ended 10 days ago) -> rejected!
    stale_samples = [(now - timedelta(days=10 + d), 0.5) for d in range(14)]
    res_stale = finops_mod.evaluate_idle_telemetry_window(stale_samples, now=now)
    assert res_stale["eligible"] is False
    assert res_stale["reason"] == "stale_telemetry"

    # Case C: Low 14-day average BUT woke up in last 24h (CPU = 45%) -> rejected!
    spike_samples = [(now - timedelta(days=d), 0.5) for d in range(1, 14)] + [(now - timedelta(hours=2), 45.0)]
    res_spike = finops_mod.evaluate_idle_telemetry_window(spike_samples, now=now)
    assert res_spike["eligible"] is False
    assert res_spike["reason"] == "recent_cpu_activity_detected"

    # Case D: Insufficient coverage (only 5 distinct days in trailing 14d) -> rejected!
    sparse_samples = [(now - timedelta(days=d), 0.8) for d in range(5)]
    res_sparse = finops_mod.evaluate_idle_telemetry_window(sparse_samples, now=now)
    assert res_sparse["eligible"] is False
    assert res_sparse["reason"] == "insufficient_day_coverage"

    # Case E: /analyze requires FINOPS_INTERNAL_TOKEN (P0-2)
    monkeypatch.setenv("FINOPS_INTERNAL_TOKEN", "finops-secret-test")
    finops_client = TestClient(finops_mod.app)
    assert finops_client.post("/analyze").status_code == 401
    assert finops_client.post("/analyze", headers={"X-Service-Token": "wrong"}).status_code == 403


def test_p1_2_rag_offline_does_not_fabricate_policy_citation():
    finops_mod = _load_plugin_module(
        "plugin_finops_rag_test",
        "plugins/finops-ai/main.py",
        stub_modules=["fastembed", "qdrant_client"],
    )
    with patch.object(finops_mod, "get_embedder", side_effect=RuntimeError("Qdrant/FastEmbed offline")):
        rag_ctx = finops_mod._query_policy_rag("zombie VM CPU below 5 percent")
    assert rag_ctx["rag_verified"] is False
    assert rag_ctx["citation"] is None
    assert rag_ctx["sources"] == []

    fake_http = MagicMock()
    fake_http.post.side_effect = RuntimeError("Ollama offline")
    rationale, model = finops_mod._generate_rationale(
        fake_http,
        {
            "recommendation_type": "TERMINATE_IDLE",
            "asset_tag": "az-vm-001",
            "evidence": "CPU avg 0.5% across 14 days",
            "estimated_monthly_savings": 100.0,
            "current_monthly_cost": 100.0,
        },
        rag_ctx,
    )
    assert "Chưa xác minh được trích dẫn quy chế" in rationale
    assert "FINOPS-IDLE-RESOURCES" not in rationale
    assert model.endswith("+fallback")


# ============================================================================
# P1-3: FinOps Execute Saga / Reconciliation (No DB vs Docker Divergence)
# ============================================================================


def _finops_ctx() -> AuthContext:
    return AuthContext(
        user_id="22222222-2222-2222-2222-222222222222",
        keycloak_sub="kc-finops-01",
        username="finops01",
        role="FinOps",
        roles=["FinOps"],
        department_id="33333333-3333-3333-3333-333333333333",
    )


def test_p1_3_finops_execute_saga_aborts_db_update_on_provisioner_failure():
    rec_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    asset_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    executed_sqls: list[str] = []

    @contextmanager
    def _fake_db(*_args: Any, **_kwargs: Any):
        cur = MagicMock()

        def _exec(sql: str, params: Any = None):
            executed_sqls.append(" ".join(sql.split()))

        cur.execute.side_effect = _exec
        cur.fetchone.side_effect = [
            {
                "id": rec_id,
                "asset_id": asset_id,
                "recommendation_type": "TERMINATE_IDLE",
                "estimated_monthly_savings": 25.0,
                "status": "OPEN",
            },
            {
                "id": asset_id,
                "asset_tag": "sbx-001",
                "asset_type": "SANDBOX_CONTAINER",
                "status": "PROVISIONED",
                "serial_or_external_id": "deadbeef1234",
                "specs": {"container_id": "deadbeef1234"},
            },
        ]
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    app.dependency_overrides[get_auth_context] = _finops_ctx
    try:
        with patch("app.main.psycopg.connect", _fake_db), patch(
            "app.main._reclaim_docker_sandbox", side_effect=RuntimeError("provisioner unreachable")
        ):
            resp = backend_client.post(f"/api/v1/finops/execute/{rec_id}")
    finally:
        app.dependency_overrides.clear()

    assert resp.status_code == 502
    assert not any("UPDATE finops_recommendations" in s for s in executed_sqls)
    assert not any("UPDATE assets SET status = 'REVOKED'" in s for s in executed_sqls)
    assert any("INSERT INTO asset_audit_trail" in s for s in executed_sqls)


def test_p1_3_finops_execute_saga_succeeds_for_verified_docker_and_simulated_cloud():
    rec_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    asset_id = "dddddddd-dddd-dddd-dddd-dddddddddddd"

    @contextmanager
    def _fake_db_docker(*_args: Any, **_kwargs: Any):
        cur = MagicMock()
        cur.fetchone.side_effect = [
            {
                "id": rec_id,
                "asset_id": asset_id,
                "recommendation_type": "TERMINATE_IDLE",
                "estimated_monthly_savings": 25.0,
                "status": "OPEN",
            },
            {
                "id": asset_id,
                "asset_tag": "sbx-002",
                "asset_type": "SANDBOX_CONTAINER",
                "status": "PROVISIONED",
                "serial_or_external_id": "cafe12345678",
                "specs": {"container_id": "cafe12345678"},
            },
            {"current_hash": "hash-docker-ok"},
        ]
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    @contextmanager
    def _fake_db_cloud(*_args: Any, **_kwargs: Any):
        cur = MagicMock()
        cur.fetchone.side_effect = [
            {
                "id": rec_id,
                "asset_id": asset_id,
                "recommendation_type": "TERMINATE_IDLE",
                "estimated_monthly_savings": 540.93,
                "status": "OPEN",
            },
            {
                "id": asset_id,
                "asset_tag": "az-vm-001",
                "asset_type": "CLOUD_VM",
                "status": "PROVISIONED",
                "serial_or_external_id": "Standard_D13_v2",
                "specs": {"provider": "azure"},
            },
            {"current_hash": "hash-cloud-ok"},
        ]
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    app.dependency_overrides[get_auth_context] = _finops_ctx
    try:
        with patch("app.main.psycopg.connect", _fake_db_docker), patch(
            "app.main._reclaim_docker_sandbox",
            return_value={"status": "reclaimed", "verified": True},
        ):
            r_docker = backend_client.post(f"/api/v1/finops/execute/{rec_id}")
        assert r_docker.status_code == 200
        assert r_docker.json()["remediation_mode"] == "DOCKER_CONTAINER_TERMINATED"
        assert r_docker.json()["infra_verified"] is True

        with patch("app.main.psycopg.connect", _fake_db_cloud):
            r_cloud = backend_client.post(f"/api/v1/finops/execute/{rec_id}")
        assert r_cloud.status_code == 200
        assert r_cloud.json()["remediation_mode"] == "SIMULATED_CLOUD_ASSET"
        assert r_cloud.json()["infra_verified"] is False
    finally:
        app.dependency_overrides.clear()


# ============================================================================
# P1-4: /health & /ready Return HTTP 503 When PostgreSQL Fails, /livez -> 200
# ============================================================================


def test_p1_4_health_and_ready_return_503_when_db_down_and_livez_returns_200():
    assert backend_client.get("/livez").status_code == 200

    with patch("app.main._check_database_ready", return_value=False):
        r_health = backend_client.get("/health")
        r_ready = backend_client.get("/ready")
    assert r_health.status_code == 503
    assert r_health.json()["status"] == "degraded"
    assert r_health.json()["database_connected"] is False
    assert r_ready.status_code == 503

    with patch("app.main._check_database_ready", return_value=True):
        r_ok = backend_client.get("/health")
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "ok"
    assert r_ok.json()["database_connected"] is True
