# SPDX-License-Identifier: Apache-2.0
"""Unit tests covering all 4 DX-OS technical principles (Mục 4 Đề thi OLP 2026):
  (i)   Hot/Warm/Cold Data Lifecycle & MinIO Cold Lakehouse Archive
  (ii)  IT/OT Convergence & ETSI NGSI-LD 1.8 Digital Twin API
  (iii) Data Governance, OpenLineage Graph & Live Data Quality Metrics
  (iv)  Edge Malware Quarantine (ClamAV INSTREAM + EICAR/Magic-Byte Guard)
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.auth import AuthContext, get_auth_context
from app.main import app
from app.routers.dxos_principles import _EICAR_SIGNATURE, scan_payload_bytes

client = TestClient(app)


def _admin_ctx() -> AuthContext:
    return AuthContext(
        user_id="11111111-1111-1111-1111-111111111111",
        keycloak_sub="kc-admin-01",
        username="admin01",
        role="IT_Admin",
        roles=["IT_Admin"],
        department_id="22222222-2222-2222-2222-222222222222",
    )


def _staff_ctx() -> AuthContext:
    return AuthContext(
        user_id="33333333-3333-3333-3333-333333333333",
        keycloak_sub="kc-staff-01",
        username="staff01",
        role="Staff",
        roles=["Staff"],
        department_id="22222222-2222-2222-2222-222222222222",
    )


# ---------------------------------------------------------------------------
# Principle (i): Cold Data Lakehouse Archiver (MinIO datalake-cold)
# ---------------------------------------------------------------------------


def test_principle_1_cold_datalake_archive_uploads_gzip_and_sha256_manifest():
    @contextmanager
    def _fake_db(*_args: Any, **_kwargs: Any):
        cur = MagicMock()
        cur.fetchall.side_effect = [
            [
                {
                    "id": "m1",
                    "asset_tag": "az-vm-001",
                    "metric_name": "cpu_utilization_percent",
                    "metric_value": 0.42,
                    "unit": "percent",
                    "recorded_at": "2026-11-15T00:00:00Z",
                }
            ],
            [
                {
                    "id": "a1",
                    "actor_username": "admin01",
                    "action": "SANDBOX_PROVISIONED",
                    "entity_type": "asset",
                    "entity_id": "az-vm-001",
                    "previous_hash": "0" * 64,
                    "current_hash": "a" * 64,
                    "created_at": "2026-11-15T00:00:00Z",
                }
            ],
        ]
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    fake_minio = MagicMock()
    fake_minio.bucket_exists.return_value = True

    app.dependency_overrides[get_auth_context] = _admin_ctx
    try:
        with patch("app.routers.dxos_principles.psycopg.connect", _fake_db), patch(
            "app.routers.dxos_principles._build_minio_client", return_value=fake_minio
        ):
            resp = client.post("/api/v1/datalake/archive", json={"older_than_days": 14, "include_audit_trail": True})
    finally:
        app.dependency_overrides.clear()

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "archived"
    assert data["bucket"] == "datalake-cold"
    assert len(data["manifest_sha256"]) == 64
    assert len(data["objects"]) == 2
    assert fake_minio.put_object.call_count == 3  # telemetry.gz + audit.gz + manifest.json


def test_principle_1_cold_datalake_archive_forbids_staff():
    app.dependency_overrides[get_auth_context] = _staff_ctx
    try:
        resp = client.post("/api/v1/datalake/archive", json={"older_than_days": 14})
    finally:
        app.dependency_overrides.clear()
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# Principle (ii): IT/OT Convergence — ETSI NGSI-LD 1.8 Digital Twin API
# ---------------------------------------------------------------------------


def test_principle_2_ngsi_ld_entities_returns_valid_json_ld_digital_twin():
    @contextmanager
    def _fake_db(*_args: Any, **_kwargs: Any):
        cur = MagicMock()
        cur.fetchall.return_value = [
            {
                "id": "asset-uuid-1",
                "asset_tag": "az-vm-001",
                "name": "Azure VM az-vm-001",
                "asset_type": "CLOUD_VM",
                "status": "PROVISIONED",
                "monthly_cost": 540.93,
                "currency": "USD",
                "department_id": "dept-eng",
                "specs": {"container_id": "abc123def456"},
                "owner_username": "staff01",
                "latest_cpu": 0.42,
                "latest_recorded_at": datetime(2026, 12, 9, 8, 0, tzinfo=timezone.utc),
            }
        ]
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    app.dependency_overrides[get_auth_context] = _admin_ctx
    try:
        with patch("app.routers.dxos_principles.psycopg.connect", _fake_db):
            resp = client.get("/ngsi-ld/v1/entities?type=ITAsset")
    finally:
        app.dependency_overrides.clear()

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/ld+json")
    entities = resp.json()
    assert len(entities) == 1
    ent = entities[0]
    assert ent["id"] == "urn:ngsi-ld:ITAsset:az-vm-001"
    assert ent["type"] == "ITAsset"
    assert ent["cpuUtilization"]["value"] == 0.42
    assert ent["cpuUtilization"]["unitCode"] == "P1"
    assert ent["cpuUtilization"]["observedAt"] == "2026-12-09T08:00:00Z"
    assert ent["ownedBy"]["type"] == "Relationship"
    assert ent["assignedTo"]["object"] == "urn:ngsi-ld:User:staff01"


def test_principle_2_ngsi_ld_telemetry_ingest_persists_ot_sample():
    @contextmanager
    def _fake_db(*_args: Any, **_kwargs: Any):
        cur = MagicMock()
        cur.fetchone.side_effect = [
            {"id": "asset-uuid-1", "asset_tag": "az-vm-001"},
            {"id": "metric-uuid-99", "recorded_at": "2026-12-09T09:30:00Z"},
        ]
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    app.dependency_overrides[get_auth_context] = _admin_ctx
    try:
        with patch("app.routers.dxos_principles.psycopg.connect", _fake_db):
            resp = client.post(
                "/ngsi-ld/v1/telemetry/ingest",
                json={
                    "asset_tag": "az-vm-001",
                    "metric_name": "cpu_utilization_percent",
                    "metric_value": 18.5,
                    "unit": "percent",
                },
            )
    finally:
        app.dependency_overrides.clear()

    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "ingested"
    assert body["entity_id"] == "urn:ngsi-ld:ITAsset:az-vm-001"
    assert body["metric_value"] == 18.5


# ---------------------------------------------------------------------------
# Principle (iii): Data Governance & OpenLineage Graph
# ---------------------------------------------------------------------------


def test_principle_3_openlineage_and_data_quality_metrics():
    @contextmanager
    def _fake_db(*_args: Any, **_kwargs: Any):
        cur = MagicMock()
        cur.fetchone.side_effect = [
            {"total_metrics": 5892, "latest_recorded_at": datetime.now(timezone.utc), "freshness_hours": 6.5},
            {"cnt": 2},
            {"cnt": 150},
            {"is_valid": True},
        ]
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        yield conn

    app.dependency_overrides[get_auth_context] = _admin_ctx
    try:
        with patch("app.routers.dxos_principles.psycopg.connect", _fake_db):
            resp = client.get("/api/v1/governance/lineage")
    finally:
        app.dependency_overrides.clear()

    assert resp.status_code == 200
    data = resp.json()
    assert "openlineage.io" in data["spec_version"]
    assert len(data["lineage"]["sources"]) >= 4
    assert len(data["lineage"]["transformations"]) >= 4
    assert data["data_quality"]["telemetry_fresh_ok"] is True
    assert data["data_quality"]["audit_chain_valid"] is True


# ---------------------------------------------------------------------------
# Principle (iv): Edge Malware Quarantine (EICAR, Magic-Bytes & ClamAV Mock)
# ---------------------------------------------------------------------------


def test_principle_4_quarantine_blocks_eicar_and_disguised_exe_and_allows_clean_file():
    app.dependency_overrides[get_auth_context] = _admin_ctx
    try:
        # 1) EICAR test virus -> blocked 422
        r_eicar = client.post(
            "/api/v1/security/scan-file",
            json={"filename": "invoice_test.txt", "content_text": _EICAR_SIGNATURE.decode("ascii")},
        )
        assert r_eicar.status_code == 422
        assert r_eicar.json()["detail"]["quarantined"] is True
        assert r_eicar.json()["detail"]["signature"] == "EICAR-Test-Signature"

        # 2) Windows PE executable disguised as .pdf -> blocked 422
        fake_exe = base64.b64encode(b"MZ\x90\x00fake-pe-header").decode("ascii")
        r_exe = client.post(
            "/api/v1/security/scan-file",
            json={"filename": "report.pdf", "content_base64": fake_exe},
        )
        assert r_exe.status_code == 422
        assert r_exe.json()["detail"]["signature"] == "Disguised-Executable-MagicBytes"

        # 3) Clean file -> 200 clean=True
        r_clean = client.post(
            "/api/v1/security/scan-file",
            json={"filename": "policy.md", "content_text": "# Clean FinOps Policy\nAll good."},
        )
        assert r_clean.status_code == 200
        assert r_clean.json()["clean"] is True
        assert len(r_clean.json()["sha256"]) == 64
    finally:
        app.dependency_overrides.clear()


def test_principle_4_clamav_daemon_detection_triggers_quarantine():
    with patch(
        "app.routers.dxos_principles._scan_with_clamav_daemon",
        return_value={"engine": "clamav-clamd", "threat_detected": True, "signature": "Win.Test.EICAR_HDB-1"},
    ):
        res = scan_payload_bytes("upload.bin", b"arbitrary-bytes")
    assert res["clean"] is False
    assert res["quarantined"] is True
    assert res["engine"] == "clamav-clamd"
    assert res["signature"] == "Win.Test.EICAR_HDB-1"
