# SPDX-License-Identifier: Apache-2.0

import xml.etree.ElementTree as ET
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.auth import AuthContext, get_auth_context
from app.main import app
from plugins.invoice_compliance.poka_yoke import (
    enforce_invoice_poka_yoke,
    validate_invoice_poka_yoke,
)
from plugins.invoice_compliance.xml_exporter import number_to_vietnamese_words

client = TestClient(app)

DEPT_ID = "22222222-2222-2222-2222-222222222222"
OTHER_DEPT_ID = "99999999-9999-9999-9999-999999999999"
FINOPS_USER_ID = "33333333-3333-3333-3333-333333333333"
LEAD_USER_ID = "44444444-4444-4444-4444-444444444444"
STAFF_USER_ID = "11111111-1111-1111-1111-111111111111"
AUDIT_HASH = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"


def _make_ctx(role: str, user_id: str, department_id: str = DEPT_ID) -> AuthContext:
    return AuthContext(
        user_id=user_id,
        keycloak_sub=f"kc-{role.lower()}",
        username=f"{role.lower()}01",
        role=role,
        roles=(role,),
        department_id=department_id,
    )


@contextmanager
def _override_auth(ctx: AuthContext):
    app.dependency_overrides[get_auth_context] = lambda: ctx
    try:
        yield
    finally:
        app.dependency_overrides.clear()


def _mock_invoice_db(
    *,
    assets: list[dict],
    pending_requests: list[dict] | None = None,
    dept_row: dict | None = None,
    lead_row: dict | None = None,
    prior_invoice_count: int = 0,
    audit_hash: str = AUDIT_HASH,
):
    cur = MagicMock()
    fetchone_results = []
    if dept_row is not None:
        fetchone_results.append(dept_row)
        fetchone_results.append(lead_row)
    fetchone_results.append({"cnt": prior_invoice_count})
    fetchone_results.append({"current_hash": audit_hash})
    cur.fetchone.side_effect = fetchone_results
    cur.fetchall.side_effect = [assets, pending_requests or []]

    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.__enter__.return_value = conn
    return conn, cur


def _clean_assets() -> list[dict]:
    return [
        {
            "id": "aaaa0001-0000-0000-0000-000000000001",
            "asset_tag": "ENG-VM-01",
            "name": "Azure VM Standard_D4s_v3 & GPU",
            "asset_type": "CLOUD_VM",
            "status": "PROVISIONED",
            "department_id": DEPT_ID,
            "assigned_to": LEAD_USER_ID,
            "monthly_cost": 100.0,
            "currency": "USD",
        },
        {
            "id": "aaaa0002-0000-0000-0000-000000000002",
            "asset_tag": "ENG-SAAS-01",
            "name": "GitLab Ultimate License",
            "asset_type": "SAAS_LICENSE",
            "status": "ACTIVE",
            "department_id": DEPT_ID,
            "assigned_to": STAFF_USER_ID,
            "monthly_cost": 40.0,
            "currency": "USD",
        },
    ]


def _valid_payload() -> dict:
    return {
        "billing_period": "2026-12",
        "department_id": DEPT_ID,
        "seller_tax_code": "0100109106",
        "buyer_tax_code": "0100109106-001",
        "buyer_name": "Phòng Kỹ thuật Hạ tầng",
        "buyer_address": "Khu Công nghệ cao Hòa Lạc, Hà Nội",
        "exchange_rate_vnd": 25000.0,
    }


def test_assets_mine_true_filters_assigned_to() -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    cur = MagicMock()
    cur.fetchall.return_value = [
        {
            "id": "aaaa0001-0000-0000-0000-000000000001",
            "asset_tag": "FIN-VM-01",
            "name": "FinOps Sandbox",
            "asset_type": "vm",
            "status": "ACTIVE",
            "serial_or_external_id": None,
            "department_id": DEPT_ID,
            "assigned_to": FINOPS_USER_ID,
            "specs": {},
            "monthly_cost": 25.0,
            "currency": "USD",
            "purchased_at": None,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        }
    ]
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.__enter__.return_value = conn

    with _override_auth(ctx), patch("app.main.psycopg.connect", return_value=conn):
        resp = client.get("/api/v1/assets?mine=true")

    assert resp.status_code == 200
    assert resp.json()["count"] == 1
    assert resp.json()["items"][0]["assigned_to"] == FINOPS_USER_ID


@pytest.mark.parametrize("bad_mst", ["123456789", "010010910A", "0100109106001"])
def test_poka_yoke_blocks_invalid_tax_code_with_422(bad_mst: str) -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    conn, _ = _mock_invoice_db(
        assets=_clean_assets(),
        dept_row={"id": DEPT_ID, "code": "ENG", "name": "Phòng Kỹ thuật"},
        lead_row={"full_name": "Nguyễn Văn Lead", "username": "lead01"},
    )
    payload = {**_valid_payload(), "buyer_tax_code": bad_mst}

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/validate", json=payload)

    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail["code"] == "POKA_YOKE_FAILED"
    assert any(v["code"] == "INVALID_TAX_CODE" for v in detail["violations"])


def test_poka_yoke_blocks_invalid_vat_rate_with_422() -> None:
    violations = validate_invoice_poka_yoke(
        billing_period="2026-12",
        seller_tax_code="0100109106",
        buyer_tax_code="0100109106-001",
        assets=_clean_assets(),
        vat_rates=[("ENG-VM-01", "15%")],
    )
    assert any(v.code == "INVALID_VAT_RATE" for v in violations)

    with pytest.raises(HTTPException) as exc_info:
        enforce_invoice_poka_yoke(
            billing_period="2026-12",
            seller_tax_code="0100109106",
            buyer_tax_code="0100109106-001",
            assets=_clean_assets(),
            vat_rates=[("ENG-VM-01", "15%")],
        )
    assert exc_info.value.status_code == 422
    assert exc_info.value.detail["violations"][0]["code"] == "INVALID_VAT_RATE"


def test_poka_yoke_blocks_orphaned_asset_and_pending_request_with_422() -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    assets_with_orphan = [
        *_clean_assets(),
        {
            "id": "aaaa0009-0000-0000-0000-000000000009",
            "asset_tag": "ENG-VM-09",
            "name": "Orphaned Zombie VM",
            "asset_type": "CLOUD_VM",
            "status": "ORPHANED",
            "department_id": DEPT_ID,
            "assigned_to": None,
            "monthly_cost": 80.0,
            "currency": "USD",
        },
    ]
    pending = [{"id": "req-pending-01", "request_type": "SANDBOX", "status": "PENDING", "department_id": DEPT_ID}]
    conn, _ = _mock_invoice_db(
        assets=assets_with_orphan,
        pending_requests=pending,
        dept_row={"id": DEPT_ID, "code": "ENG", "name": "Phòng Kỹ thuật"},
        lead_row={"full_name": "Nguyễn Văn Lead", "username": "lead01"},
    )

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/validate", json=_valid_payload())

    assert resp.status_code == 422
    codes = {v["code"] for v in resp.json()["detail"]["violations"]}
    assert "ORPHANED_ASSET_DETECTED" in codes
    assert "UNAPPROVED_REQUEST_PENDING" in codes


@pytest.mark.parametrize(
    ("amount", "expected"),
    [
        (0, "Không đồng chẵn."),
        (1250000, "Một triệu hai trăm năm mươi nghìn đồng chẵn."),
        (3750000, "Ba triệu bảy trăm năm mươi nghìn đồng chẵn."),
        (105000, "Một trăm lẻ năm nghìn đồng chẵn."),
    ],
)
def test_number_to_vietnamese_words(amount: int, expected: str) -> None:
    assert number_to_vietnamese_words(amount) == expected


def test_export_xml_returns_valid_qd1450_structure() -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    conn, _ = _mock_invoice_db(
        assets=_clean_assets(),
        dept_row={"id": DEPT_ID, "code": "ENG", "name": "Phòng Kỹ thuật"},
        lead_row={"full_name": "Nguyễn Văn Lead", "username": "lead01"},
        prior_invoice_count=0,
    )

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/export-xml", json=_valid_payload())

    assert resp.status_code == 200
    assert "application/xml" in resp.headers["content-type"]
    assert 'filename="hoadon_qd1450_2026-12.xml"' in resp.headers["content-disposition"]

    root = ET.fromstring(resp.text)
    assert root.tag == "HDon"
    assert root.find("DLHDon") is not None
    assert root.find("DLHDon/TTChung/KHHDon").text == "C26TDA"
    assert root.find("DLHDon/TTChung/SHDon").text == "0000001"
    assert root.find("DLHDon/NDHDon/NBan/MST").text == "0100109106"
    assert root.find("DLHDon/NDHDon/NMua/MST").text == "0100109106-001"
    assert len(root.findall("DLHDon/NDHDon/DSHHDVu/HHDVu")) == 2
    # 100 USD * 25000 = 2,500,000 (VAT 10% = 250,000); 40 USD * 25000 = 1,000,000 (KCT = 0)
    # Total before tax = 3,500,000; VAT = 250,000; Total payment = 3,750,000
    assert root.find("DLHDon/NDHDon/TToan/TgTCThue").text == "3500000"
    assert root.find("DLHDon/NDHDon/TToan/TgTThue").text == "250000"
    assert root.find("DLHDon/NDHDon/TToan/TgTTTBSo").text == "3750000"
    assert root.find("DLHDon/NDHDon/TToan/TgTTTBChu").text == "Ba triệu bảy trăm năm mươi nghìn đồng chẵn."
    assert root.find("DSCKS/NBan") is not None
    assert root.find("DSCKS/NMua") is not None

    audit_entries = {
        ttin.find("TTruong").text: ttin.find("DLieu").text
        for ttin in root.findall("DLHDon/TTKhac/TTin")
    }
    assert audit_entries["AuditTrailSHA256"] == AUDIT_HASH
    assert audit_entries["MaTraCuu"] == f"DXOS-202612-{AUDIT_HASH[:8].upper()}"


def test_generate_pdf_uploads_to_minio_and_produces_valid_pdf_header(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx("IT_Admin", FINOPS_USER_ID)
    conn, _ = _mock_invoice_db(
        assets=_clean_assets(),
        dept_row={"id": DEPT_ID, "code": "ENG", "name": "Phòng Kỹ thuật"},
        lead_row={"full_name": "Nguyễn Văn Lead", "username": "lead01"},
        prior_invoice_count=4,
    )

    uploaded_payloads: list[bytes] = []

    class FakeMinio:
        def __init__(self) -> None:
            self.buckets: set[str] = set()

        def bucket_exists(self, bucket: str) -> bool:
            return bucket in self.buckets

        def make_bucket(self, bucket: str) -> None:
            self.buckets.add(bucket)

        def put_object(self, bucket: str, object_name: str, data, length: int, content_type: str) -> None:
            assert bucket == "invoices"
            assert object_name == "2026-12/0000005.pdf"
            assert content_type == "application/pdf"
            raw = data.read()
            assert len(raw) == length
            uploaded_payloads.append(raw)

        def presigned_get_object(self, bucket: str, object_name: str, expires) -> str:
            assert int(expires.total_seconds()) == 7200
            return f"http://minio:9000/{bucket}/{object_name}?X-Amz-Signature=mock"

    fake_minio = FakeMinio()
    monkeypatch.setattr("plugins.invoice_compliance.pdf_exporter.get_minio_client", lambda: fake_minio)
    monkeypatch.setattr("plugins.invoice_compliance.pdf_exporter.get_minio_presign_client", lambda: fake_minio)

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/generate-pdf", json=_valid_payload())

    assert resp.status_code == 200
    body = resp.json()
    assert body["invoice_number"] == "0000005"
    assert body["bucket"] == "invoices"
    assert body["object_name"] == "2026-12/0000005.pdf"
    assert body["expires_in_seconds"] == 7200
    assert body["download_url"].startswith("http://minio:9000/invoices/2026-12/0000005.pdf")
    assert body["audit_hash"] == AUDIT_HASH
    assert len(uploaded_payloads) == 1
    assert uploaded_payloads[0].startswith(b"%PDF-")


def test_rbac_forbids_staff_and_cross_department_lead() -> None:
    with _override_auth(_make_ctx("Staff", STAFF_USER_ID)):
        resp_staff = client.post("/api/v1/invoices/validate", json=_valid_payload())
    assert resp_staff.status_code == 403

    with _override_auth(_make_ctx("Lead", LEAD_USER_ID, department_id=DEPT_ID)):
        resp_lead = client.post(
            "/api/v1/invoices/validate",
            json={**_valid_payload(), "department_id": OTHER_DEPT_ID},
        )
    assert resp_lead.status_code == 403
