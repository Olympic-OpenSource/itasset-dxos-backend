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


def _executed_sql(cur: MagicMock) -> list[str]:
    return [str(call.args[0]) for call in cur.execute.call_args_list if call.args]


def _audit_inserts(cur: MagicMock) -> list[str]:
    return [sql for sql in _executed_sql(cur) if "INSERT INTO asset_audit_trail" in sql]


def _eng_db(**kwargs):
    return _mock_invoice_db(
        assets=_clean_assets(),
        dept_row={"id": DEPT_ID, "code": "ENG", "name": "Phòng Kỹ thuật"},
        lead_row={"full_name": "Nguyễn Văn Lead", "username": "lead01"},
        **kwargs,
    )


class FakeMinio:
    def __init__(self, *, fail_with: Exception | None = None) -> None:
        self.buckets: set[str] = set()
        self.uploaded: list[tuple[str, str, bytes]] = []
        self.presign_calls: list[tuple[str, str, int]] = []
        self.fail_with = fail_with

    def bucket_exists(self, bucket: str) -> bool:
        return bucket in self.buckets

    def make_bucket(self, bucket: str) -> None:
        self.buckets.add(bucket)

    def put_object(self, bucket: str, object_name: str, data, length: int, content_type: str) -> None:
        if self.fail_with is not None:
            raise self.fail_with
        assert content_type == "application/pdf"
        raw = data.read()
        assert len(raw) == length
        self.uploaded.append((bucket, object_name, raw))

    def presigned_get_object(self, bucket: str, object_name: str, expires) -> str:
        self.presign_calls.append((bucket, object_name, int(expires.total_seconds())))
        return f"https://files.example.com/{bucket}/{object_name}?X-Amz-Signature=mock"


def _patch_minio(monkeypatch: pytest.MonkeyPatch, fake: FakeMinio) -> None:
    monkeypatch.setattr("plugins.invoice_compliance.pdf_exporter.get_minio_client", lambda: fake)
    monkeypatch.setattr("plugins.invoice_compliance.pdf_exporter.get_minio_presign_client", lambda: fake)


def test_validate_does_not_write_audit_trail_and_hash_is_stable() -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    hashes = []
    for prior in (0, 7):
        conn, cur = _eng_db(prior_invoice_count=prior)
        with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
            resp = client.post("/api/v1/invoices/validate", json=_valid_payload())
        assert resp.status_code == 200
        body = resp.json()
        assert body["poka_yoke_status"] == "POKA_YOKE_VERIFIED"
        assert body["signature_status"] == "UNSIGNED"
        assert _audit_inserts(cur) == []
        conn.commit.assert_not_called()
        hashes.append(body["audit_hash"])

    # Same billing data, different invoice number -> same content hash.
    assert hashes[0] == hashes[1]
    assert len(hashes[0]) == 64

    conn, _ = _mock_invoice_db(
        assets=[{**_clean_assets()[0], "monthly_cost": 101.0}, _clean_assets()[1]],
        dept_row={"id": DEPT_ID, "code": "ENG", "name": "Phòng Kỹ thuật"},
        lead_row={"full_name": "Nguyễn Văn Lead", "username": "lead01"},
    )
    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        changed = client.post("/api/v1/invoices/validate", json=_valid_payload()).json()
    assert changed["audit_hash"] != hashes[0]


def test_export_xml_returns_valid_qd1450_structure() -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    conn, cur = _eng_db(prior_invoice_count=0)

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        preview = client.post("/api/v1/invoices/validate", json=_valid_payload()).json()

    conn, cur = _eng_db(prior_invoice_count=0)
    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/export-xml", json=_valid_payload())

    assert resp.status_code == 200
    assert "application/xml" in resp.headers["content-type"]
    assert 'filename="hoadon_qd1450_ENG_2026-12.xml"' in resp.headers["content-disposition"]
    assert resp.headers["x-invoice-content-hash"] == preview["audit_hash"]
    assert resp.headers["x-audit-trail-hash"] == AUDIT_HASH
    assert len(_audit_inserts(cur)) == 1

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
    # Signature slots exist but stay empty: nothing is signed.
    assert root.find("DSCKS/NBan") is not None
    assert root.find("DSCKS/NMua") is not None
    assert not list(root.find("DSCKS/NBan")) and not (root.find("DSCKS/NBan").text or "").strip()

    extra = {
        ttin.find("TTruong").text: ttin.find("DLieu").text
        for ttin in root.findall("DLHDon/TTKhac/TTin")
    }
    assert extra["InvoiceContentSHA256"] == preview["audit_hash"]
    assert extra["SignatureStatus"] == "UNSIGNED"
    assert extra["MaTraCuu"] == f"DXOS-202612-{preview['audit_hash'][:8].upper()}"


def test_export_xml_escapes_special_characters() -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    assets = _clean_assets()
    assets[0] = {**assets[0], "name": "VM <prod> & \"GPU\" 'A'"}
    conn, _ = _mock_invoice_db(
        assets=assets,
        dept_row={"id": DEPT_ID, "code": "ENG", "name": "Phòng Kỹ thuật"},
        lead_row={"full_name": "Nguyễn Văn Lead", "username": "lead01"},
    )
    payload = {**_valid_payload(), "buyer_name": "Phòng <R&D> \"Hạ tầng\""}

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/export-xml", json=payload)

    assert resp.status_code == 200
    assert "<prod>" not in resp.text
    root = ET.fromstring(resp.text)
    assert root.find("DLHDon/NDHDon/NMua/Ten").text == "Phòng <R&D> \"Hạ tầng\""
    names = [el.text for el in root.findall("DLHDon/NDHDon/DSHHDVu/HHDVu/THHDVu")]
    assert "VM <prod> & \"GPU\" 'A'" in names


def test_generate_pdf_uploads_to_minio_then_records_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx("IT_Admin", FINOPS_USER_ID)
    conn, cur = _eng_db(prior_invoice_count=4)
    fake = FakeMinio()
    _patch_minio(monkeypatch, fake)

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/generate-pdf", json=_valid_payload())

    assert resp.status_code == 200
    body = resp.json()
    assert body["invoice_number"] == "0000005"
    assert body["bucket"] == "invoices"
    assert body["object_name"] == "2026-12/ENG/0000005.pdf"
    assert body["expires_in_seconds"] == 7200
    assert body["download_url"].startswith("https://files.example.com/invoices/2026-12/ENG/0000005.pdf")
    assert len(body["audit_hash"]) == 64
    assert body["audit_trail_hash"] == AUDIT_HASH
    assert body["signature_status"] == "UNSIGNED"
    assert fake.presign_calls == [("invoices", "2026-12/ENG/0000005.pdf", 7200)]
    assert len(fake.uploaded) == 1
    assert fake.uploaded[0][2].startswith(b"%PDF-")
    assert len(_audit_inserts(cur)) == 1


def test_generate_pdf_storage_error_is_generic_and_not_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    conn, cur = _eng_db()
    _patch_minio(
        monkeypatch,
        FakeMinio(fail_with=RuntimeError("connect to minio:9000 failed, access_key=internal-user")),
    )

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/generate-pdf", json=_valid_payload())

    assert resp.status_code == 503
    detail = resp.json()["detail"]
    assert "minio" not in detail.lower()
    assert "internal-user" not in detail
    assert _audit_inserts(cur) == []


def test_generate_pdf_when_storage_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("MINIO_ENDPOINT", "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "MINIO_PUBLIC_ENDPOINT"):
        monkeypatch.delenv(name, raising=False)
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    conn, cur = _eng_db()

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/generate-pdf", json=_valid_payload())

    assert resp.status_code == 503
    assert "chưa được cấu hình" in resp.json()["detail"]
    assert _audit_inserts(cur) == []


def test_minio_client_has_no_default_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    from plugins.invoice_compliance import pdf_exporter

    monkeypatch.setenv("MINIO_ENDPOINT", "http://minio:9000")
    monkeypatch.delenv("MINIO_ROOT_USER", raising=False)
    monkeypatch.delenv("MINIO_ROOT_PASSWORD", raising=False)
    with pytest.raises(pdf_exporter.InvoiceStorageNotConfiguredError):
        pdf_exporter.get_minio_client()


def test_presigned_url_is_signed_for_public_endpoint_with_two_hour_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import timedelta
    from urllib.parse import parse_qs, urlparse

    from plugins.invoice_compliance import pdf_exporter

    monkeypatch.setenv("MINIO_ENDPOINT", "http://minio:9000")
    monkeypatch.setenv("MINIO_PUBLIC_ENDPOINT", "https://files.example.com")
    monkeypatch.setenv("MINIO_ROOT_USER", "test-access")
    monkeypatch.setenv("MINIO_ROOT_PASSWORD", "test-secret-value")

    internal = pdf_exporter.get_minio_client()
    signer = pdf_exporter.get_minio_presign_client()
    assert internal._base_url.host == "minio:9000"
    # Offline signing (region is fixed), bound to the public host.
    url = signer.presigned_get_object("invoices", "2026-12/ENG/0000001.pdf", expires=timedelta(hours=2))
    parsed = urlparse(url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "files.example.com"
    assert parsed.path == "/invoices/2026-12/ENG/0000001.pdf"
    query = parse_qs(parsed.query)
    assert query["X-Amz-Expires"] == ["7200"]
    assert "test-secret-value" not in url


def test_generate_pdf_without_unicode_font_returns_clear_503(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from plugins.invoice_compliance import pdf_exporter

    monkeypatch.setattr(pdf_exporter, "_REGISTERED_FONTS", None)
    monkeypatch.setattr(
        pdf_exporter,
        "_font_candidates",
        lambda: [(tmp_path / "missing.ttf", tmp_path / "missing-bold.ttf")],
    )
    fake = FakeMinio()
    _patch_minio(monkeypatch, fake)
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    conn, cur = _eng_db()

    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        resp = client.post("/api/v1/invoices/generate-pdf", json=_valid_payload())

    assert resp.status_code == 503
    assert "font" in resp.json()["detail"].lower()
    assert fake.uploaded == []
    assert _audit_inserts(cur) == []


def test_pdf_shows_unsigned_status_not_fake_signature(monkeypatch: pytest.MonkeyPatch) -> None:
    from plugins.invoice_compliance import pdf_exporter

    texts: list[str] = []
    real_paragraph = pdf_exporter.Paragraph

    def capture(text, *args, **kwargs):
        texts.append(str(text))
        return real_paragraph(text, *args, **kwargs)

    monkeypatch.setattr(pdf_exporter, "Paragraph", capture)
    ctx = _make_ctx("FinOps", FINOPS_USER_ID)
    conn, _ = _eng_db()
    with _override_auth(ctx), patch("plugins.invoice_compliance.router.psycopg.connect", return_value=conn):
        invoice = client.post("/api/v1/invoices/validate", json=_valid_payload()).json()

    from plugins.invoice_compliance.schemas import InvoiceSummaryData

    pdf = pdf_exporter.render_invoice_pdf_bytes(InvoiceSummaryData(**invoice))
    assert pdf.startswith(b"%PDF-")
    joined = "\n".join(texts)
    assert "CHƯA KÝ SỐ" in joined
    lowered = joined.lower()
    assert "signature valid" not in lowered
    assert "chữ ký hợp lệ" not in lowered
    assert "đã ký" not in lowered
    # The embedded font must be a real Unicode TrueType font (system DejaVu/Arial), not Latin-1 Helvetica.
    assert b"/Subtype /TrueType" in pdf or b"DejaVu" in pdf or b"DXOSUnicode" in pdf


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
