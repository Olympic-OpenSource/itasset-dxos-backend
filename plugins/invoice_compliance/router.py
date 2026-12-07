# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import uuid
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Response, status
from psycopg.rows import dict_row

from app.auth import AuthContext, apply_rls_context, get_auth_context, get_pg_dsn
from plugins.invoice_compliance.pdf_exporter import (
    INVOICE_BUCKET,
    render_invoice_pdf_bytes,
    upload_invoice_pdf_to_minio,
)
from plugins.invoice_compliance.poka_yoke import (
    default_vat_rate_for_asset_type,
    enforce_invoice_poka_yoke,
    vat_rate_to_multiplier,
)
from plugins.invoice_compliance.schemas import (
    GeneratePdfResponse,
    InvoiceFilterRequest,
    InvoiceLineItem,
    InvoicePartyInfo,
    InvoiceSummaryData,
)
from plugins.invoice_compliance.xml_exporter import (
    build_billing_period_label,
    build_qd1450_xml,
    number_to_vietnamese_words,
)

router = APIRouter(prefix="/api/v1/invoices", tags=["invoices"])

_VN_TZ = timezone(timedelta(hours=7))
_ALLOWED_INVOICE_ROLES = ("FinOps", "IT_Admin", "Lead")


def _as_uuid_or_none(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    with suppress(ValueError):
        return str(uuid.UUID(value))
    return None


def _require_invoice_role(auth: AuthContext, requested_department_id: Optional[str]) -> Optional[str]:
    """Enforce RBAC: FinOps/IT_Admin can query any dept; Lead is scoped to own department."""
    if auth.role not in _ALLOWED_INVOICE_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only FinOps, IT_Admin, or Lead can access FinOps invoice compliance endpoints",
        )

    if auth.role == "Lead":
        if not auth.department_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Lead account has no assigned department_id",
            )
        if requested_department_id and requested_department_id != auth.department_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Lead can only generate FinOps invoices for their own department",
            )
        return auth.department_id

    if requested_department_id:
        dept_uuid = _as_uuid_or_none(requested_department_id)
        if not dept_uuid:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid department_id UUID",
            )
        return dept_uuid
    return None


def _prepare_invoice_summary(
    req: InvoiceFilterRequest,
    auth: AuthContext,
    *,
    record_audit: bool,
) -> InvoiceSummaryData:
    scoped_dept_id = _require_invoice_role(auth, req.department_id)

    dept_code = "ALL"
    dept_name = "Toàn hệ thống ITAsset DX-OS"
    lead_name = "Ban Quản trị FinOps / Toàn hệ thống" if not scoped_dept_id else "Chưa phân công"

    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)

            if scoped_dept_id:
                cur.execute(
                    "SELECT id::TEXT, code, name FROM departments WHERE id = %s::UUID LIMIT 1",
                    (scoped_dept_id,),
                )
                dept_row = cur.fetchone()
                if dept_row:
                    dept_code = str(dept_row["code"])
                    dept_name = str(dept_row["name"])

                cur.execute(
                    """
                    SELECT full_name, username
                      FROM users
                     WHERE department_id = %s::UUID
                       AND role = 'Lead'
                       AND is_active = TRUE
                     ORDER BY created_at ASC
                     LIMIT 1
                    """,
                    (scoped_dept_id,),
                )
                lead_row = cur.fetchone()
                if lead_row:
                    lead_name = str(lead_row.get("full_name") or lead_row.get("username") or lead_name)

            # Query assets in scope (including ORPHANED so Poka-yoke can detect & block them)
            asset_query = """
                SELECT id::TEXT, asset_tag, name, asset_type, status,
                       department_id::TEXT, assigned_to::TEXT,
                       COALESCE(monthly_cost, 0)::FLOAT AS monthly_cost,
                       COALESCE(UPPER(NULLIF(TRIM(currency), '')), 'USD') AS currency
                  FROM assets
                 WHERE status NOT IN ('REVOKED', 'EXPIRED')
            """
            asset_params: list[Any] = []
            if scoped_dept_id:
                asset_query += " AND department_id = %s::UUID"
                asset_params.append(scoped_dept_id)
            asset_query += " ORDER BY asset_type ASC, asset_tag ASC"
            cur.execute(asset_query, asset_params)
            assets = list(cur.fetchall())

            # Query pending approval requests in scope
            req_query = """
                SELECT id::TEXT, request_type, status, department_id::TEXT
                  FROM asset_requests
                 WHERE status = 'PENDING'
            """
            req_params: list[Any] = []
            if scoped_dept_id:
                req_query += " AND department_id = %s::UUID"
                req_params.append(scoped_dept_id)
            cur.execute(req_query, req_params)
            pending_requests = list(cur.fetchall())

            # Run Poka-yoke gate (raises HTTP 422 if any violation exists)
            enforce_invoice_poka_yoke(
                billing_period=req.billing_period,
                seller_tax_code=req.seller_tax_code,
                buyer_tax_code=req.buyer_tax_code,
                assets=assets,
                pending_requests=pending_requests,
            )

            # Build line items & totals
            line_items: list[InvoiceLineItem] = []
            taxable_subtotal = 0.0
            non_taxable_subtotal = 0.0
            total_vat = 0.0

            for idx, asset in enumerate(assets, start=1):
                raw_cost = float(asset.get("monthly_cost") or 0.0)
                currency = str(asset.get("currency") or "USD").upper()
                unit_price_vnd = round(
                    raw_cost if currency == "VND" else raw_cost * req.exchange_rate_vnd,
                    0,
                )
                vat_rate = default_vat_rate_for_asset_type(str(asset.get("asset_type") or ""))
                vat_mult = vat_rate_to_multiplier(vat_rate)
                vat_amount = round(unit_price_vnd * vat_mult, 0)
                total_line = unit_price_vnd + vat_amount

                if vat_rate == "KCT":
                    non_taxable_subtotal += unit_price_vnd
                else:
                    taxable_subtotal += unit_price_vnd
                    total_vat += vat_amount

                line_items.append(
                    InvoiceLineItem(
                        stt=idx,
                        asset_id=str(asset["id"]),
                        asset_tag=str(asset.get("asset_tag") or f"AST-{idx:03d}"),
                        name=str(asset.get("name") or "Cloud Resource"),
                        asset_type=str(asset.get("asset_type") or "CLOUD_VM"),
                        unit="Tháng",
                        quantity=1.0,
                        unit_price_vnd=unit_price_vnd,
                        amount_before_tax_vnd=unit_price_vnd,
                        vat_rate=vat_rate,
                        vat_amount_vnd=vat_amount,
                        total_amount_vnd=total_line,
                    )
                )

            total_before_tax = taxable_subtotal + non_taxable_subtotal
            total_payment = total_before_tax + total_vat
            amount_words = number_to_vietnamese_words(int(round(total_payment)))

            # Determine sequential 7-digit invoice number
            cur.execute(
                "SELECT COUNT(*)::INT AS cnt FROM asset_audit_trail WHERE action = 'INVOICE_QD1450_GENERATED'"
            )
            cnt_row = cur.fetchone()
            next_seq = (int(cnt_row["cnt"]) if cnt_row and cnt_row.get("cnt") is not None else 0) + 1
            invoice_number = f"{next_seq:07d}"

            entity_id = f"{dept_code}:{req.billing_period}"
            if record_audit:
                cur.execute(
                    """
                    INSERT INTO asset_audit_trail (
                        asset_id, actor_id, actor_username, action, entity_type, entity_id, payload
                    )
                    VALUES (NULL, %s::UUID, %s, %s, %s, %s, %s::JSONB)
                    RETURNING current_hash
                    """,
                    (
                        auth.user_id,
                        auth.username,
                        "INVOICE_QD1450_GENERATED",
                        "finops_invoice",
                        entity_id,
                        psycopg.types.json.Jsonb(
                            {
                                "invoice_number": invoice_number,
                                "billing_period": req.billing_period,
                                "department_code": dept_code,
                                "total_before_tax_vnd": total_before_tax,
                                "total_vat_vnd": total_vat,
                                "total_payment_vnd": total_payment,
                                "item_count": len(line_items),
                            }
                        ),
                    ),
                )
                audit_row = cur.fetchone()
                audit_hash = str(audit_row["current_hash"])
                conn.commit()
            else:
                cur.execute(
                    "SELECT current_hash FROM asset_audit_trail ORDER BY id DESC LIMIT 1"
                )
                latest_row = cur.fetchone()
                if latest_row and latest_row.get("current_hash"):
                    audit_hash = str(latest_row["current_hash"])
                else:
                    digest_seed = json.dumps(
                        {
                            "entity_id": entity_id,
                            "total_payment_vnd": total_payment,
                            "item_count": len(line_items),
                        },
                        sort_keys=True,
                    ).encode("utf-8")
                    audit_hash = hashlib.sha256(digest_seed).hexdigest()

    now_vn = datetime.now(_VN_TZ)
    period_compact = req.billing_period.replace("-", "")
    lookup_code = f"DXOS-{period_compact}-{audit_hash[:8].upper()}"
    buyer_display_name = req.buyer_name.strip() or dept_name

    return InvoiceSummaryData(
        invoice_template_code="1/001",
        invoice_series="C26TDA",
        invoice_number=invoice_number,
        lookup_code=lookup_code,
        issue_date=now_vn.strftime("%d/%m/%Y"),
        issue_date_iso=now_vn.strftime("%Y-%m-%d"),
        signed_at=now_vn.strftime("%d/%m/%Y %H:%M:%S +07:00"),
        billing_period=req.billing_period,
        billing_period_label=build_billing_period_label(req.billing_period),
        exchange_rate_vnd=req.exchange_rate_vnd,
        department_id=scoped_dept_id,
        department_code=dept_code,
        department_name=dept_name,
        lead_name=lead_name,
        seller_info=InvoicePartyInfo(
            name=req.seller_name.strip(),
            tax_code=req.seller_tax_code.strip(),
            address=req.seller_address.strip(),
        ),
        buyer_info=InvoicePartyInfo(
            name=buyer_display_name,
            tax_code=req.buyer_tax_code.strip(),
            address=req.buyer_address.strip(),
            department_code=dept_code,
            lead_name=lead_name,
        ),
        items=line_items,
        taxable_subtotal_vnd=taxable_subtotal,
        non_taxable_subtotal_vnd=non_taxable_subtotal,
        total_before_tax_vnd=total_before_tax,
        total_vat_vnd=total_vat,
        total_payment_vnd=total_payment,
        amount_in_words_vi=amount_words,
        audit_hash=audit_hash,
        poka_yoke_status="POKA_YOKE_VERIFIED",
    )


@router.post("/validate", response_model=InvoiceSummaryData)
def validate_finops_invoice(
    req: InvoiceFilterRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> InvoiceSummaryData:
    """Validate FinOps billing data against Poka-yoke rules and return invoice preview."""
    return _prepare_invoice_summary(req, auth, record_audit=False)


@router.post("/export-xml")
def export_finops_invoice_xml(
    req: InvoiceFilterRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> Response:
    """Validate via Poka-yoke, record SHA-256 audit entry, and export QD 1450/QD-TCT XML."""
    invoice = _prepare_invoice_summary(req, auth, record_audit=True)
    xml_text = build_qd1450_xml(invoice)
    filename = f"hoadon_qd1450_{req.billing_period}.xml"
    return Response(
        content=xml_text.encode("utf-8"),
        media_type="application/xml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/generate-pdf", response_model=GeneratePdfResponse)
def generate_finops_invoice_pdf(
    req: InvoiceFilterRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> GeneratePdfResponse:
    """Validate via Poka-yoke, render Vietnamese PDF, upload to MinIO, and return 2h presigned URL."""
    invoice = _prepare_invoice_summary(req, auth, record_audit=True)
    pdf_bytes = render_invoice_pdf_bytes(invoice)
    try:
        object_name, download_url = upload_invoice_pdf_to_minio(invoice, pdf_bytes, expires_hours=2)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Không thể lưu trữ hóa đơn PDF lên MinIO: {exc}",
        ) from exc

    return GeneratePdfResponse(
        invoice_number=invoice.invoice_number,
        lookup_code=invoice.lookup_code,
        bucket=INVOICE_BUCKET,
        object_name=object_name,
        download_url=download_url,
        expires_in_seconds=7200,
        audit_hash=invoice.audit_hash,
    )
