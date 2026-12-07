# SPDX-License-Identifier: Apache-2.0

import io
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

from minio import Minio
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from plugins.invoice_compliance.schemas import InvoiceSummaryData

INVOICE_BUCKET = "invoices"
_REGISTERED_FONTS: tuple[str, str, str] | None = None

_FONT_CANDIDATES = (
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
    ),
    (
        "/usr/share/fonts/truetype/roboto/Roboto-Regular.ttf",
        "/usr/share/fonts/truetype/roboto/Roboto-Bold.ttf",
        "/usr/share/fonts/truetype/roboto/Roboto-Italic.ttf",
    ),
    (
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
        "C:/Windows/Fonts/ariali.ttf",
    ),
    (
        "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/segoeuib.ttf",
        "C:/Windows/Fonts/segoeuii.ttf",
    ),
)


def _register_unicode_fonts() -> tuple[str, str, str]:
    """Register Unicode TTF fonts (regular, bold, italic) for full Vietnamese diacritics."""
    global _REGISTERED_FONTS
    if _REGISTERED_FONTS is not None:
        return _REGISTERED_FONTS

    for reg_path, bold_path, italic_path in _FONT_CANDIDATES:
        if Path(reg_path).is_file():
            reg_name = "DXOSUnicode"
            bold_name = "DXOSUnicode-Bold"
            italic_name = "DXOSUnicode-Italic"
            pdfmetrics.registerFont(TTFont(reg_name, reg_path))
            if Path(bold_path).is_file():
                pdfmetrics.registerFont(TTFont(bold_name, bold_path))
            else:
                bold_name = reg_name
            if Path(italic_path).is_file():
                pdfmetrics.registerFont(TTFont(italic_name, italic_path))
            else:
                italic_name = reg_name
            _REGISTERED_FONTS = (reg_name, bold_name, italic_name)
            return _REGISTERED_FONTS

    _REGISTERED_FONTS = ("Helvetica", "Helvetica-Bold", "Helvetica-Oblique")
    return _REGISTERED_FONTS


def _fmt_vnd(value: float) -> str:
    return f"{int(round(value)):,}".replace(",", ".")


def _esc(text: str) -> str:
    return (
        (text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_invoice_pdf_bytes(invoice: InvoiceSummaryData) -> bytes:
    """Render a full 7-section Vietnamese FinOps VAT Invoice PDF matching the approved template."""
    font_reg, font_bold, font_italic = _register_unicode_fonts()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"Hoa don FinOps {invoice.invoice_number}",
    )

    s_title = ParagraphStyle("Title", fontName=font_bold, fontSize=13, leading=17, textColor=colors.HexColor("#0F172A"))
    s_meta = ParagraphStyle("Meta", fontName=font_reg, fontSize=8.5, leading=12, textColor=colors.HexColor("#334155"))
    s_meta_right = ParagraphStyle("MetaRight", parent=s_meta, alignment=TA_RIGHT)
    s_badge = ParagraphStyle(
        "Badge",
        fontName=font_bold,
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#15803D"),
        alignment=TA_RIGHT,
    )
    s_sec = ParagraphStyle("Section", fontName=font_bold, fontSize=8.5, leading=12, textColor=colors.HexColor("#1E3A8A"))
    s_body = ParagraphStyle("Body", fontName=font_reg, fontSize=8.5, leading=12, textColor=colors.HexColor("#0F172A"))
    s_body_right = ParagraphStyle("BodyRight", parent=s_body, alignment=TA_RIGHT)
    s_body_center = ParagraphStyle("BodyCenter", parent=s_body, alignment=TA_CENTER)
    s_bold = ParagraphStyle("Bold", fontName=font_bold, fontSize=8.5, leading=12, textColor=colors.HexColor("#0F172A"))
    s_bold_right = ParagraphStyle("BoldRight", parent=s_bold, alignment=TA_RIGHT)
    s_italic = ParagraphStyle("Italic", fontName=font_italic, fontSize=8, leading=11, textColor=colors.HexColor("#475569"))
    s_italic_center = ParagraphStyle("ItalicCenter", parent=s_italic, alignment=TA_CENTER)
    s_bold_center = ParagraphStyle("BoldCenter", parent=s_bold, alignment=TA_CENTER)
    s_sig_valid = ParagraphStyle("SigValid", fontName=font_bold, fontSize=8.5, leading=12, textColor=colors.HexColor("#15803D"))
    s_audit = ParagraphStyle("Audit", fontName=font_reg, fontSize=7.5, leading=11, textColor=colors.HexColor("#334155"))

    elements: list[Any] = []
    usable_width = A4[0] - 28 * mm

    # 1. Header
    header_left = [
        Paragraph("HÓA ĐƠN GIÁ TRỊ GIA TĂNG / BẢNG KÊ FINOPS", s_title),
        Paragraph(f"Ngày lập: <b>{_esc(invoice.issue_date)}</b> &nbsp;|&nbsp; Kỳ tính cước: <b>{_esc(invoice.billing_period_label)}</b>", s_meta),
        Paragraph(f"Mã tra cứu: <b>{_esc(invoice.lookup_code)}</b>", s_meta),
    ]
    header_right = [
        Paragraph(f"Mẫu số: <b>{_esc(invoice.invoice_template_code)}</b>", s_meta_right),
        Paragraph(f"Ký hiệu: <b>{_esc(invoice.invoice_series)}</b>", s_meta_right),
        Paragraph(f"Số: <b>{_esc(invoice.invoice_number)}</b>", s_meta_right),
        Paragraph("✓ Đã kiểm duyệt Poka-yoke (Nội bộ)", s_badge),
    ]
    header_tbl = Table([[header_left, header_right]], colWidths=[usable_width * 0.65, usable_width * 0.35])
    header_tbl.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, 0), 1.2, colors.HexColor("#1E3A8A")),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    elements.append(header_tbl)
    elements.append(Spacer(1, 5 * mm))

    # 2. Seller & Buyer 2-column info
    seller_col = [
        Paragraph("ĐƠN VỊ CẤP PHÁT (BÊN BÁN)", s_sec),
        Paragraph(f"<b>{_esc(invoice.seller_info.name)}</b>", s_body),
        Paragraph(f"MST: <b>{_esc(invoice.seller_info.tax_code)}</b>", s_body),
        Paragraph(f"Địa chỉ: {_esc(invoice.seller_info.address)}", s_body),
    ]
    buyer_col = [
        Paragraph("ĐƠN VỊ SỬ DỤNG (BÊN MUA)", s_sec),
        Paragraph(f"<b>{_esc(invoice.buyer_info.name)}</b>", s_body),
        Paragraph(f"MST đơn vị: <b>{_esc(invoice.buyer_info.tax_code)}</b> &nbsp;|&nbsp; Mã phòng ban: <b>{_esc(invoice.department_code)}</b>", s_body),
        Paragraph(f"Địa chỉ: {_esc(invoice.buyer_info.address or 'Chưa cập nhật')}", s_body),
        Paragraph(f"Người phụ trách (Lead): <b>{_esc(invoice.lead_name)}</b>", s_body),
    ]
    party_tbl = Table([[seller_col, buyer_col]], colWidths=[usable_width * 0.48, usable_width * 0.52])
    party_tbl.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#CBD5E1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(party_tbl)
    elements.append(Spacer(1, 3 * mm))

    # 3. Payment Bar
    pay_tbl = Table(
        [[Paragraph(f"<b>Hình thức thanh toán:</b> {_esc(invoice.payment_method)} &nbsp;|&nbsp; <b>Đơn vị tiền tệ:</b> {_esc(invoice.currency)}", s_meta)]],
        colWidths=[usable_width],
    )
    pay_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#EFF6FF")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#BFDBFE")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(pay_tbl)
    elements.append(Spacer(1, 4 * mm))

    # 4. 7-column Service Table
    table_data: list[list[Any]] = [
        [
            Paragraph("STT", s_bold_center),
            Paragraph("Tên dịch vụ / Tài nguyên Cloud", s_bold),
            Paragraph("ĐVT", s_bold_center),
            Paragraph("SL", s_bold_center),
            Paragraph("Đơn giá (VND)", s_bold_right),
            Paragraph("Thuế", s_bold_center),
            Paragraph("Thành tiền (VND)", s_bold_right),
        ]
    ]
    for item in invoice.items:
        vat_label = "KCT*" if item.vat_rate == "KCT" else item.vat_rate
        table_data.append(
            [
                Paragraph(str(item.stt), s_body_center),
                Paragraph(f"<b>{_esc(item.name)}</b><br/><font size='7' color='#64748B'>{_esc(item.asset_tag)} ({_esc(item.asset_type)})</font>", s_body),
                Paragraph(_esc(item.unit), s_body_center),
                Paragraph(f"{item.quantity:g}", s_body_center),
                Paragraph(_fmt_vnd(item.unit_price_vnd), s_body_right),
                Paragraph(vat_label, s_body_center),
                Paragraph(_fmt_vnd(item.amount_before_tax_vnd), s_body_right),
            ]
        )
    if not invoice.items:
        table_data.append(
            [
                Paragraph("—", s_body_center),
                Paragraph("Không có phát sinh chi phí trong kỳ", s_italic),
                Paragraph("—", s_body_center),
                Paragraph("0", s_body_center),
                Paragraph("0", s_body_right),
                Paragraph("—", s_body_center),
                Paragraph("0", s_body_right),
            ]
        )

    col_widths = [
        usable_width * 0.06,
        usable_width * 0.36,
        usable_width * 0.09,
        usable_width * 0.06,
        usable_width * 0.16,
        usable_width * 0.09,
        usable_width * 0.18,
    ]
    svc_tbl = Table(table_data, colWidths=col_widths, repeatRows=1)
    svc_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    elements.append(svc_tbl)
    elements.append(Spacer(1, 2 * mm))
    elements.append(
        Paragraph(
            "*KCT: Dịch vụ phần mềm không chịu thuế GTGT theo quy định pháp luật hiện hành.",
            s_italic,
        )
    )
    elements.append(Spacer(1, 4 * mm))

    # 5. Right-aligned 4-row totals + words
    totals_rows = [
        ["", Paragraph("Tổng tiền dịch vụ chịu thuế (10%):", s_body_right), Paragraph(f"{_fmt_vnd(invoice.taxable_subtotal_vnd)} đ", s_body_right)],
        ["", Paragraph("Tiền thuế GTGT (10%):", s_body_right), Paragraph(f"{_fmt_vnd(invoice.total_vat_vnd)} đ", s_body_right)],
        ["", Paragraph("Dịch vụ không chịu thuế (KCT):", s_body_right), Paragraph(f"{_fmt_vnd(invoice.non_taxable_subtotal_vnd)} đ", s_body_right)],
        ["", Paragraph("<b>TỔNG CỘNG TIỀN THANH TOÁN:</b>", s_bold_right), Paragraph(f"<b>{_fmt_vnd(invoice.total_payment_vnd)} đ</b>", s_bold_right)],
    ]
    totals_tbl = Table(totals_rows, colWidths=[usable_width * 0.36, usable_width * 0.42, usable_width * 0.22])
    totals_tbl.setStyle(
        TableStyle(
            [
                ("LINEABOVE", (1, 3), (2, 3), 1.0, colors.HexColor("#0F172A")),
                ("BACKGROUND", (1, 3), (2, 3), colors.HexColor("#F1F5F9")),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    elements.append(totals_tbl)
    elements.append(Spacer(1, 2 * mm))
    elements.append(
        Paragraph(
            f"<b>Số tiền viết bằng chữ:</b> <i>{_esc(invoice.amount_in_words_vi)}</i>",
            ParagraphStyle("Words", fontName=font_reg, fontSize=8.5, leading=12, alignment=TA_LEFT),
        )
    )
    elements.append(Spacer(1, 6 * mm))

    # 6. 2-column Signature Block
    sig_left = [
        Paragraph("ĐƠN VỊ THỤ HƯỞNG XÁC NHẬN", s_bold_center),
        Paragraph("(Trưởng bộ phận / Lead ký, ghi rõ họ tên)", s_italic_center),
        Spacer(1, 14 * mm),
        Paragraph(f"<b>{_esc(invoice.lead_name)}</b>", s_bold_center),
    ]
    sig_box = Table(
        [
            [
                [
                    Paragraph("✓ Signature Valid", s_sig_valid),
                    Paragraph("Ký bởi: <b>HỆ THỐNG ITASSET &amp; FINOPS DX-OS</b>", s_audit),
                    Paragraph(f"Ngày ký: {_esc(invoice.signed_at)}", s_audit),
                ]
            ]
        ],
        colWidths=[usable_width * 0.44],
    )
    sig_box.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 1.0, colors.HexColor("#16A34A")),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F0FDF4")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    sig_right = [
        Paragraph("ĐƠN VỊ CẤP PHÁT (KÝ SỐ HỆ THỐNG)", s_bold_center),
        Paragraph("(Chữ ký điện tử hợp lệ)", s_italic_center),
        Spacer(1, 3 * mm),
        sig_box,
    ]
    sig_tbl = Table([[sig_left, sig_right]], colWidths=[usable_width * 0.50, usable_width * 0.50])
    sig_tbl.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
    elements.append(sig_tbl)
    elements.append(Spacer(1, 6 * mm))

    # 7. Dashed Audit Trail Box
    audit_tbl = Table(
        [
            [
                [
                    Paragraph("<b>THÔNG TIN KIỂM TOÁN BẤT BIẾN (AUDIT TRAIL):</b>", s_sec),
                    Paragraph("• Chuẩn dữ liệu: QĐ 1450/QĐ-TCT (XML Schema v2.0.0)", s_audit),
                    Paragraph(f"• SHA-256 Chain Hash: <b>{_esc(invoice.audit_hash)}</b>", s_audit),
                ]
            ]
        ],
        colWidths=[usable_width],
    )
    audit_tbl.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#64748B"), None, (3, 2)),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    elements.append(audit_tbl)

    doc.build(elements)
    return buffer.getvalue()


def get_minio_client() -> Minio:
    endpoint = os.getenv("MINIO_ENDPOINT", "minio:9000").replace("http://", "").replace("https://", "")
    access_key = os.getenv("MINIO_ROOT_USER", "minioadmin")
    secret_key = os.getenv("MINIO_ROOT_PASSWORD", "changeme_minio_root_password")
    secure = os.getenv("MINIO_SECURE", "false").strip().lower() == "true"
    return Minio(endpoint, access_key=access_key, secret_key=secret_key, secure=secure)


def get_minio_presign_client() -> Minio:
    """Create an offline SigV4 signing client bound to the browser-reachable MinIO host."""
    internal_endpoint = os.getenv("MINIO_ENDPOINT", "minio:9000").replace("http://", "").replace("https://", "")
    default_public = "localhost:9000" if internal_endpoint.startswith("minio:") else internal_endpoint
    public_endpoint = (
        os.getenv("MINIO_PUBLIC_ENDPOINT", default_public)
        .replace("http://", "")
        .replace("https://", "")
    )
    access_key = os.getenv("MINIO_ROOT_USER", "minioadmin")
    secret_key = os.getenv("MINIO_ROOT_PASSWORD", "changeme_minio_root_password")
    secure = os.getenv("MINIO_PUBLIC_SECURE", os.getenv("MINIO_SECURE", "false")).strip().lower() == "true"
    region = os.getenv("MINIO_REGION", "us-east-1")
    return Minio(
        public_endpoint,
        access_key=access_key,
        secret_key=secret_key,
        secure=secure,
        region=region,
    )


def upload_invoice_pdf_to_minio(
    invoice: InvoiceSummaryData,
    pdf_bytes: bytes,
    minio_client: Minio | None = None,
    expires_hours: int = 2,
) -> tuple[str, str]:
    """Upload PDF BytesIO stream to MinIO bucket 'invoices' and return (object_name, presigned_url)."""
    client = minio_client or get_minio_client()
    if not client.bucket_exists(INVOICE_BUCKET):
        client.make_bucket(INVOICE_BUCKET)

    object_name = f"{invoice.billing_period}/{invoice.invoice_number}.pdf"
    stream = io.BytesIO(pdf_bytes)
    client.put_object(
        INVOICE_BUCKET,
        object_name,
        data=stream,
        length=len(pdf_bytes),
        content_type="application/pdf",
    )
    signer = minio_client or get_minio_presign_client()
    download_url = signer.presigned_get_object(
        INVOICE_BUCKET,
        object_name,
        expires=timedelta(hours=expires_hours),
    )
    return object_name, download_url
