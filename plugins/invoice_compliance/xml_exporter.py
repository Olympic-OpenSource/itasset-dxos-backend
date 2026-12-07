# SPDX-License-Identifier: Apache-2.0

import calendar
import xml.etree.ElementTree as ET
from collections import defaultdict

from plugins.invoice_compliance.schemas import InvoiceSummaryData

_DIGITS_VI = ("không", "một", "hai", "ba", "bốn", "năm", "sáu", "bảy", "tám", "chín")
_GROUP_UNITS_VI = ("", "nghìn", "triệu", "tỷ", "nghìn tỷ", "triệu tỷ")


def _read_three_digits(number: int, show_zero_hundred: bool) -> str:
    hundreds = number // 100
    tens = (number % 100) // 10
    ones = number % 10
    parts: list[str] = []

    if hundreds > 0 or show_zero_hundred:
        parts.append(f"{_DIGITS_VI[hundreds]} trăm")
        if tens == 0 and ones > 0:
            parts.append("lẻ")

    if tens > 1:
        parts.append(f"{_DIGITS_VI[tens]} mươi")
        if ones == 1:
            parts.append("mốt")
        elif ones == 4:
            parts.append("tư")
        elif ones == 5:
            parts.append("lăm")
        elif ones > 0:
            parts.append(_DIGITS_VI[ones])
    elif tens == 1:
        parts.append("mười")
        if ones == 5:
            parts.append("lăm")
        elif ones > 0:
            parts.append(_DIGITS_VI[ones])
    elif ones > 0:
        parts.append(_DIGITS_VI[ones])

    return " ".join(parts)


def number_to_vietnamese_words(amount: int) -> str:
    """Convert an integer VND amount into standard Vietnamese accounting words."""
    value = int(round(amount))
    if value == 0:
        return "Không đồng chẵn."

    prefix = "Âm " if value < 0 else ""
    remaining = abs(value)
    groups: list[int] = []
    while remaining > 0:
        groups.append(remaining % 1000)
        remaining //= 1000

    chunks: list[str] = []
    highest_index = len(groups) - 1
    for idx in range(highest_index, -1, -1):
        grp = groups[idx]
        if grp == 0:
            continue
        show_zero_hundred = idx < highest_index
        text = _read_three_digits(grp, show_zero_hundred)
        unit = _GROUP_UNITS_VI[idx] if idx < len(_GROUP_UNITS_VI) else ""
        chunks.append(f"{text} {unit}".strip())

    sentence = prefix + " ".join(chunks)
    sentence = sentence[0].upper() + sentence[1:]
    return f"{sentence} đồng chẵn."


def build_billing_period_label(billing_period: str) -> str:
    """Convert YYYY-MM to '01/MM/YYYY – DD/MM/YYYY'."""
    year_str, month_str = billing_period.strip().split("-", 1)
    year, month = int(year_str), int(month_str)
    last_day = calendar.monthrange(year, month)[1]
    return f"01/{month:02d}/{year} – {last_day:02d}/{month:02d}/{year}"


def _fmt_num(value: float) -> str:
    rounded = round(value)
    if abs(value - rounded) < 1e-6:
        return str(int(rounded))
    return f"{value:.2f}"


def _add_sub(parent: ET.Element, tag: str, text: str = "") -> ET.Element:
    elem = ET.SubElement(parent, tag)
    elem.text = text
    return elem


def build_qd1450_xml(invoice: InvoiceSummaryData) -> str:
    """Render UTF-8 XML compliant with Decision 1450/QD-TCT (General Dept. of Taxation)."""
    hdon = ET.Element("HDon")
    dl_hdon = ET.SubElement(hdon, "DLHDon", {"Id": "HDon_DXOS"})

    # 1. TTChung
    tt_chung = ET.SubElement(dl_hdon, "TTChung")
    _add_sub(tt_chung, "PBan", "2.0.1")
    _add_sub(tt_chung, "THDon", "HÓA ĐƠN GIÁ TRỊ GIA TĂNG (BẢNG KÊ FINOPS)")
    _add_sub(tt_chung, "KHMSHDon", invoice.invoice_template_code.split("/", 1)[0] or "1")
    _add_sub(tt_chung, "KHHDon", invoice.invoice_series)
    _add_sub(tt_chung, "SHDon", invoice.invoice_number)
    _add_sub(tt_chung, "NLap", invoice.issue_date_iso)
    _add_sub(tt_chung, "DVTTe", invoice.currency)
    _add_sub(tt_chung, "TGia", _fmt_num(invoice.exchange_rate_vnd))
    _add_sub(tt_chung, "HTTToan", invoice.payment_method)

    # 2. NDHDon
    nd_hdon = ET.SubElement(dl_hdon, "NDHDon")

    nban = ET.SubElement(nd_hdon, "NBan")
    _add_sub(nban, "Ten", invoice.seller_info.name)
    _add_sub(nban, "MST", invoice.seller_info.tax_code)
    _add_sub(nban, "DChi", invoice.seller_info.address)

    nmua = ET.SubElement(nd_hdon, "NMua")
    _add_sub(nmua, "Ten", invoice.buyer_info.name)
    _add_sub(nmua, "MST", invoice.buyer_info.tax_code)
    _add_sub(nmua, "DChi", invoice.buyer_info.address)
    _add_sub(nmua, "HVTNMHang", invoice.lead_name)

    # Line items
    ds_hhdvu = ET.SubElement(nd_hdon, "DSHHDVu")
    vat_groups: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0])

    for item in invoice.items:
        hhdvu = ET.SubElement(ds_hhdvu, "HHDVu")
        _add_sub(hhdvu, "TChat", "1")
        _add_sub(hhdvu, "STT", str(item.stt))
        _add_sub(hhdvu, "MHHDVu", item.asset_tag)
        _add_sub(hhdvu, "THHDVu", item.name)
        _add_sub(hhdvu, "DVTinh", item.unit)
        _add_sub(hhdvu, "SLuong", _fmt_num(item.quantity))
        _add_sub(hhdvu, "DGia", _fmt_num(item.unit_price_vnd))
        _add_sub(hhdvu, "ThTien", _fmt_num(item.amount_before_tax_vnd))
        _add_sub(hhdvu, "TSuat", item.vat_rate)

        vat_groups[item.vat_rate][0] += item.amount_before_tax_vnd
        vat_groups[item.vat_rate][1] += item.vat_amount_vnd

    # Totals
    ttoan = ET.SubElement(nd_hdon, "TToan")
    thtt_ltsuat = ET.SubElement(ttoan, "THTTLTSuat")
    for vat_rate, (subtotal, vat_amt) in vat_groups.items():
        ltsuat = ET.SubElement(thtt_ltsuat, "LTSuat")
        _add_sub(ltsuat, "TSuat", vat_rate)
        _add_sub(ltsuat, "ThTien", _fmt_num(subtotal))
        _add_sub(ltsuat, "TThue", _fmt_num(vat_amt))

    _add_sub(ttoan, "TgTCThue", _fmt_num(invoice.total_before_tax_vnd))
    _add_sub(ttoan, "TgTThue", _fmt_num(invoice.total_vat_vnd))
    _add_sub(ttoan, "TgTTTBSo", _fmt_num(invoice.total_payment_vnd))
    _add_sub(ttoan, "TgTTTBChu", invoice.amount_in_words_vi)

    # 3. TTKhac (Audit Trail & DX-OS metadata)
    tt_khac = ET.SubElement(dl_hdon, "TTKhac")
    extra_fields = [
        ("InvoiceContentSHA256", invoice.audit_hash),
        ("SignatureStatus", invoice.signature_status),
        ("MaTraCuu", invoice.lookup_code),
        ("KyTinhCuoc", invoice.billing_period_label),
        ("MaPhongBan", invoice.department_code),
        ("PokaYokeStatus", invoice.poka_yoke_status),
    ]
    for field_name, field_value in extra_fields:
        ttin = ET.SubElement(tt_khac, "TTin")
        _add_sub(ttin, "TTruong", field_name)
        _add_sub(ttin, "DLieu", field_value)

    # 4. DSCKS
    dscks = ET.SubElement(hdon, "DSCKS")
    ET.SubElement(dscks, "NBan")
    ET.SubElement(dscks, "NMua")

    ET.indent(hdon, space="  ")
    xml_body = ET.tostring(hdon, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{xml_body}\n'
