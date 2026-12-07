# SPDX-License-Identifier: Apache-2.0

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class InvoiceFilterRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "billing_period": "2026-12",
                    "department_id": "22222222-2222-2222-2222-222222222222",
                    "seller_tax_code": "0100109106",
                    "buyer_tax_code": "0100109106-001",
                    "buyer_name": "Phòng Kỹ thuật Hạ tầng (ENG)",
                    "buyer_address": "Tầng 5, Khu Công nghệ cao Hòa Lạc, Hà Nội",
                    "exchange_rate_vnd": 25000.0,
                }
            ]
        }
    )

    billing_period: str = Field(
        ...,
        description="Kỳ tính cước theo định dạng YYYY-MM (VD: 2026-12)",
        examples=["2026-12"],
    )
    department_id: Optional[str] = Field(
        default=None,
        description="UUID phòng ban cần đối soát (để trống nếu chốt toàn hệ thống với FinOps/IT_Admin)",
        examples=["22222222-2222-2222-2222-222222222222"],
    )
    seller_tax_code: str = Field(
        default="0100109106",
        description="Mã số thuế bên bán (10 số hoặc 13 số dạng XXXXXXXXXX-XXX)",
        examples=["0100109106"],
    )
    seller_name: str = Field(
        default="HỆ THỐNG QUẢN TRỊ TÀI SẢN & FINOPS DX-OS",
        description="Tên đơn vị cấp phát (Bên bán)",
        examples=["HỆ THỐNG QUẢN TRỊ TÀI SẢN & FINOPS DX-OS"],
    )
    seller_address: str = Field(
        default="Khu Công nghệ cao Hòa Lạc, Hà Nội",
        description="Địa chỉ đơn vị cấp phát (Bên bán)",
        examples=["Khu Công nghệ cao Hòa Lạc, Hà Nội"],
    )
    buyer_tax_code: str = Field(
        default="0100109106-001",
        description="Mã số thuế bên mua / đơn vị thụ hưởng",
        examples=["0100109106-001"],
    )
    buyer_name: str = Field(
        default="",
        description="Tên đơn vị sử dụng (nếu để trống sẽ tự lấy theo tên phòng ban)",
        examples=["Phòng Kỹ thuật Hạ tầng (ENG)"],
    )
    buyer_address: str = Field(
        default="",
        description="Địa chỉ đơn vị sử dụng",
        examples=["Tầng 5, Khu Công nghệ cao Hòa Lạc, Hà Nội"],
    )
    exchange_rate_vnd: float = Field(
        default=25000.0,
        gt=0,
        description="Tỷ giá quy đổi USD -> VND hiển thị trên hóa đơn thuế Việt Nam",
        examples=[25000.0],
    )


class InvoicePartyInfo(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "name": "HỆ THỐNG QUẢN TRỊ TÀI SẢN & FINOPS DX-OS",
                    "tax_code": "0100109106",
                    "address": "Khu Công nghệ cao Hòa Lạc, Hà Nội",
                }
            ]
        }
    )

    name: str
    tax_code: str
    address: str = ""
    department_code: Optional[str] = None
    lead_name: Optional[str] = None


class InvoiceLineItem(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "stt": 1,
                    "asset_id": "aaaa0001-0000-0000-0000-000000000001",
                    "asset_tag": "ENG-VM-01",
                    "name": "Azure VM Standard_D4s_v3",
                    "asset_type": "CLOUD_VM",
                    "unit": "Tháng",
                    "quantity": 1.0,
                    "unit_price_vnd": 2500000.0,
                    "amount_before_tax_vnd": 2500000.0,
                    "vat_rate": "10%",
                    "vat_amount_vnd": 250000.0,
                    "total_amount_vnd": 2750000.0,
                }
            ]
        }
    )

    stt: int
    asset_id: str
    asset_tag: str
    name: str
    asset_type: str
    unit: str = "Tháng"
    quantity: float = 1.0
    unit_price_vnd: float
    amount_before_tax_vnd: float
    vat_rate: str
    vat_amount_vnd: float
    total_amount_vnd: float


class PokaYokeViolation(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "code": "ORPHANED_ASSET_DETECTED",
                    "severity": "ERROR",
                    "field_or_asset": "ENG-VM-09",
                    "message": "Tài sản ENG-VM-09 đang ở trạng thái ORPHANED (vô chủ sau offboarding).",
                    "remediation": "Thu hồi hoặc bàn giao tài sản cho chủ sở hữu mới trước khi xuất hóa đơn.",
                }
            ]
        }
    )

    code: str
    severity: Literal["ERROR", "WARNING"] = "ERROR"
    field_or_asset: str
    message: str
    remediation: str


class InvoiceSummaryData(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "invoice_template_code": "1/001",
                    "invoice_series": "C26TDA",
                    "invoice_number": "0000001",
                    "lookup_code": "DXOS-202612-A1B2C3D4",
                    "issue_date": "07/12/2026",
                    "issue_date_iso": "2026-12-07",
                    "signed_at": "07/12/2026 16:50:00 +07:00",
                    "billing_period": "2026-12",
                    "billing_period_label": "01/12/2026 – 31/12/2026",
                    "department_name": "Phòng Kỹ thuật",
                    "total_before_tax_vnd": 3500000.0,
                    "total_vat_vnd": 250000.0,
                    "total_payment_vnd": 3750000.0,
                    "amount_in_words_vi": "Ba triệu bảy trăm năm mươi nghìn đồng chẵn.",
                    "audit_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "poka_yoke_status": "POKA_YOKE_VERIFIED",
                }
            ]
        }
    )

    invoice_template_code: str = "1/001"
    invoice_series: str = "C26TDA"
    invoice_number: str
    lookup_code: str
    issue_date: str
    issue_date_iso: str
    signed_at: str
    billing_period: str
    billing_period_label: str
    payment_method: str = "Chuyển khoản / Phân bổ ngân sách nội bộ (Chargeback)"
    currency: str = "VND"
    exchange_rate_vnd: float = 25000.0
    department_id: Optional[str] = None
    department_code: str = "ALL"
    department_name: str
    lead_name: str = "Chưa phân công"
    seller_info: InvoicePartyInfo
    buyer_info: InvoicePartyInfo
    items: list[InvoiceLineItem]
    taxable_subtotal_vnd: float = 0.0
    non_taxable_subtotal_vnd: float = 0.0
    total_before_tax_vnd: float
    total_vat_vnd: float
    total_payment_vnd: float
    amount_in_words_vi: str
    audit_hash: str = Field(
        description="SHA-256 of the canonical invoice content (excludes invoice number and dates).",
    )
    poka_yoke_status: Literal["POKA_YOKE_VERIFIED"] = "POKA_YOKE_VERIFIED"
    signature_status: Literal["UNSIGNED"] = Field(
        default="UNSIGNED",
        description="No CA digital signature is applied; the document is an internal statement.",
    )


class GeneratePdfResponse(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "invoice_number": "0000001",
                    "lookup_code": "DXOS-202612-A1B2C3D4",
                    "bucket": "invoices",
                    "object_name": "2026-12/ENG/0000001.pdf",
                    "download_url": "https://files.example.com/invoices/2026-12/ENG/0000001.pdf?X-Amz-Signature=...",
                    "expires_in_seconds": 7200,
                    "audit_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "audit_trail_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    "signature_status": "UNSIGNED",
                }
            ]
        }
    )

    invoice_number: str
    lookup_code: str
    bucket: str = "invoices"
    object_name: str
    download_url: str
    expires_in_seconds: int = 7200
    audit_hash: str
    audit_trail_hash: str = ""
    signature_status: Literal["UNSIGNED"] = "UNSIGNED"
