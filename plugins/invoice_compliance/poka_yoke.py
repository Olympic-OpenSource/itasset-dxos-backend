# SPDX-License-Identifier: Apache-2.0

import re
from typing import Any, Sequence

from fastapi import HTTPException, status

from plugins.invoice_compliance.schemas import PokaYokeViolation

TAX_CODE_PATTERN = re.compile(r"^\d{10}(-\d{3})?$")
BILLING_PERIOD_PATTERN = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
ALLOWED_VAT_RATES = frozenset({"10%", "8%", "5%", "0%", "KCT"})


def default_vat_rate_for_asset_type(asset_type: str) -> str:
    """Return statutory VAT rate: KCT for SaaS/software licenses, 10% for cloud/infra."""
    normalized = (asset_type or "").strip().upper()
    if "SAAS" in normalized or "SOFTWARE" in normalized or "LICENSE" in normalized:
        return "KCT"
    return "10%"


def vat_rate_to_multiplier(vat_rate: str) -> float:
    """Convert statutory VAT label to numeric multiplier."""
    normalized = (vat_rate or "").strip().upper()
    if normalized == "KCT":
        return 0.0
    if normalized.endswith("%"):
        return float(normalized[:-1]) / 100.0
    raise ValueError(f"Unsupported VAT rate: {vat_rate}")


def validate_invoice_poka_yoke(
    *,
    billing_period: str,
    seller_tax_code: str,
    buyer_tax_code: str,
    assets: Sequence[dict[str, Any]],
    pending_requests: Sequence[dict[str, Any]] = (),
    vat_rates: Sequence[tuple[str, str]] = (),
) -> list[PokaYokeViolation]:
    """Pure Poka-yoke validator for Vietnam tax & FinOps governance rules."""
    violations: list[PokaYokeViolation] = []

    if not BILLING_PERIOD_PATTERN.match((billing_period or "").strip()):
        violations.append(
            PokaYokeViolation(
                code="INVALID_BILLING_PERIOD",
                severity="ERROR",
                field_or_asset="billing_period",
                message=f"Kỳ tính cước '{billing_period}' không đúng định dạng YYYY-MM.",
                remediation="Nhập kỳ tính cước hợp lệ theo định dạng YYYY-MM (VD: 2026-12).",
            )
        )

    seller_mst = (seller_tax_code or "").strip()
    if not TAX_CODE_PATTERN.match(seller_mst):
        violations.append(
            PokaYokeViolation(
                code="INVALID_TAX_CODE",
                severity="ERROR",
                field_or_asset="seller_tax_code",
                message=f"Mã số thuế bên bán '{seller_tax_code}' không hợp lệ (phải gồm 10 số hoặc 13 số dạng XXXXXXXXXX-XXX).",
                remediation="Kiểm tra lại MST đơn vị cấp phát theo đăng ký thuế Việt Nam.",
            )
        )

    buyer_mst = (buyer_tax_code or "").strip()
    if not TAX_CODE_PATTERN.match(buyer_mst):
        violations.append(
            PokaYokeViolation(
                code="INVALID_TAX_CODE",
                severity="ERROR",
                field_or_asset="buyer_tax_code",
                message=f"Mã số thuế bên mua '{buyer_tax_code}' không hợp lệ (phải gồm 10 số hoặc 13 số dạng XXXXXXXXXX-XXX).",
                remediation="Cập nhật đúng MST 10 số hoặc 13 số có dấu gạch ngang của đơn vị sử dụng.",
            )
        )

    checked_rates: list[tuple[str, str]] = list(vat_rates)
    if not checked_rates:
        for asset in assets:
            tag = str(asset.get("asset_tag") or asset.get("name") or asset.get("id") or "UNKNOWN")
            raw_rate = asset.get("vat_rate")
            rate = (
                str(raw_rate).strip().upper()
                if raw_rate is not None
                else default_vat_rate_for_asset_type(str(asset.get("asset_type", "")))
            )
            checked_rates.append((tag, rate))

    for label, rate in checked_rates:
        normalized_rate = (rate or "").strip().upper()
        if normalized_rate not in ALLOWED_VAT_RATES:
            violations.append(
                PokaYokeViolation(
                    code="INVALID_VAT_RATE",
                    severity="ERROR",
                    field_or_asset=label,
                    message=f"Thuế suất GTGT '{rate}' của mục '{label}' không thuộc danh mục hợp lệ (10%, 8%, 5%, 0%, KCT).",
                    remediation="Điều chỉnh thuế suất về 10% (hạ tầng Cloud/VM) hoặc KCT (phần mềm/SaaS).",
                )
            )

    for asset in assets:
        asset_tag = str(asset.get("asset_tag") or asset.get("name") or asset.get("id") or "UNKNOWN")
        asset_status = str(asset.get("status") or "").strip().upper()
        assigned_to = asset.get("assigned_to")

        if asset_status == "ORPHANED":
            violations.append(
                PokaYokeViolation(
                    code="ORPHANED_ASSET_DETECTED",
                    severity="ERROR",
                    field_or_asset=asset_tag,
                    message=f"Tài sản '{asset_tag}' đang ở trạng thái ORPHANED (nhân sự đã offboard / tài sản vô chủ).",
                    remediation="Thực hiện thu hồi tài nguyên tại FinOps AI hoặc bàn giao chủ sở hữu mới trước khi chốt hóa đơn.",
                )
            )
        elif not assigned_to and asset_status not in ("AVAILABLE", "REVOKED", "EXPIRED"):
            violations.append(
                PokaYokeViolation(
                    code="SHADOW_IT_UNASSIGNED",
                    severity="ERROR",
                    field_or_asset=asset_tag,
                    message=f"Tài sản '{asset_tag}' (trạng thái {asset_status}) chưa được gán chủ sở hữu (Shadow IT).",
                    remediation="Gán người chịu trách nhiệm (assigned_to) hoặc chuyển trạng thái AVAILABLE trước khi lập bảng kê.",
                )
            )

    for req in pending_requests:
        req_status = str(req.get("status") or "").strip().upper()
        if req_status == "PENDING":
            req_id = str(req.get("id") or "PENDING-REQ")
            req_type = str(req.get("request_type") or "RESOURCE_REQUEST")
            violations.append(
                PokaYokeViolation(
                    code="UNAPPROVED_REQUEST_PENDING",
                    severity="ERROR",
                    field_or_asset=req_id,
                    message=f"Yêu cầu cấp phát '{req_id}' ({req_type}) trong kỳ vẫn đang ở trạng thái PENDING chưa được Lead/IT_Admin phê duyệt.",
                    remediation="Hoàn tất phê duyệt hoặc từ chối toàn bộ đơn PENDING của phòng ban tại Trung tâm Phê duyệt [P] trước khi chốt cước.",
                )
            )

    return violations


def enforce_invoice_poka_yoke(
    *,
    billing_period: str,
    seller_tax_code: str,
    buyer_tax_code: str,
    assets: Sequence[dict[str, Any]],
    pending_requests: Sequence[dict[str, Any]] = (),
    vat_rates: Sequence[tuple[str, str]] = (),
) -> None:
    """Validate and raise HTTP 422 with structured violation list if any Poka-yoke rule fails."""
    violations = validate_invoice_poka_yoke(
        billing_period=billing_period,
        seller_tax_code=seller_tax_code,
        buyer_tax_code=buyer_tax_code,
        assets=assets,
        pending_requests=pending_requests,
        vat_rates=vat_rates,
    )
    if violations:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "POKA_YOKE_FAILED",
                "message": "Chứng từ vi phạm quy tắc kiểm soát Poka-yoke",
                "violations": [v.model_dump() for v in violations],
            },
        )
