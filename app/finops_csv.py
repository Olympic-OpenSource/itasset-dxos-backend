# SPDX-License-Identifier: Apache-2.0
"""CSV export of open FinOps recommendations. Savings stay the stored amounts."""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any

_POLICY_RE = re.compile(r"\|\s*Policy:\s*([^\]\n]+)", re.IGNORECASE)
MISSING_CITATION = "Chưa có nguồn trích dẫn"


def policy_citation(rationale: Any) -> str:
    if not isinstance(rationale, str):
        return MISSING_CITATION
    match = _POLICY_RE.search(rationale)
    if not match:
        return MISSING_CITATION
    text = match.group(1).strip()
    return text or MISSING_CITATION


def build_finops_csv(items: list[dict[str, Any]]) -> str:
    """UTF-8 BOM CSV of OPEN rows only. Closed rows are dropped even if passed in."""
    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "Mã tài sản",
            "Loại khuyến nghị",
            "Chi phí hiện tại",
            "Tiền tệ chi phí",
            "Tiền tiết kiệm dự kiến",
            "Tiền tệ tiết kiệm",
            "Chính sách trích dẫn",
            "Nhà cung cấp",
            "Phòng ban",
            "Ngày tạo",
        ]
    )
    for item in items:
        if str(item.get("status") or "").upper() != "OPEN":
            continue
        currency = str(item.get("currency") or "USD").upper()
        writer.writerow(
            [
                item.get("asset_tag") or "",
                item.get("recommendation_type") or "",
                item.get("current_monthly_cost") if item.get("current_monthly_cost") is not None else "",
                currency,
                item.get("estimated_monthly_savings")
                if item.get("estimated_monthly_savings") is not None
                else "",
                currency,
                policy_citation(item.get("rationale")),
                item.get("provider") or "",
                item.get("department_name") or "",
                item.get("created_at") or "",
            ]
        )
    return buffer.getvalue()


def export_filename(now: datetime | None = None) -> str:
    moment = now or datetime.now(timezone.utc)
    return f"finops-recommendations-{moment.date().isoformat()}.csv"
