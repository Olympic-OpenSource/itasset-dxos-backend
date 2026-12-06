# SPDX-License-Identifier: Apache-2.0
"""Sandbox quotes from cloud_pricing. Money is computed here, never by an LLM."""

from __future__ import annotations

import math
from typing import Any, Optional

HOURS_PER_DAY = 24


def period_cost_usd(hourly_price: float, ttl_days: float) -> float:
    """Charge the matched SKU's hourly price for the requested lifetime."""
    return round(float(hourly_price) * HOURS_PER_DAY * float(ttl_days), 2)


def build_quote(
    sku: Optional[dict[str, Any]],
    *,
    cpu: float,
    memory_mb: int,
    ttl_days: float,
    budget_limit: Optional[float],
    current_spend: float,
    pending_commit: float,
) -> dict[str, Any]:
    """Assemble a quote. Missing USD SKU or mixed currency is not a usable quote."""
    memory_gb = round(memory_mb / 1024.0, 4)
    base = {
        "available": False,
        "within_budget": False,
        "budget_configured": False,
        "cpu": cpu,
        "memory_mb": memory_mb,
        "memory_gb": memory_gb,
        "ttl_days": ttl_days,
        "currency": None,
        "provider": None,
        "region": None,
        "instance_type": None,
        "vcpu": None,
        "priced_memory_gb": None,
        "hourly_price": None,
        "catalog_monthly_price": None,
        "estimated_period_cost": None,
        "estimated_monthly_cost": None,
        "budget_limit": budget_limit,
        "current_spend": round(float(current_spend or 0), 2),
        "pending_commit": round(float(pending_commit or 0), 2),
        "remaining_after": None,
        "over_amount": None,
        "price_unit": "hour",
        "reason": None,
    }
    if not sku:
        base["reason"] = "no_pricing"
        return base

    currency = str(sku.get("currency") or "").strip().upper()
    hourly = sku.get("hourly_price")
    if currency != "USD" or hourly is None:
        base["reason"] = "currency_mismatch" if currency and currency != "USD" else "no_pricing"
        base["currency"] = currency or None
        return base

    period = period_cost_usd(float(hourly), ttl_days)
    catalog = sku.get("monthly_price")
    committed = round(float(current_spend or 0) + float(pending_commit or 0), 2)
    limit = None if budget_limit is None else float(budget_limit)
    configured = limit is not None and limit > 0
    projected = round(committed + period, 2)
    if configured:
        within = projected <= limit
        remaining = round(limit - projected, 2)
        over = round(projected - limit, 2) if not within else 0.0
    else:
        within = True
        remaining = None
        over = 0.0

    base.update(
        {
            "available": True,
            "within_budget": within,
            "budget_configured": configured,
            "currency": "USD",
            "provider": sku.get("provider"),
            "region": sku.get("region"),
            "instance_type": sku.get("instance_type"),
            "vcpu": sku.get("vcpu"),
            "priced_memory_gb": sku.get("memory_gb"),
            "hourly_price": round(float(hourly), 6),
            "catalog_monthly_price": None if catalog is None else round(float(catalog), 2),
            "estimated_period_cost": period,
            "estimated_monthly_cost": period,
            "remaining_after": remaining,
            "over_amount": over,
            "reason": None if within else "budget_exceeded",
        }
    )
    return base


_SKU_SQL = """
    SELECT provider, region, instance_type, vcpu, memory_gb,
           hourly_price::FLOAT AS hourly_price,
           monthly_price::FLOAT AS monthly_price,
           UPPER(currency) AS currency
      FROM cloud_pricing
     WHERE UPPER(COALESCE(currency, '')) = 'USD'
       AND hourly_price IS NOT NULL
       AND vcpu IS NOT NULL
       AND memory_gb IS NOT NULL
       AND vcpu >= %s
       AND memory_gb >= %s
     ORDER BY vcpu ASC, memory_gb ASC, hourly_price ASC
     LIMIT 1
"""


def load_sandbox_quote(
    cur: Any,
    *,
    department_id: Optional[str],
    cpu: float,
    memory_mb: int,
    ttl_days: float,
    lock_department: bool,
) -> dict[str, Any]:
    """Read the smallest fitting USD SKU and the department's committed spend."""
    vcpu_need = max(1, math.ceil(cpu - 1e-9))
    memory_gb_need = memory_mb / 1024.0
    cur.execute(_SKU_SQL, (vcpu_need, memory_gb_need))
    sku = cur.fetchone()
    if not sku or str(sku.get("currency") or "").upper() != "USD" or sku.get("hourly_price") is None:
        return build_quote(
            sku if sku and str(sku.get("currency") or "").upper() == "USD" else None,
            cpu=cpu,
            memory_mb=memory_mb,
            ttl_days=ttl_days,
            budget_limit=None,
            current_spend=0.0,
            pending_commit=0.0,
        )

    budget_limit: Optional[float] = None
    current_spend = 0.0
    pending_commit = 0.0
    if department_id:
        lock_sql = "SELECT budget_limit::FLOAT AS budget_limit FROM departments WHERE id = %s::UUID"
        if lock_department:
            lock_sql += " FOR UPDATE"
        cur.execute(lock_sql, (department_id,))
        dept = cur.fetchone()
        if dept and dept.get("budget_limit") is not None:
            budget_limit = float(dept["budget_limit"])
        if budget_limit is not None and budget_limit > 0:
            cur.execute(
                """
                SELECT COALESCE(SUM(monthly_cost), 0)::FLOAT AS current_spend
                  FROM assets
                 WHERE department_id = %s::UUID
                   AND status <> 'REVOKED'
                   AND UPPER(COALESCE(NULLIF(TRIM(currency), ''), 'USD')) = 'USD'
                """,
                (department_id,),
            )
            current_spend = float(cur.fetchone()["current_spend"])
            cur.execute(
                """
                SELECT COALESCE(
                         SUM(NULLIF(requested_specs->>'estimated_period_cost', '')::NUMERIC),
                         0
                       )::FLOAT AS pending_commit
                  FROM asset_requests
                 WHERE department_id = %s::UUID
                   AND status = 'PENDING'
                   AND UPPER(COALESCE(requested_specs->>'currency', 'USD')) = 'USD'
                """,
                (department_id,),
            )
            pending_commit = float(cur.fetchone()["pending_commit"])

    return build_quote(
        sku,
        cpu=cpu,
        memory_mb=memory_mb,
        ttl_days=ttl_days,
        budget_limit=budget_limit,
        current_spend=current_spend,
        pending_commit=pending_commit,
    )
