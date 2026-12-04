# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
import psycopg
from fastapi import HTTPException, status
from psycopg.rows import dict_row

from app.auth import AuthContext, apply_rls_context, get_pg_dsn

EXCLUDED_ASSET_STATUSES = ("REVOKED", "EXPIRED")
IDLE_CPU_THRESHOLD_PCT = 5.0


def normalize_currency(raw: Optional[str]) -> str:
    clean = (raw or "USD").strip().upper()
    return clean or "USD"


def classify_ownership_anomaly(
    asset_status: Optional[str],
    assigned_to: Optional[str],
    owner_is_active: Optional[bool],
) -> Optional[str]:
    """Classify ownership/Shadow IT anomalies without treating AVAILABLE pool as Shadow IT."""
    st = (asset_status or "").strip().upper()
    if st in EXCLUDED_ASSET_STATUSES:
        return None
    is_orphaned = st == "ORPHANED"
    is_offboarded_owner = assigned_to is not None and owner_is_active is False

    if is_orphaned and is_offboarded_owner:
        return "Orphaned (Offboarded owner)"
    if is_orphaned:
        return "Orphaned"
    if is_offboarded_owner:
        return "Offboarded owner"
    if assigned_to is None:
        if st == "AVAILABLE":
            return "Unassigned (Available Pool)"
        return "Unassigned (Shadow IT)"
    return None


def compute_cost_summary_from_rows(
    assets: list[dict[str, Any]],
    telemetry_rows: list[dict[str, Any]],
    recommendation_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Aggregate KPI, department costs, idle assets, Shadow IT, offboarded assets, and savings."""
    active_assets = [
        a for a in assets if (a.get("status") or "").strip().upper() not in EXCLUDED_ASSET_STATUSES
    ]

    currency_totals_map: dict[str, dict[str, Any]] = {}
    dept_map: dict[tuple[str, str], dict[str, Any]] = {}
    shadow_it_count = 0
    offboarded_asset_count = 0
    anomalies: list[dict[str, Any]] = []

    for asset in active_assets:
        currency = normalize_currency(asset.get("currency"))
        cost = max(0.0, float(asset.get("monthly_cost") or 0.0))
        asset_type = (asset.get("asset_type") or "").strip().upper()

        curr_entry = currency_totals_map.setdefault(
            currency,
            {"currency": currency, "total_monthly_cost": 0.0, "asset_count": 0},
        )
        curr_entry["total_monthly_cost"] = round(curr_entry["total_monthly_cost"] + cost, 2)
        curr_entry["asset_count"] += 1

        dept_id = asset.get("department_id")
        dept_key = str(dept_id) if dept_id else "UNASSIGNED"
        dept_name = asset.get("department_name") or asset.get("department_code") or "Chưa phân bổ phòng ban"
        dept_code = asset.get("department_code") or "UNASSIGNED"

        dept_entry = dept_map.setdefault(
            (dept_key, currency),
            {
                "department_id": dept_id,
                "department_code": dept_code,
                "department_name": dept_name,
                "currency": currency,
                "asset_count": 0,
                "cloud_vm_count": 0,
                "saas_count": 0,
                "total_monthly_cost": 0.0,
                "average_monthly_cost": 0.0,
            },
        )
        dept_entry["asset_count"] += 1
        if asset_type == "CLOUD_VM":
            dept_entry["cloud_vm_count"] += 1
        elif asset_type == "SAAS_LICENSE":
            dept_entry["saas_count"] += 1
        dept_entry["total_monthly_cost"] = round(dept_entry["total_monthly_cost"] + cost, 2)

        classification = classify_ownership_anomaly(
            asset.get("status"),
            asset.get("assigned_to"),
            asset.get("owner_is_active"),
        )
        if classification == "Unassigned (Shadow IT)":
            shadow_it_count += 1
        if classification in ("Offboarded owner", "Orphaned (Offboarded owner)"):
            offboarded_asset_count += 1
        if classification and classification != "Unassigned (Available Pool)":
            anomalies.append(
                {
                    "asset_id": asset.get("id"),
                    "asset_tag": asset.get("asset_tag"),
                    "name": asset.get("name"),
                    "asset_type": asset.get("asset_type"),
                    "status": asset.get("status"),
                    "classification": classification,
                    "owner_username": asset.get("owner_username"),
                    "department_name": dept_name,
                    "monthly_cost": round(cost, 2),
                    "currency": currency,
                }
            )

    department_costs = []
    for entry in dept_map.values():
        count = entry["asset_count"]
        entry["average_monthly_cost"] = round(entry["total_monthly_cost"] / count, 2) if count > 0 else 0.0
        department_costs.append(entry)
    department_costs.sort(key=lambda item: (-item["total_monthly_cost"], item["department_name"]))

    currency_totals = sorted(
        currency_totals_map.values(),
        key=lambda item: (-item["total_monthly_cost"], item["currency"]),
    )
    primary_currency = currency_totals[0]["currency"] if currency_totals else "USD"
    primary_total_cost = currency_totals[0]["total_monthly_cost"] if currency_totals else 0.0

    idle_assets = []
    for row in telemetry_rows:
        avg_cpu = row.get("avg_cpu_pct")
        if avg_cpu is not None and float(avg_cpu) < IDLE_CPU_THRESHOLD_PCT:
            idle_assets.append(
                {
                    "asset_id": row.get("asset_id"),
                    "asset_tag": row.get("asset_tag"),
                    "name": row.get("asset_name"),
                    "avg_cpu_pct": round(float(avg_cpu), 2),
                    "sample_count": int(row.get("sample_count") or 0),
                    "monthly_cost": round(float(row.get("monthly_cost") or 0.0), 2),
                    "currency": normalize_currency(row.get("currency")),
                }
            )

    estimated_savings = round(
        sum(
            max(0.0, float(r.get("estimated_monthly_savings") or 0.0))
            for r in recommendation_rows
            if (r.get("status") or "").strip().upper() == "OPEN"
        ),
        2,
    )
    realized_savings = round(
        sum(
            max(0.0, float(r.get("estimated_monthly_savings") or 0.0))
            for r in recommendation_rows
            if (r.get("status") or "").strip().upper() == "EXECUTED"
        ),
        2,
    )

    telemetry_available = len(telemetry_rows) > 0
    return {
        "total_monthly_cost": primary_total_cost,
        "currency": primary_currency,
        "currency_totals": currency_totals,
        "asset_count": len(active_assets),
        "idle_asset_count": len(idle_assets),
        "idle_assets": idle_assets,
        "telemetry_available": telemetry_available,
        "utilization_note": (
            None
            if telemetry_available
            else "Chưa có dữ liệu telemetry_metrics (cpu_utilization_percent); không tạo dữ liệu giả."
        ),
        "estimated_savings": estimated_savings,
        "realized_savings": realized_savings,
        "department_costs": department_costs,
        "shadow_it_count": shadow_it_count,
        "offboarded_asset_count": offboarded_asset_count,
        "ownership_anomalies": anomalies,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


def fetch_analytics_cost_summary(auth: AuthContext) -> dict[str, Any]:
    if auth.role not in ("FinOps", "IT_Admin", "Lead"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only FinOps, IT_Admin, or Lead can access analytics summary",
        )

    dept_filter_sql = ""
    params: list[Any] = []
    if auth.role == "Lead":
        if not auth.department_id:
            return compute_cost_summary_from_rows([], [], [])
        dept_filter_sql = " AND a.department_id = %s::UUID"
        params.append(auth.department_id)

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)

            cur.execute(
                f"""
                SELECT a.id::TEXT AS id,
                       a.asset_tag,
                       a.name,
                       a.asset_type,
                       a.status,
                       a.department_id::TEXT AS department_id,
                       d.code AS department_code,
                       d.name AS department_name,
                       a.assigned_to::TEXT AS assigned_to,
                       u.username AS owner_username,
                       u.is_active AS owner_is_active,
                       COALESCE(a.monthly_cost, 0)::FLOAT AS monthly_cost,
                       COALESCE(UPPER(NULLIF(TRIM(a.currency), '')), 'USD') AS currency
                  FROM assets a
                  LEFT JOIN departments d ON d.id = a.department_id
                  LEFT JOIN users u ON u.id = a.assigned_to
                 WHERE a.status NOT IN ('REVOKED', 'EXPIRED')
                   {dept_filter_sql}
                """,
                params,
            )
            asset_rows = cur.fetchall()

            cur.execute(
                f"""
                SELECT a.id::TEXT AS asset_id,
                       a.asset_tag,
                       a.name AS asset_name,
                       COALESCE(a.monthly_cost, 0)::FLOAT AS monthly_cost,
                       COALESCE(UPPER(NULLIF(TRIM(a.currency), '')), 'USD') AS currency,
                       AVG(tm.metric_value)::FLOAT AS avg_cpu_pct,
                       COUNT(tm.id)::INT AS sample_count
                  FROM assets a
                  INNER JOIN telemetry_metrics tm ON tm.asset_id = a.id
                 WHERE a.status NOT IN ('REVOKED', 'EXPIRED')
                   AND tm.metric_name = 'cpu_utilization_percent'
                   {dept_filter_sql}
                 GROUP BY a.id, a.asset_tag, a.name, a.monthly_cost, a.currency
                """,
                params,
            )
            telemetry_rows = cur.fetchall()

            cur.execute(
                f"""
                SELECT fr.id::TEXT AS id,
                       fr.status,
                       COALESCE(fr.estimated_monthly_savings, 0)::FLOAT AS estimated_monthly_savings
                  FROM finops_recommendations fr
                  LEFT JOIN assets a ON a.id = fr.asset_id
                 WHERE TRUE
                   {dept_filter_sql}
                """,
                params,
            )
            rec_rows = cur.fetchall()

    return compute_cost_summary_from_rows(asset_rows, telemetry_rows, rec_rows)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_metabase_hs256_jwt(payload: dict[str, Any], secret: str) -> str:
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def build_metabase_embed_response(
    auth: AuthContext,
    dashboard_id: Optional[int],
    check_health: bool = True,
) -> dict[str, Any]:
    if auth.role not in ("FinOps", "IT_Admin", "Lead"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only FinOps, IT_Admin, or Lead can access Metabase embed URL",
        )

    site_url = os.getenv("METABASE_SITE_URL", "").strip().rstrip("/")
    secret = os.getenv("METABASE_EMBEDDING_SECRET", "").strip()
    if not site_url or not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Metabase signed embedding is not configured on backend",
        )

    default_dash_raw = os.getenv("METABASE_DEFAULT_DASHBOARD_ID", "").strip()
    resolved_dashboard_id = dashboard_id
    if resolved_dashboard_id is None and default_dash_raw.isdigit():
        resolved_dashboard_id = int(default_dash_raw)
    if resolved_dashboard_id is None or resolved_dashboard_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or missing dashboard_id",
        )

    if check_health:
        try:
            health_resp = httpx.get(f"{site_url}/api/health", timeout=2.5)
            if not health_resp.is_success:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Metabase service is unavailable",
                )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Metabase service is unavailable",
            ) from exc

    ttl_raw = os.getenv("METABASE_EMBED_TTL_SECONDS", "600").strip()
    ttl_seconds = max(60, min(3600, int(ttl_raw) if ttl_raw.isdigit() else 600))
    now_ts = int(time.time())
    exp_ts = now_ts + ttl_seconds

    params: dict[str, Any] = {}
    if auth.role == "Lead" and auth.department_id:
        params["department_id"] = auth.department_id

    token = sign_metabase_hs256_jwt(
        {
            "resource": {"dashboard": resolved_dashboard_id},
            "params": params,
            "exp": exp_ts,
        },
        secret,
    )
    embed_url = f"{site_url}/embed/dashboard/{token}#bordered=true&titled=true"
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()

    return {
        "embed_url": embed_url,
        "expires_at": expires_at,
        "dashboard_id": resolved_dashboard_id,
    }
