# SPDX-License-Identifier: Apache-2.0
"""FinOps AI Plugin: deterministic savings calculator + Qdrant RAG + local Ollama rationale generator."""

from __future__ import annotations

import hmac
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException
from fastembed import TextEmbedding
from psycopg.rows import dict_row
from qdrant_client import QdrantClient

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("plugin-finops-ai")

POSTGRES_HOST = os.getenv("POSTGRES_HOST", "postgres")
POSTGRES_PORT = os.getenv("POSTGRES_PORT", "5432")
POSTGRES_DB = os.getenv("POSTGRES_DB", "itasset_dxos")
POSTGRES_APP_USER = os.getenv("POSTGRES_APP_USER") or os.getenv("POSTGRES_USER", "app_user")
POSTGRES_APP_PASSWORD = os.getenv("POSTGRES_APP_PASSWORD") or os.getenv(
    "POSTGRES_PASSWORD", "changeme_postgres_app_password"
)

QDRANT_URL = os.getenv("QDRANT_URL", "http://qdrant:6333").rstrip("/")
QDRANT_API_KEY = os.getenv("QDRANT_API_KEY", "").strip() or None
QDRANT_COLLECTION_NAME = os.getenv("QDRANT_COLLECTION_NAME", "itasset_policies")

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://ollama:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b")
FASTEMBED_MODEL = os.getenv("FASTEMBED_MODEL", "BAAI/bge-small-en-v1.5")

# Telemetry freshness & coverage policy (evaluated strictly against current time NOW())
IDLE_WINDOW_DAYS = max(14, int(os.getenv("IDLE_WINDOW_DAYS", "14")))
TELEMETRY_MAX_STALE_HOURS = max(1, int(os.getenv("TELEMETRY_MAX_STALE_HOURS", "48")))
RECENT_ACTIVITY_HOURS = max(1, int(os.getenv("RECENT_ACTIVITY_HOURS", "24")))
IDLE_CPU_THRESHOLD_PERCENT = float(os.getenv("IDLE_CPU_THRESHOLD_PERCENT", "5.0"))

UNVERIFIED_RAG_NOTE = "Chưa xác minh được trích dẫn quy chế (Qdrant offline hoặc không tìm thấy điều khoản phù hợp)"

_embedder_lock = threading.Lock()
_embedder_instance: TextEmbedding | None = None


def _get_finops_token() -> str:
    return (
        os.getenv("FINOPS_INTERNAL_TOKEN", "").strip()
        or os.getenv("INTERNAL_API_TOKEN", "").strip()
    )


def verify_finops_token(
    x_service_token: str | None = Header(default=None, alias="X-Service-Token"),
    x_internal_token: str | None = Header(default=None, alias="X-Internal-Token"),
    x_dxos_webhook_secret: str | None = Header(default=None, alias="X-DXOS-Webhook-Secret"),
) -> None:
    """Enforce per-service token authentication on FinOps AI plugin endpoints (P0-2)."""
    expected = _get_finops_token()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="FINOPS_INTERNAL_TOKEN is not configured on plugin-finops-ai.",
        )
    provided = (x_service_token or x_internal_token or x_dxos_webhook_secret or "").strip()
    if not provided:
        raise HTTPException(
            status_code=401,
            detail="Missing service authentication token (X-Service-Token).",
        )
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=403,
            detail="Invalid service authentication token for plugin-finops-ai.",
        )


def evaluate_idle_telemetry_window(
    samples: list[tuple[datetime, float]],
    *,
    now: datetime | None = None,
    window_days: int = IDLE_WINDOW_DAYS,
    max_stale_hours: int = TELEMETRY_MAX_STALE_HOURS,
    recent_hours: int = RECENT_ACTIVITY_HOURS,
    cpu_threshold: float = IDLE_CPU_THRESHOLD_PERCENT,
) -> dict[str, Any]:
    """Deterministic evaluator for idle VM telemetry freshness, coverage, and recent activity.

    Rejects:
      - Telemetry outside the trailing [now - window_days, now] window (no historical-only datasets)
      - Stale telemetry where newest sample is older than max_stale_hours
      - Insufficient coverage (< window_days distinct UTC days)
      - Recent workload wake-up where recent_hours average CPU >= cpu_threshold
    """
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    window_start = ref_now - timedelta(days=window_days)
    stale_cutoff = ref_now - timedelta(hours=max_stale_hours)
    recent_cutoff = ref_now - timedelta(hours=recent_hours)

    in_window: list[tuple[datetime, float]] = []
    for ts, val in samples:
        ts_utc = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
        if window_start <= ts_utc <= ref_now + timedelta(minutes=5):
            in_window.append((ts_utc, float(val)))

    if not in_window:
        return {"eligible": False, "reason": "no_samples_in_current_window"}

    latest_ts = max(ts for ts, _ in in_window)
    if latest_ts < stale_cutoff:
        return {"eligible": False, "reason": "stale_telemetry", "latest_recorded_at": latest_ts.isoformat()}

    distinct_days = len({ts.date() for ts, _ in in_window})
    if distinct_days < window_days:
        return {
            "eligible": False,
            "reason": "insufficient_day_coverage",
            "active_days": distinct_days,
            "required_days": window_days,
        }

    avg_cpu = sum(v for _, v in in_window) / len(in_window)
    if avg_cpu >= cpu_threshold:
        return {"eligible": False, "reason": "avg_cpu_above_threshold", "avg_cpu": round(avg_cpu, 4)}

    recent_vals = [v for ts, v in in_window if ts >= recent_cutoff]
    if not recent_vals:
        return {"eligible": False, "reason": "missing_recent_activity_samples"}

    recent_avg = sum(recent_vals) / len(recent_vals)
    if recent_avg >= cpu_threshold:
        return {
            "eligible": False,
            "reason": "recent_cpu_activity_detected",
            "recent_avg_cpu": round(recent_avg, 4),
        }

    return {
        "eligible": True,
        "reason": "verified_idle_window",
        "avg_cpu": round(avg_cpu, 4),
        "recent_avg_cpu": round(recent_avg, 4),
        "active_days": distinct_days,
        "sample_count": len(in_window),
        "latest_recorded_at": latest_ts.isoformat(),
    }

app = FastAPI(
    title="ITAsset DX-OS FinOps AI Plugin",
    version="0.1.0",
    description="Hot-pluggable FinOps AI analyzer grounded in Qdrant policies and local Ollama.",
)


def get_pg_dsn() -> str:
    return (
        f"host={POSTGRES_HOST} port={POSTGRES_PORT} dbname={POSTGRES_DB} "
        f"user={POSTGRES_APP_USER} password={POSTGRES_APP_PASSWORD}"
    )


def get_embedder() -> TextEmbedding:
    """Return a singleton FastEmbed TextEmbedding instance shared across requests."""
    global _embedder_instance
    if _embedder_instance is None:
        with _embedder_lock:
            if _embedder_instance is None:
                logger.info("Initializing singleton FastEmbed model '%s'...", FASTEMBED_MODEL)
                _embedder_instance = TextEmbedding(model_name=FASTEMBED_MODEL)
    return _embedder_instance


def _check_qdrant_ready() -> bool:
    try:
        resp = httpx.get(f"{QDRANT_URL}/readyz", timeout=2.0)
        return resp.is_success
    except Exception:
        return False


def _check_ollama_ready() -> bool:
    try:
        resp = httpx.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=2.0)
        return resp.is_success
    except Exception:
        return False


def _query_policy_rag(query_text: str) -> dict[str, Any]:
    """Query Qdrant top-2 policy chunks honestly — never fabricate citations when Qdrant is offline."""
    try:
        vec = list(map(float, next(get_embedder().embed([query_text]))))
        client = QdrantClient(url=QDRANT_URL, api_key=QDRANT_API_KEY, timeout=5.0)
        res = client.query_points(
            collection_name=QDRANT_COLLECTION_NAME,
            query=vec,
            limit=2,
            with_payload=True,
        )
        if not res.points:
            return {
                "rag_verified": False,
                "rag_status": "no_matching_policy",
                "citation": None,
                "excerpt": "",
                "sources": [],
            }
        citations = []
        excerpts = []
        sources = []
        for pt in res.points:
            payload = pt.payload or {}
            doc = payload.get("doc_name", "policy.md")
            pid = payload.get("policy_id", "POLICY")
            sec = payload.get("section", "General")
            txt = (payload.get("text") or "").strip().replace("\n", " ")
            citations.append(f"{pid} ({doc} - {sec})")
            excerpts.append(txt[:280])
            sources.append({"policy_id": pid, "doc_name": doc, "section": sec})
        return {
            "rag_verified": True,
            "rag_status": "verified",
            "citation": "; ".join(citations),
            "excerpt": " | ".join(excerpts),
            "sources": sources,
        }
    except Exception as exc:
        logger.warning("Qdrant RAG lookup failed (%s); marking citation as unverified.", exc)
        return {
            "rag_verified": False,
            "rag_status": "qdrant_unavailable",
            "citation": None,
            "excerpt": "",
            "sources": [],
        }


def _generate_rationale(
    client: httpx.Client,
    finding: dict[str, Any],
    rag_ctx: dict[str, Any],
) -> tuple[str, str]:
    """Generate concise rationale using local Ollama while anchoring exact Python savings and honest RAG status."""
    savings = float(finding["estimated_monthly_savings"])
    current_cost = float(finding["current_monthly_cost"])
    rec_type = finding["recommendation_type"]
    asset_tag = finding["asset_tag"]
    evidence = finding["evidence"]
    rag_verified = bool(rag_ctx.get("rag_verified"))
    citation = rag_ctx.get("citation")

    if rag_verified and citation:
        policy_clause = f"citing policy {citation}."
        policy_suffix = f"Policy: {citation}"
    else:
        policy_clause = "without fabricating any policy citation because RAG lookup is currently unavailable."
        policy_suffix = f"RAG: {UNVERIFIED_RAG_NOTE}"

    prompt = (
        f"You are a FinOps analyst. Write 1 concise sentence (max 35 words) recommending {rec_type} "
        f"for asset {asset_tag} ({evidence}), saving ${savings:.2f}/month out of ${current_cost:.2f}/month, "
        f"{policy_clause}"
    )
    fallback_text = (
        f"[{rec_type}] {asset_tag}: {evidence}. "
        f"Estimated monthly savings: ${savings:.2f} USD (current ${current_cost:.2f}/mo). "
        f"{policy_suffix}."
    )

    try:
        resp = client.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "keep_alive": "10m",
                "options": {"num_predict": 120, "temperature": 0.2},
            },
            timeout=25.0,
        )
        if resp.is_success:
            llm_summary = (resp.json().get("response") or "").strip().replace("\n", " ")
            if llm_summary:
                rationale = (
                    f"{llm_summary} "
                    f"[Verified savings: ${savings:.2f}/mo | {policy_suffix}]"
                )
                return rationale, OLLAMA_MODEL
        logger.warning("Ollama returned non-200 or empty response (%s); using fallback template.", resp.status_code)
    except Exception as exc:
        logger.warning("Ollama request failed/timed out for %s (%s); using fallback template.", asset_tag, exc)

    return fallback_text, f"{OLLAMA_MODEL}+fallback"


def _collect_tier1_findings(cur: psycopg.Cursor[Any]) -> list[dict[str, Any]]:
    """Run deterministic SQL/Python queries for Zombie VMs, Orphaned assets, and stale SaaS (>30d)."""
    findings: list[dict[str, Any]] = []

    # 1) Zombie VMs (P1-1): strictly filter trailing NOW() window, require freshness <= 48h,
    #    >= 14 distinct UTC days coverage, overall avg CPU < 5%, AND recent 24h avg CPU < 5%.
    cur.execute(
        """
        WITH vm_cpu AS (
            SELECT a.id::TEXT AS asset_id,
                   a.asset_tag,
                   a.name,
                   a.monthly_cost::FLOAT AS asset_monthly_cost,
                   COALESCE(a.specs->>'provider', 'azure') AS provider,
                   COALESCE(a.specs->>'region', 'eastus') AS region,
                   COALESCE(a.specs->>'instance_type', a.serial_or_external_id) AS instance_type,
                   AVG(t.metric_value)::FLOAT AS avg_cpu,
                   AVG(t.metric_value) FILTER (
                       WHERE t.recorded_at >= NOW() - (%s || ' hours')::INTERVAL
                   )::FLOAT AS recent_avg_cpu,
                   MAX(t.recorded_at) AS latest_recorded_at,
                   COUNT(DISTINCT DATE(t.recorded_at AT TIME ZONE 'UTC'))::INT AS active_days,
                   COUNT(t.id)::INT AS sample_count
              FROM assets a
              JOIN telemetry_metrics t ON t.asset_id = a.id
             WHERE a.status NOT IN ('REVOKED', 'ORPHANED')
               AND t.metric_name = 'cpu_utilization_percent'
               AND t.recorded_at >= NOW() - (%s || ' days')::INTERVAL
               AND t.recorded_at <= NOW() + INTERVAL '5 minutes'
             GROUP BY a.id, a.asset_tag, a.name, a.monthly_cost, a.specs, a.serial_or_external_id
            HAVING AVG(t.metric_value) < %s
               AND COUNT(DISTINCT DATE(t.recorded_at AT TIME ZONE 'UTC')) >= %s
               AND COUNT(t.id) >= %s
               AND MAX(t.recorded_at) >= NOW() - (%s || ' hours')::INTERVAL
               AND (
                   AVG(t.metric_value) FILTER (
                       WHERE t.recorded_at >= NOW() - (%s || ' hours')::INTERVAL
                   )
               ) IS NOT NULL
               AND (
                   AVG(t.metric_value) FILTER (
                       WHERE t.recorded_at >= NOW() - (%s || ' hours')::INTERVAL
                   )
               ) < %s
        )
        SELECT v.*,
               COALESCE(cp.monthly_price::FLOAT, v.asset_monthly_cost) AS resolved_monthly_cost
          FROM vm_cpu v
          LEFT JOIN cloud_pricing cp
            ON cp.provider = v.provider
           AND cp.region = v.region
           AND cp.instance_type = v.instance_type
         ORDER BY v.asset_tag
        """,
        (
            RECENT_ACTIVITY_HOURS,
            IDLE_WINDOW_DAYS,
            IDLE_CPU_THRESHOLD_PERCENT,
            IDLE_WINDOW_DAYS,
            IDLE_WINDOW_DAYS,
            TELEMETRY_MAX_STALE_HOURS,
            RECENT_ACTIVITY_HOURS,
            RECENT_ACTIVITY_HOURS,
            IDLE_CPU_THRESHOLD_PERCENT,
        ),
    )
    for row in cur.fetchall():
        cost = round(float(row["resolved_monthly_cost"] or 0.0), 2)
        if cost <= 0:
            continue
        avg_cpu = float(row["avg_cpu"])
        if avg_cpu < 2.0:
            rec_type = "TERMINATE_IDLE"
            savings = cost
            confidence = 0.950
        else:
            rec_type = "RIGHTSIZE_DOWN"
            savings = round(cost * 0.5, 2)
            confidence = 0.880
        findings.append(
            {
                "category": "zombie_vm",
                "asset_id": row["asset_id"],
                "asset_tag": row["asset_tag"],
                "recommendation_type": rec_type,
                "current_monthly_cost": cost,
                "estimated_monthly_savings": savings,
                "confidence_score": confidence,
                "evidence": (
                    f"CPU avg {avg_cpu:.2f}% (<5%) across {row['active_days']} days "
                    f"on {row['instance_type'] or 'VM'}"
                ),
            }
        )

    # 2) Orphaned Assets (offboarded personnel)
    cur.execute(
        """
        SELECT a.id::TEXT AS asset_id,
               a.asset_tag,
               a.asset_type,
               a.monthly_cost::FLOAT AS monthly_cost,
               COALESCE(u.username, 'offboarded-user') AS owner_username
          FROM assets a
          LEFT JOIN users u ON u.id = a.assigned_to
         WHERE a.status = 'ORPHANED'
           AND a.monthly_cost > 0
         ORDER BY a.asset_tag
        """
    )
    for row in cur.fetchall():
        cost = round(float(row["monthly_cost"]), 2)
        findings.append(
            {
                "category": "orphaned",
                "asset_id": row["asset_id"],
                "asset_tag": row["asset_tag"],
                "recommendation_type": "RECLAIM_ORPHANED",
                "current_monthly_cost": cost,
                "estimated_monthly_savings": cost,
                "confidence_score": 0.990,
                "evidence": f"status=ORPHANED assigned to offboarded account '{row['owner_username']}'",
            }
        )

    # 3) Unused SaaS Licenses (> 30 days inactive)
    cur.execute(
        """
        SELECT a.id::TEXT AS asset_id,
               a.asset_tag,
               a.name,
               a.monthly_cost::FLOAT AS monthly_cost,
               a.specs->>'last_login_at' AS last_login_at,
               COALESCE(NULLIF(a.specs->>'inactive_days', ''), '0')::INT AS inactive_days
          FROM assets a
         WHERE a.asset_type = 'SAAS_LICENSE'
           AND a.status <> 'REVOKED'
           AND a.monthly_cost > 0
           AND (
               COALESCE(NULLIF(a.specs->>'inactive_days', ''), '0')::INT > 30
               OR (
                   NULLIF(a.specs->>'last_login_at', '') IS NOT NULL
                   AND (a.specs->>'last_login_at')::TIMESTAMPTZ < NOW() - INTERVAL '30 days'
               )
           )
         ORDER BY a.asset_tag
        """
    )
    for row in cur.fetchall():
        cost = round(float(row["monthly_cost"]), 2)
        days = int(row["inactive_days"] or 0)
        days_desc = f"{days} days inactive" if days > 30 else f"last_login_at={row['last_login_at']}"
        findings.append(
            {
                "category": "unused_saas",
                "asset_id": row["asset_id"],
                "asset_tag": row["asset_tag"],
                "recommendation_type": "REVOKE_UNUSED_SAAS",
                "current_monthly_cost": cost,
                "estimated_monthly_savings": cost,
                "confidence_score": 0.920,
                "evidence": f"SaaS license '{row['name']}' unused (>30d: {days_desc})",
            }
        )

    return findings


@app.on_event("startup")
def _warmup_embedder() -> None:
    try:
        get_embedder()
    except Exception as exc:
        logger.warning("FastEmbed warmup failed on startup: %s", exc)


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "plugin-finops-ai",
        "qdrant_ready": _check_qdrant_ready(),
        "ollama_ready": _check_ollama_ready(),
    }


@app.post("/analyze")
def analyze(_auth: None = Depends(verify_finops_token)) -> dict[str, Any]:
    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_role', 'System', true)")

            cur.execute(
                """
                SELECT asset_id::TEXT
                  FROM finops_recommendations
                 WHERE status = 'OPEN'
                   AND asset_id IS NOT NULL
                """
            )
            existing_open_assets = {r["asset_id"] for r in cur.fetchall()}

            all_findings = _collect_tier1_findings(cur)
            new_findings = [f for f in all_findings if f["asset_id"] not in existing_open_assets]
            skipped_existing = len(all_findings) - len(new_findings)

            rag_by_category: dict[str, dict[str, Any]] = {}
            if new_findings:
                rag_queries = {
                    "zombie_vm": "zombie VM CPU below 5 percent 14 days FinOps Foundation",
                    "orphaned": "NIST SP 800-53 AC-2 ISO/IEC 27001 A.9.2.6 offboarded orphaned assets",
                    "unused_saas": "SaaS license governance 30 days no login activity revoke",
                }
                for cat, qtext in rag_queries.items():
                    if any(f["category"] == cat for f in new_findings):
                        rag_by_category[cat] = _query_policy_rag(qtext)

            created_items: list[dict[str, Any]] = []
            with httpx.Client(timeout=25.0) as http_client:
                for finding in new_findings:
                    rag_ctx = rag_by_category[finding["category"]]
                    rationale, model_used = _generate_rationale(http_client, finding, rag_ctx)
                    cur.execute(
                        """
                        INSERT INTO finops_recommendations (
                            asset_id, recommendation_type, current_monthly_cost,
                            estimated_monthly_savings, confidence_score, rationale, ai_model, status
                        )
                        VALUES (%s::UUID, %s, %s, %s, %s, %s, %s, 'OPEN')
                        RETURNING id::TEXT
                        """,
                        (
                            finding["asset_id"],
                            finding["recommendation_type"],
                            finding["current_monthly_cost"],
                            finding["estimated_monthly_savings"],
                            finding["confidence_score"],
                            rationale,
                            model_used,
                        ),
                    )
                    rec_id = cur.fetchone()["id"]
                    created_items.append(
                        {
                            "id": rec_id,
                            "asset_id": finding["asset_id"],
                            "asset_tag": finding["asset_tag"],
                            "category": finding["category"],
                            "recommendation_type": finding["recommendation_type"],
                            "estimated_monthly_savings": finding["estimated_monthly_savings"],
                            "ai_model": model_used,
                        }
                    )

            cur.execute(
                """
                SELECT COUNT(*)::INT AS open_count,
                       COALESCE(SUM(estimated_monthly_savings), 0)::FLOAT AS total_open_savings
                  FROM finops_recommendations
                 WHERE status = 'OPEN'
                """
            )
            totals = cur.fetchone()
        conn.commit()

    by_category: dict[str, int] = {}
    for item in created_items:
        by_category[item["category"]] = by_category.get(item["category"], 0) + 1

    return {
        "status": "completed",
        "detected_total": len(all_findings),
        "created_count": len(created_items),
        "skipped_existing_open": skipped_existing,
        "created_by_category": by_category,
        "total_open_recommendations": totals["open_count"],
        "total_open_monthly_savings_usd": round(float(totals["total_open_savings"]), 2),
    }
