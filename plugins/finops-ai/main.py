# SPDX-License-Identifier: Apache-2.0
"""FinOps AI Plugin: deterministic savings calculator + Qdrant RAG + local Ollama rationale generator."""

from __future__ import annotations

import logging
import os
import threading
from typing import Any

import httpx
import psycopg
from fastapi import FastAPI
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

_embedder_lock = threading.Lock()
_embedder_instance: TextEmbedding | None = None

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


def _query_policy_rag(query_text: str, default_citation: str) -> dict[str, str]:
    """Query Qdrant top-2 policy chunks and return condensed context + citation string."""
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
            return {"citation": default_citation, "excerpt": default_citation}
        citations = []
        excerpts = []
        for pt in res.points:
            payload = pt.payload or {}
            doc = payload.get("doc_name", "policy.md")
            pid = payload.get("policy_id", "POLICY")
            sec = payload.get("section", "General")
            txt = (payload.get("text") or "").strip().replace("\n", " ")
            citations.append(f"{pid} ({doc} - {sec})")
            excerpts.append(txt[:280])
        return {
            "citation": "; ".join(citations),
            "excerpt": " | ".join(excerpts),
        }
    except Exception as exc:
        logger.warning("Qdrant RAG lookup failed (%s); using default policy citation.", exc)
        return {"citation": default_citation, "excerpt": default_citation}


def _generate_rationale(
    client: httpx.Client,
    finding: dict[str, Any],
    rag_ctx: dict[str, str],
) -> tuple[str, str]:
    """Generate concise rationale using local Ollama while anchoring exact Python savings and citation."""
    savings = float(finding["estimated_monthly_savings"])
    current_cost = float(finding["current_monthly_cost"])
    rec_type = finding["recommendation_type"]
    asset_tag = finding["asset_tag"]
    evidence = finding["evidence"]
    citation = rag_ctx["citation"]

    prompt = (
        f"You are a FinOps analyst. Write 1 concise sentence (max 35 words) recommending {rec_type} "
        f"for asset {asset_tag} ({evidence}), saving ${savings:.2f}/month out of ${current_cost:.2f}/month, "
        f"citing policy {citation}."
    )
    fallback_text = (
        f"[{rec_type}] {asset_tag}: {evidence}. "
        f"Estimated monthly savings: ${savings:.2f} USD (current ${current_cost:.2f}/mo). "
        f"Policy: {citation}."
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
                    f"[Verified savings: ${savings:.2f}/mo | Policy: {citation}]"
                )
                return rationale, OLLAMA_MODEL
        logger.warning("Ollama returned non-200 or empty response (%s); using fallback template.", resp.status_code)
    except Exception as exc:
        logger.warning("Ollama request failed/timed out for %s (%s); using fallback template.", asset_tag, exc)

    return fallback_text, f"{OLLAMA_MODEL}+fallback"


def _collect_tier1_findings(cur: psycopg.Cursor[Any]) -> list[dict[str, Any]]:
    """Run deterministic SQL/Python queries for Zombie VMs, Orphaned assets, and stale SaaS (>30d)."""
    findings: list[dict[str, Any]] = []

    # 1) Zombie VMs: filter strictly metric_name='cpu_utilization_percent', avg < 5.0%, >= 14 days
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
                   COUNT(DISTINCT DATE(t.recorded_at AT TIME ZONE 'UTC'))::INT AS active_days
              FROM assets a
              JOIN telemetry_metrics t ON t.asset_id = a.id
             WHERE a.status NOT IN ('REVOKED', 'ORPHANED')
               AND t.metric_name = 'cpu_utilization_percent'
             GROUP BY a.id, a.asset_tag, a.name, a.monthly_cost, a.specs, a.serial_or_external_id
            HAVING AVG(t.metric_value) < 5.0
               AND COUNT(DISTINCT DATE(t.recorded_at AT TIME ZONE 'UTC')) >= 14
        )
        SELECT v.*,
               COALESCE(cp.monthly_price::FLOAT, v.asset_monthly_cost) AS resolved_monthly_cost
          FROM vm_cpu v
          LEFT JOIN cloud_pricing cp
            ON cp.provider = v.provider
           AND cp.region = v.region
           AND cp.instance_type = v.instance_type
         ORDER BY v.asset_tag
        """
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
def analyze() -> dict[str, Any]:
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

            rag_by_category: dict[str, dict[str, str]] = {}
            if new_findings:
                rag_queries = {
                    "zombie_vm": (
                        "zombie VM CPU below 5 percent 14 days FinOps Foundation",
                        "FINOPS-IDLE-RESOURCES (finops_idle_resources_policy.md)",
                    ),
                    "orphaned": (
                        "NIST SP 800-53 AC-2 ISO/IEC 27001 A.9.2.6 offboarded orphaned assets",
                        "NIST-SP800-53-AC2 (nist_sp800_53_ac2.md / ISO 27001 A.9.2.6)",
                    ),
                    "unused_saas": (
                        "SaaS license governance 30 days no login activity revoke",
                        "SAAS-LICENSE-GOVERNANCE (saas_license_governance.md)",
                    ),
                }
                for cat, (qtext, fallback_cit) in rag_queries.items():
                    if any(f["category"] == cat for f in new_findings):
                        rag_by_category[cat] = _query_policy_rag(qtext, fallback_cit)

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
