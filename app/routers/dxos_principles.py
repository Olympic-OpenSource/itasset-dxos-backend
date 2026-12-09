# SPDX-License-Identifier: Apache-2.0
"""DX-OS 4 Technical Principles Router:
  (i)   Hot/Warm/Cold Data Lifecycle & MinIO Cold Lakehouse Archiver
  (ii)  IT/OT Convergence & ETSI NGSI-LD 1.8 Digital Twin API
  (iii) Data Governance, OpenLineage Graph & Live Data Quality Metrics
  (iv)  Zero-Trust Edge Malware Quarantine (ClamAV INSTREAM + EICAR/Magic-Byte Guard)
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import logging
import os
import socket
import struct
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from minio import Minio
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from app.auth import AuthContext, apply_rls_context, get_auth_context, get_pg_dsn

logger = logging.getLogger("itasset-dxos-principles")

router = APIRouter(tags=["DX-OS Four Technical Principles"])

NGSI_LD_CONTEXT = [
    "https://uri.etsi.org/ngsi-ld/v1/ngsi-ld-core-context-v1.8.jsonld",
]
DATALAKE_COLD_BUCKET = os.getenv("DATALAKE_COLD_BUCKET", "datalake-cold")
MAX_SCAN_BYTES = 10 * 1024 * 1024  # 10 MB

# Standard EICAR anti-virus test signature (harmless industry-standard test string)
_EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class ColdArchiveRequest(BaseModel):
    older_than_days: int = Field(default=14, ge=0, le=3650)
    include_audit_trail: bool = True


class TelemetryIngestRequest(BaseModel):
    asset_tag: str = Field(..., min_length=2, max_length=120)
    metric_name: str = Field(default="cpu_utilization_percent", min_length=2, max_length=80)
    metric_value: float = Field(..., ge=0.0, le=100000.0)
    unit: str = Field(default="percent", max_length=32)
    observed_at: Optional[str] = None


class MalwareScanRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    content_base64: Optional[str] = None
    content_text: Optional[str] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_minio_client() -> Minio:
    endpoint_url = os.getenv("MINIO_ENDPOINT", "http://minio:9000")
    parsed = urlparse(endpoint_url)
    host = parsed.netloc or endpoint_url.replace("http://", "").replace("https://", "")
    secure = parsed.scheme == "https"
    access_key = os.getenv("MINIO_ROOT_USER", "minioadmin")
    secret_key = os.getenv("MINIO_ROOT_PASSWORD", "changeme_minio_root_password")
    return Minio(host, access_key=access_key, secret_key=secret_key, secure=secure)


def _format_ngsi_ld_entity(row: dict[str, Any]) -> dict[str, Any]:
    """Map an ITAsset + latest OT telemetry row into an ETSI NGSI-LD 1.8 Digital Twin entity."""
    asset_tag = row["asset_tag"]
    observed_at = row.get("latest_recorded_at")
    if isinstance(observed_at, datetime):
        observed_iso = observed_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    elif observed_at:
        observed_iso = str(observed_at)
    else:
        observed_iso = None

    entity: dict[str, Any] = {
        "@context": NGSI_LD_CONTEXT,
        "id": f"urn:ngsi-ld:ITAsset:{asset_tag}",
        "type": "ITAsset",
        "assetName": {"type": "Property", "value": row["name"]},
        "assetCategory": {"type": "Property", "value": row["asset_type"]},
        "operationalStatus": {"type": "Property", "value": row["status"]},
        "monthlyCost": {
            "type": "Property",
            "value": round(float(row.get("monthly_cost") or 0.0), 2),
            "unitCode": row.get("currency") or "USD",
        },
        "ownedBy": {
            "type": "Relationship",
            "object": f"urn:ngsi-ld:Department:{row.get('department_id') or 'unassigned'}",
        },
    }
    if row.get("owner_username"):
        entity["assignedTo"] = {
            "type": "Relationship",
            "object": f"urn:ngsi-ld:User:{row['owner_username']}",
        }
    if row.get("latest_cpu") is not None:
        cpu_prop: dict[str, Any] = {
            "type": "Property",
            "value": round(float(row["latest_cpu"]), 4),
            "unitCode": "P1",  # UNECE percent
        }
        if observed_iso:
            cpu_prop["observedAt"] = observed_iso
        entity["cpuUtilization"] = cpu_prop
    specs = row.get("specs") or {}
    if isinstance(specs, dict) and specs.get("container_id"):
        entity["containerRuntimeId"] = {
            "type": "Property",
            "value": str(specs["container_id"]),
        }
    return entity


def _scan_with_clamav_daemon(data: bytes) -> Optional[dict[str, Any]]:
    """Send INSTREAM command to clamd (TCP 3310) when CLAMAV_HOST is configured and reachable."""
    clamav_host = os.getenv("CLAMAV_HOST", "").strip()
    if not clamav_host:
        return None
    clamav_port = int(os.getenv("CLAMAV_PORT", "3310"))
    try:
        with socket.create_connection((clamav_host, clamav_port), timeout=4.0) as sock:
            sock.sendall(b"zINSTREAM\0")
            chunk_size = 4096
            for i in range(0, len(data), chunk_size):
                chunk = data[i : i + chunk_size]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            reply = sock.recv(1024).decode("utf-8", errors="replace").strip("\x00\r\n ")
        if "FOUND" in reply:
            sig = reply.split("stream:", 1)[-1].replace("FOUND", "").strip()
            return {"engine": "clamav-clamd", "threat_detected": True, "signature": sig or reply}
        if "OK" in reply:
            return {"engine": "clamav-clamd", "threat_detected": False, "signature": None}
    except Exception as exc:
        logger.warning("ClamAV clamd unreachable at %s:%s (%s); using built-in guard.", clamav_host, clamav_port, exc)
    return None


def scan_payload_bytes(filename: str, data: bytes) -> dict[str, Any]:
    """Deterministic edge quarantine scanner (ClamAV INSTREAM when online + EICAR/magic-byte guard)."""
    if len(data) > MAX_SCAN_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum quarantine scan limit ({MAX_SCAN_BYTES} bytes).",
        )
    digest = hashlib.sha256(data).hexdigest()
    lower_name = filename.lower()

    # 1) Try ClamAV daemon if configured
    clam_res = _scan_with_clamav_daemon(data)
    if clam_res and clam_res["threat_detected"]:
        return {
            "clean": False,
            "quarantined": True,
            "threat_detected": True,
            "engine": clam_res["engine"],
            "signature": clam_res["signature"],
            "filename": filename,
            "size_bytes": len(data),
            "sha256": digest,
        }

    # 2) Built-in deterministic guard: EICAR standard antivirus test signature
    if _EICAR_SIGNATURE in data:
        return {
            "clean": False,
            "quarantined": True,
            "threat_detected": True,
            "engine": "dxos-edge-quarantine",
            "signature": "EICAR-Test-Signature",
            "filename": filename,
            "size_bytes": len(data),
            "sha256": digest,
        }

    # 3) Magic-byte polyglot / disguised executable check for document extensions
    doc_exts = (".pdf", ".csv", ".xml", ".json", ".txt", ".png", ".jpg", ".jpeg", ".md")
    if lower_name.endswith(doc_exts) and (data.startswith(b"MZ") or data.startswith(b"\x7fELF")):
        return {
            "clean": False,
            "quarantined": True,
            "threat_detected": True,
            "engine": "dxos-edge-quarantine",
            "signature": "Disguised-Executable-MagicBytes",
            "filename": filename,
            "size_bytes": len(data),
            "sha256": digest,
        }

    return {
        "clean": True,
        "quarantined": False,
        "threat_detected": False,
        "engine": clam_res["engine"] if clam_res else "dxos-edge-quarantine",
        "signature": None,
        "filename": filename,
        "size_bytes": len(data),
        "sha256": digest,
    }


# ---------------------------------------------------------------------------
# Principle (i): Hot/Warm/Cold Data Lifecycle & MinIO Cold Lakehouse
# ---------------------------------------------------------------------------


@router.post("/api/v1/datalake/archive")
def archive_cold_datalake(
    body: ColdArchiveRequest = ColdArchiveRequest(),
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    """Freeze historical telemetry & audit records into gzipped JSONL + SHA-256 manifest in MinIO datalake-cold."""
    if auth.role not in ("IT_Admin", "FinOps"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only IT_Admin or FinOps can trigger Cold Lakehouse archiving.",
        )

    now_utc = datetime.now(timezone.utc)
    stamp = now_utc.strftime("%Y%m%dT%H%M%SZ")

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute(
                """
                SELECT t.id::TEXT, a.asset_tag, t.metric_name, t.metric_value::FLOAT,
                       t.unit, t.recorded_at::TEXT
                  FROM telemetry_metrics t
                  JOIN assets a ON a.id = t.asset_id
                 WHERE t.recorded_at <= NOW() - (%s || ' days')::INTERVAL
                 ORDER BY t.recorded_at ASC
                 LIMIT 50000
                """,
                (body.older_than_days,),
            )
            telemetry_rows = cur.fetchall()

            audit_rows: list[dict[str, Any]] = []
            if body.include_audit_trail:
                cur.execute(
                    """
                    SELECT id::TEXT, actor_username, action, entity_type, entity_id,
                           prev_hash, current_hash, created_at::TEXT
                      FROM asset_audit_trail
                     WHERE created_at <= NOW() - (%s || ' days')::INTERVAL
                     ORDER BY created_at ASC
                     LIMIT 50000
                    """,
                    (body.older_than_days,),
                )
                audit_rows = cur.fetchall()

    def _pack_jsonl_gz(rows: list[dict[str, Any]]) -> tuple[bytes, str]:
        raw = "\n".join(json.dumps(r, ensure_ascii=False, default=str) for r in rows).encode("utf-8")
        gz_bytes = gzip.compress(raw)
        return gz_bytes, hashlib.sha256(gz_bytes).hexdigest()

    tel_bytes, tel_sha256 = _pack_jsonl_gz(telemetry_rows)
    tel_key = f"telemetry/telemetry_cold_{stamp}.jsonl.gz"

    uploaded_objects = [
        {"object_key": tel_key, "records": len(telemetry_rows), "size_bytes": len(tel_bytes), "sha256": tel_sha256}
    ]

    aud_bytes = b""
    aud_key = f"audit/audit_cold_{stamp}.jsonl.gz"
    if body.include_audit_trail:
        aud_bytes, aud_sha256 = _pack_jsonl_gz(audit_rows)
        uploaded_objects.append(
            {"object_key": aud_key, "records": len(audit_rows), "size_bytes": len(aud_bytes), "sha256": aud_sha256}
        )

    manifest = {
        "schema": "dxos.datalake.cold-archive.v1",
        "archived_at": now_utc.isoformat().replace("+00:00", "Z"),
        "archived_by": auth.username,
        "older_than_days": body.older_than_days,
        "bucket": DATALAKE_COLD_BUCKET,
        "objects": uploaded_objects,
    }
    manifest_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
    manifest_key = f"manifests/manifest_{stamp}.json"

    try:
        mc = _build_minio_client()
        if not mc.bucket_exists(DATALAKE_COLD_BUCKET):
            mc.make_bucket(DATALAKE_COLD_BUCKET)
        mc.put_object(DATALAKE_COLD_BUCKET, tel_key, io.BytesIO(tel_bytes), len(tel_bytes), content_type="application/gzip")
        if body.include_audit_trail:
            mc.put_object(DATALAKE_COLD_BUCKET, aud_key, io.BytesIO(aud_bytes), len(aud_bytes), content_type="application/gzip")
        mc.put_object(
            DATALAKE_COLD_BUCKET, manifest_key, io.BytesIO(manifest_bytes), len(manifest_bytes), content_type="application/json"
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"MinIO Cold Lakehouse storage unavailable: {exc}",
        ) from exc

    return {
        "status": "archived",
        "bucket": DATALAKE_COLD_BUCKET,
        "manifest_key": manifest_key,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "objects": uploaded_objects,
    }


@router.get("/api/v1/datalake/archives")
def list_cold_archives(auth: AuthContext = Depends(get_auth_context)) -> dict[str, Any]:
    """List cold-tier archive objects stored in MinIO datalake-cold bucket."""
    if auth.role not in ("Lead", "IT_Admin", "FinOps"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions.")
    try:
        mc = _build_minio_client()
        if not mc.bucket_exists(DATALAKE_COLD_BUCKET):
            return {"online": True, "bucket": DATALAKE_COLD_BUCKET, "objects": []}
        objs = [
            {
                "object_name": obj.object_name,
                "size_bytes": obj.size,
                "last_modified": obj.last_modified.isoformat() if obj.last_modified else None,
                "etag": obj.etag,
            }
            for obj in mc.list_objects(DATALAKE_COLD_BUCKET, recursive=True)
        ]
        return {"online": True, "bucket": DATALAKE_COLD_BUCKET, "count": len(objs), "objects": objs}
    except Exception as exc:
        return {"online": False, "bucket": DATALAKE_COLD_BUCKET, "error": str(exc), "objects": []}


# ---------------------------------------------------------------------------
# Principle (ii): IT/OT Convergence — ETSI NGSI-LD 1.8 Digital Twin API
# ---------------------------------------------------------------------------


@router.get("/ngsi-ld/v1/entities")
def list_ngsi_ld_entities(
    entity_type: str = Query(default="ITAsset", alias="type"),
    limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(get_auth_context),
) -> JSONResponse:
    """Expose ITAsset + real-time OT telemetry as ETSI NGSI-LD 1.8 Digital Twin entities."""
    if entity_type != "ITAsset":
        return JSONResponse(content=[], media_type="application/ld+json")

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute(
                """
                SELECT a.id::TEXT, a.asset_tag, a.name, a.asset_type, a.status,
                       a.monthly_cost::FLOAT, a.currency, a.department_id::TEXT,
                       a.specs, u.username AS owner_username,
                       lt.metric_value::FLOAT AS latest_cpu,
                       lt.recorded_at AS latest_recorded_at
                  FROM assets a
                  LEFT JOIN users u ON u.id = a.assigned_to
                  LEFT JOIN LATERAL (
                      SELECT metric_value, recorded_at
                        FROM telemetry_metrics tm
                       WHERE tm.asset_id = a.id
                         AND tm.metric_name = 'cpu_utilization_percent'
                       ORDER BY tm.recorded_at DESC
                       LIMIT 1
                  ) lt ON TRUE
                 ORDER BY a.asset_tag ASC
                 LIMIT %s
                """,
                (limit,),
            )
            rows = cur.fetchall()

    entities = [_format_ngsi_ld_entity(r) for r in rows]
    return JSONResponse(content=entities, media_type="application/ld+json")


@router.get("/ngsi-ld/v1/entities/{entity_id:path}")
def get_ngsi_ld_entity(
    entity_id: str,
    auth: AuthContext = Depends(get_auth_context),
) -> JSONResponse:
    """Retrieve a single ETSI NGSI-LD Digital Twin entity by URN or asset_tag."""
    prefix = "urn:ngsi-ld:ITAsset:"
    asset_tag = entity_id[len(prefix) :] if entity_id.startswith(prefix) else entity_id

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute(
                """
                SELECT a.id::TEXT, a.asset_tag, a.name, a.asset_type, a.status,
                       a.monthly_cost::FLOAT, a.currency, a.department_id::TEXT,
                       a.specs, u.username AS owner_username,
                       lt.metric_value::FLOAT AS latest_cpu,
                       lt.recorded_at AS latest_recorded_at
                  FROM assets a
                  LEFT JOIN users u ON u.id = a.assigned_to
                  LEFT JOIN LATERAL (
                      SELECT metric_value, recorded_at
                        FROM telemetry_metrics tm
                       WHERE tm.asset_id = a.id
                         AND tm.metric_name = 'cpu_utilization_percent'
                       ORDER BY tm.recorded_at DESC
                       LIMIT 1
                  ) lt ON TRUE
                 WHERE a.asset_tag = %s
                 LIMIT 1
                """,
                (asset_tag,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"NGSI-LD entity '{entity_id}' not found.")
    return JSONResponse(content=_format_ngsi_ld_entity(row), media_type="application/ld+json")


@router.post("/ngsi-ld/v1/telemetry/ingest", status_code=status.HTTP_201_CREATED)
def ingest_ot_telemetry(
    body: TelemetryIngestRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    """Ingest real-time OT/sensor telemetry into PostgreSQL and update Digital Twin state."""
    if auth.role not in ("IT_Admin", "FinOps", "Lead"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only IT_Admin, FinOps, or Lead can ingest OT telemetry.",
        )

    observed_dt = datetime.now(timezone.utc)
    if body.observed_at:
        try:
            observed_dt = datetime.fromisoformat(body.observed_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid observed_at ISO8601.") from exc

    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute("SELECT id::TEXT, asset_tag FROM assets WHERE asset_tag = %s LIMIT 1", (body.asset_tag,))
            asset = cur.fetchone()
            if not asset:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Asset '{body.asset_tag}' not found.")

            cur.execute(
                """
                INSERT INTO telemetry_metrics (asset_id, metric_name, metric_value, unit, labels, recorded_at)
                VALUES (%s::UUID, %s, %s, %s, %s::JSONB, %s)
                RETURNING id::TEXT, recorded_at::TEXT
                """,
                (
                    asset["id"],
                    body.metric_name,
                    body.metric_value,
                    body.unit,
                    json.dumps({"ingested_via": "ngsi-ld", "actor": auth.username}),
                    observed_dt,
                ),
            )
            inserted = cur.fetchone()
        conn.commit()

    return {
        "status": "ingested",
        "entity_id": f"urn:ngsi-ld:ITAsset:{body.asset_tag}",
        "metric_id": inserted["id"],
        "metric_name": body.metric_name,
        "metric_value": body.metric_value,
        "observedAt": observed_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


# ---------------------------------------------------------------------------
# Principle (iii): Data Governance, OpenLineage & Live Quality Indicators
# ---------------------------------------------------------------------------


@router.get("/api/v1/governance/lineage")
def get_data_lineage_and_quality(auth: AuthContext = Depends(get_auth_context)) -> dict[str, Any]:
    """Return OpenLineage-compatible data provenance graph + real-time PostgreSQL quality metrics."""
    if auth.role not in ("Lead", "IT_Admin", "FinOps"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions.")

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute(
                """
                SELECT COUNT(*)::INT AS total_metrics,
                       MAX(recorded_at) AS latest_recorded_at,
                       EXTRACT(EPOCH FROM (NOW() - MAX(recorded_at))) / 3600.0 AS freshness_hours
                  FROM telemetry_metrics
                """
            )
            tel_stats = cur.fetchone() or {}

            cur.execute("SELECT COUNT(*)::INT AS cnt FROM assets WHERE status = 'ORPHANED'")
            orphaned_cnt = (cur.fetchone() or {}).get("cnt", 0)

            cur.execute("SELECT COUNT(*)::INT AS cnt FROM asset_audit_trail")
            audit_cnt = (cur.fetchone() or {}).get("cnt", 0)

            cur.execute(
                """
                SELECT COUNT(*)::INT AS broken_links
                  FROM (
                      SELECT id, prev_hash, LAG(current_hash) OVER (ORDER BY id) AS expected_prev
                        FROM asset_audit_trail
                  ) t
                 WHERE (expected_prev IS NULL AND prev_hash <> 'GENESIS')
                    OR (expected_prev IS NOT NULL AND prev_hash <> expected_prev)
                """
            )
            chain_row = cur.fetchone() or {}

    freshness_hours = tel_stats.get("freshness_hours")
    freshness_rounded = round(float(freshness_hours), 2) if freshness_hours is not None else None
    telemetry_fresh_ok = freshness_rounded is not None and freshness_rounded <= 48.0
    audit_chain_valid = int(chain_row.get("broken_links", 0)) == 0

    return {
        "spec_version": "https://openlineage.io/spec/2-0-2/OpenLineage.json",
        "namespace": "itasset-dxos",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "lineage": {
            "sources": [
                {"id": "src-azure-traces", "name": "Azure Public Dataset v1 (CC-BY 4.0)", "target_table": "telemetry_metrics"},
                {"id": "src-azure-pricing", "name": "Azure Retail Prices API / Vantage (MIT)", "target_table": "cloud_pricing"},
                {"id": "src-keycloak-oidc", "name": "Keycloak IAM OIDC (Apache-2.0)", "target_table": "users"},
                {"id": "src-docker-proxy", "name": "Docker Socket Proxy (Apache-2.0)", "target_table": "assets"},
            ],
            "transformations": [
                {"id": "tx-poka-yoke", "name": "Backend Poka-yoke & FORCE RLS Guard", "outputs": ["assets", "asset_requests"]},
                {"id": "tx-finops-tier1", "name": "FinOps AI Deterministic SQL (NOW()-14d) + Qdrant RAG", "outputs": ["finops_recommendations"]},
                {"id": "tx-invoice-qd1450", "name": "Invoice Compliance QĐ 1450 Poka-yoke + SHA-256", "outputs": ["MinIO:invoices"]},
                {"id": "tx-cold-archiver", "name": "Cold Lakehouse Archiver (Gzip JSONL + SHA-256)", "outputs": [f"MinIO:{DATALAKE_COLD_BUCKET}"]},
            ],
            "sinks": [
                {"id": "sink-metabase-bi", "name": "Metabase BI (readonly_user)", "tier": "WARM"},
                {"id": "sink-ngsi-ld", "name": "ETSI NGSI-LD Digital Twin API", "tier": "HOT"},
                {"id": "sink-minio-cold", "name": f"MinIO Object Lakehouse ({DATALAKE_COLD_BUCKET})", "tier": "COLD"},
                {"id": "sink-audit-ledger", "name": "PostgreSQL SHA-256 Immutable Ledger", "tier": "COLD/LEGAL"},
            ],
        },
        "data_quality": {
            "total_telemetry_points": int(tel_stats.get("total_metrics") or 0),
            "telemetry_freshness_hours": freshness_rounded,
            "telemetry_fresh_ok": telemetry_fresh_ok,
            "orphaned_assets_count": int(orphaned_cnt),
            "total_audit_events": int(audit_cnt),
            "audit_chain_valid": audit_chain_valid,
        },
    }


# ---------------------------------------------------------------------------
# Principle (iv): Edge Malware Quarantine Scanner (ClamAV + EICAR Guard)
# ---------------------------------------------------------------------------


@router.post("/api/v1/security/scan-file")
def scan_uploaded_file(
    body: MalwareScanRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    """Quarantine-scan an uploaded payload via ClamAV clamd (when enabled) + built-in EICAR/magic-byte guard."""
    if body.content_base64 is not None:
        try:
            raw_bytes = base64.b64decode(body.content_base64, validate=True)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid base64 payload in content_base64.",
            ) from exc
    elif body.content_text is not None:
        raw_bytes = body.content_text.encode("utf-8")
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Either content_base64 or content_text must be provided.",
        )

    result = scan_payload_bytes(body.filename, raw_bytes)
    result["scanned_by"] = auth.username
    if not result["clean"]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=result,
        )
    return result
