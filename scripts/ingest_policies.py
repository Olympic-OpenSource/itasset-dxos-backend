# SPDX-License-Identifier: Apache-2.0
"""Idempotent policy uploader (MinIO) & RAG vector ingestor (Qdrant + FastEmbed)."""

from __future__ import annotations

import os
import re
import socket
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastembed import TextEmbedding
from minio import Minio
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICIES_DIR = REPO_ROOT / "data" / "policies"
BACKEND_ENV = REPO_ROOT / ".env"
CORE_ENV = REPO_ROOT.parent / "itasset-dxos-core" / ".env"

POLICY_FILES: list[tuple[str, str]] = [
    ("nist_sp800_53_ac2.md", "NIST-SP800-53-AC2"),
    ("finops_idle_resources_policy.md", "FINOPS-IDLE-RESOURCES"),
    ("saas_license_governance.md", "SAAS-LICENSE-GOVERNANCE"),
]

UUID5_NAMESPACE = uuid.UUID("8f4c3d9a-4f10-4e4e-9c2a-71a0b5412026")
H2_SPLIT_RE = re.compile(r"(?m)^##\s+(.+)$")


def load_env_file(path: Path) -> None:
    """Load key=value entries from an env file into os.environ when unset."""
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


def _can_resolve(hostname: str) -> bool:
    try:
        socket.gethostbyname(hostname)
        return True
    except OSError:
        return False


def resolve_minio_config() -> tuple[str, str, str, bool]:
    raw_endpoint = os.getenv("MINIO_ENDPOINT", "").strip()
    if not raw_endpoint:
        port = os.getenv("MINIO_API_PORT", "9000").strip() or "9000"
        host = "minio" if _can_resolve("minio") else "127.0.0.1"
        endpoint = f"{host}:{port}"
        secure = False
    else:
        parsed = urlparse(raw_endpoint if "://" in raw_endpoint else f"http://{raw_endpoint}")
        host = parsed.hostname or "127.0.0.1"
        if host == "minio" and not _can_resolve("minio"):
            host = "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 9000)
        endpoint = f"{host}:{port}"
        secure = parsed.scheme == "https"

    access_key = os.getenv("MINIO_ACCESS_KEY") or os.getenv("MINIO_ROOT_USER", "minioadmin")
    secret_key = os.getenv("MINIO_SECRET_KEY") or os.getenv(
        "MINIO_ROOT_PASSWORD", "changeme_minio_root_password"
    )
    return endpoint, access_key, secret_key, secure


def resolve_qdrant_config() -> tuple[str, str | None, str]:
    raw_url = os.getenv("QDRANT_URL", "http://qdrant:6333").strip().rstrip("/")
    parsed = urlparse(raw_url)
    host = parsed.hostname or "127.0.0.1"
    if host == "qdrant" and not _can_resolve("qdrant"):
        raw_url = raw_url.replace("://qdrant", "://127.0.0.1", 1)
    api_key = os.getenv("QDRANT_API_KEY", "").strip() or None
    collection = os.getenv("QDRANT_COLLECTION_NAME", "itasset_policies").strip() or "itasset_policies"
    return raw_url, api_key, collection


def upload_policies_to_minio(bucket_name: str = "policies") -> list[str]:
    """Ensure MinIO bucket exists and upload the 3 Markdown policy files idempotently."""
    endpoint, access_key, secret_key, secure = resolve_minio_config()
    client = Minio(endpoint, access_key=access_key, secret_key=secret_key, secure=secure)
    if not client.bucket_exists(bucket_name):
        client.make_bucket(bucket_name)

    uploaded: list[str] = []
    for filename, _ in POLICY_FILES:
        fpath = POLICIES_DIR / filename
        if not fpath.exists():
            raise FileNotFoundError(f"Missing policy file: {fpath}")
        client.fput_object(
            bucket_name,
            filename,
            str(fpath),
            content_type="text/markdown; charset=utf-8",
        )
        uploaded.append(filename)
    return uploaded


def chunk_markdown_by_h2(doc_name: str, policy_id: str, markdown_text: str) -> list[dict[str, Any]]:
    """Split a Markdown document cleanly by level-2 headings (##) for RAG ingestion."""
    matches = list(H2_SPLIT_RE.finditer(markdown_text))
    chunks: list[dict[str, Any]] = []

    if not matches:
        clean = markdown_text.strip()
        if clean:
            chunks.append(
                {
                    "doc_name": doc_name,
                    "policy_id": policy_id,
                    "section": "Overview",
                    "chunk_index": 0,
                    "text": clean,
                }
            )
        return chunks

    intro = markdown_text[: matches[0].start()].strip()
    doc_title = ""
    for line in intro.splitlines():
        if line.startswith("# "):
            doc_title = line[2:].strip()
            break

    for idx, match in enumerate(matches):
        section_title = match.group(1).strip()
        start = match.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(markdown_text)
        section_body = markdown_text[start:end].strip()
        full_text = f"# {doc_title}\n\n{section_body}" if doc_title else section_body
        chunks.append(
            {
                "doc_name": doc_name,
                "policy_id": policy_id,
                "section": section_title,
                "chunk_index": idx,
                "text": full_text,
            }
        )
    return chunks


def ingest_policies_to_qdrant() -> tuple[str, int, int]:
    """Chunk all policy files by ## headings, embed via FastEmbed, and upsert idempotently."""
    qdrant_url, api_key, collection_name = resolve_qdrant_config()
    model_name = os.getenv("FASTEMBED_MODEL", "BAAI/bge-small-en-v1.5").strip()

    all_chunks: list[dict[str, Any]] = []
    for filename, policy_id in POLICY_FILES:
        fpath = POLICIES_DIR / filename
        if not fpath.exists():
            raise FileNotFoundError(f"Missing policy file: {fpath}")
        text = fpath.read_text(encoding="utf-8")
        all_chunks.extend(chunk_markdown_by_h2(filename, policy_id, text))

    embedder = TextEmbedding(model_name=model_name)
    vectors = [list(map(float, vec)) for vec in embedder.embed([c["text"] for c in all_chunks])]
    if not vectors:
        raise RuntimeError("No chunks/vectors generated from policy documents.")
    vector_dim = len(vectors[0])

    client = QdrantClient(url=qdrant_url, api_key=api_key, timeout=15.0)
    existing = {c.name for c in client.get_collections().collections}
    if collection_name not in existing:
        client.create_collection(
            collection_name=collection_name,
            vectors_config=VectorParams(size=vector_dim, distance=Distance.COSINE),
        )

    points = [
        PointStruct(
            id=str(uuid.uuid5(UUID5_NAMESPACE, f"{chunk['doc_name']}::{chunk['chunk_index']}")),
            vector=vec,
            payload={
                "doc_name": chunk["doc_name"],
                "policy_id": chunk["policy_id"],
                "section": chunk["section"],
                "text": chunk["text"],
            },
        )
        for chunk, vec in zip(all_chunks, vectors)
    ]
    client.upsert(collection_name=collection_name, points=points, wait=True)
    info = client.get_collection(collection_name=collection_name)
    return collection_name, len(points), int(info.points_count or 0)


def main() -> int:
    load_env_file(BACKEND_ENV)
    load_env_file(CORE_ENV)

    try:
        uploaded = upload_policies_to_minio("policies")
        print(f"[MINIO] Uploaded {len(uploaded)} files to bucket 'policies': {uploaded}")
    except Exception as exc:
        print(f"[ERROR] MinIO connection/upload failed: {exc}", file=sys.stderr)
        return 1

    try:
        collection_name, upserted_count, total_points = ingest_policies_to_qdrant()
        print(
            f"[QDRANT] Upserted {upserted_count} points -> collection '{collection_name}' "
            f"(points_count={total_points})."
        )
    except Exception as exc:
        print(f"[ERROR] Qdrant connection/ingestion failed: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
