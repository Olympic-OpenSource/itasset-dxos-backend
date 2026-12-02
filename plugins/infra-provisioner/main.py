# SPDX-License-Identifier: Apache-2.0

import asyncio
import logging
import os
import uuid
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import docker
import httpx
from docker.errors import APIError, ImageNotFound, NotFound
from fastapi import Body, FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("plugin-infra-provisioner")

SANDBOX_IMAGE = os.getenv("SANDBOX_IMAGE", "nginx:alpine")
SANDBOX_NETWORK = os.getenv("SANDBOX_NETWORK", "dxos-net")
SWEEP_INTERVAL_SECONDS = int(os.getenv("SWEEP_INTERVAL_SECONDS", "60"))
BACKEND_BASE_URL = os.getenv("BACKEND_BASE_URL", "http://itasset-backend:8000").rstrip("/")
INTERNAL_API_TOKEN = os.getenv("INTERNAL_API_TOKEN", "changeme_internal_api_token")


class ProvisionData(BaseModel):
    request_id: str
    asset_id: str
    asset_name: str
    owner: str
    department_id: Optional[str] = None
    cpu_limit: float = Field(default=0.5, gt=0)
    memory_mb: int = Field(default=128, gt=0)
    ttl_days: float = Field(default=7.0, gt=0)


class ProvisionApprovedEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_type: str = "asset.provision.approved"
    tenant_id: str = "default"
    actor_id: Optional[str] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    # Supports both wrapped `payload` and flat root-level fields
    payload: Optional[ProvisionData] = None
    request_id: Optional[str] = None
    asset_id: Optional[str] = None
    asset_name: Optional[str] = None
    owner: Optional[str] = None
    department_id: Optional[str] = None
    cpu_limit: Optional[float] = None
    memory_mb: Optional[int] = None
    ttl_days: Optional[float] = None

    def resolve_data(self) -> ProvisionData:
        if self.payload is not None:
            return self.payload
        missing = [
            k
            for k in ("request_id", "asset_id", "asset_name", "owner")
            if getattr(self, k) is None
        ]
        if missing:
            raise HTTPException(
                status_code=422,
                detail=f"Missing required provision fields: {', '.join(missing)}",
            )
        return ProvisionData(
            request_id=self.request_id,  # type: ignore[arg-type]
            asset_id=self.asset_id,  # type: ignore[arg-type]
            asset_name=self.asset_name,  # type: ignore[arg-type]
            owner=self.owner,  # type: ignore[arg-type]
            department_id=self.department_id,
            cpu_limit=self.cpu_limit if self.cpu_limit is not None else 0.5,
            memory_mb=self.memory_mb if self.memory_mb is not None else 128,
            ttl_days=self.ttl_days if self.ttl_days is not None else 7.0,
        )


class SweepRequest(BaseModel):
    force_all_expired: bool = False


def _get_docker_client() -> docker.DockerClient:
    try:
        return docker.from_env()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Unable to connect to Docker daemon: {exc}",
        ) from exc


def _ping_docker_sync() -> bool:
    try:
        client = docker.from_env()
        return bool(client.ping())
    except Exception:
        return False


def _ensure_image_sync(client: docker.DockerClient, image: str) -> None:
    try:
        client.images.get(image)
    except ImageNotFound:
        logger.info("Pulling sandbox image %s...", image)
        client.images.pull(image)


def _resolve_network_sync(client: docker.DockerClient, network_name: str) -> Optional[str]:
    if not network_name:
        return None
    try:
        client.networks.get(network_name)
        return network_name
    except NotFound:
        logger.warning("Network '%s' not found; using default bridge.", network_name)
        return None


def _provision_container_sync(data: ProvisionData) -> dict[str, Any]:
    client = _get_docker_client()
    _ensure_image_sync(client, SANDBOX_IMAGE)

    short_id = uuid.uuid4().hex[:8]
    container_name = f"dxos-sb-{short_id}"
    expires_at = datetime.now(timezone.utc) + timedelta(days=data.ttl_days)
    expires_at_iso = expires_at.isoformat().replace("+00:00", "Z")

    # Required 5 sandbox labels; intentionally do NOT bind host ports to avoid port collisions
    labels = {
        "managed-by": "itasset-dxos",
        "owner": data.owner,
        "expires_at": expires_at_iso,
        "asset_id": data.asset_id,
        "request_id": data.request_id,
    }

    run_kwargs: dict[str, Any] = {
        "image": SANDBOX_IMAGE,
        "name": container_name,
        "detach": True,
        "labels": labels,
        "nano_cpus": int(data.cpu_limit * 1e9),
        "mem_limit": f"{data.memory_mb}m",
    }
    network = _resolve_network_sync(client, SANDBOX_NETWORK)
    if network:
        run_kwargs["network"] = network

    try:
        container = client.containers.run(**run_kwargs)
    except APIError as exc:
        raise HTTPException(status_code=500, detail=f"Docker container creation failed: {exc}") from exc

    return {
        "container_id": container.id,
        "container_name": container_name,
        "image": SANDBOX_IMAGE,
        "status": container.status,
        "nano_cpus": run_kwargs["nano_cpus"],
        "mem_limit": run_kwargs["mem_limit"],
        "expires_at": expires_at_iso,
        "labels": labels,
    }


def _parse_iso_utc(raw: str) -> Optional[datetime]:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _find_and_destroy_expired_sync(force_all_expired: bool) -> list[dict[str, Any]]:
    client = _get_docker_client()
    now = datetime.now(timezone.utc)
    containers = client.containers.list(all=True, filters={"label": "managed-by=itasset-dxos"})

    swept: list[dict[str, Any]] = []
    for container in containers:
        labels = container.labels or {}
        expires_raw = labels.get("expires_at", "")
        expires_dt = _parse_iso_utc(expires_raw)

        is_expired = force_all_expired or (expires_dt is not None and now >= expires_dt)
        if not is_expired:
            continue

        name = container.name
        cid = container.id
        asset_id = labels.get("asset_id") or cid[:12]
        owner = labels.get("owner", "unknown")

        with suppress(Exception):
            container.stop(timeout=5)
        container.remove(force=True)

        swept.append(
            {
                "container_id": cid,
                "container_name": name,
                "asset_id": asset_id,
                "owner": owner,
                "expires_at": expires_raw,
                "reason": "force_all_expired=true" if force_all_expired else "TTL expired",
            }
        )
        logger.info("Swept expired sandbox container %s (asset_id=%s)", name, asset_id)

    return swept


async def _notify_backend_provisioned(
    asset_id: str, container_id: str, expires_at: str, request_id: str
) -> dict[str, Any]:
    url = f"{BACKEND_BASE_URL}/api/v1/internal/assets/{asset_id}/provisioned"
    headers = {
        "Content-Type": "application/json",
        "X-Internal-Token": INTERNAL_API_TOKEN,
    }
    payload = {
        "container_id": container_id,
        "expires_at": expires_at,
        "request_id": request_id,
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.patch(url, json=payload, headers=headers)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Backend internal API unreachable at {url}: {exc}",
        ) from exc

    if not resp.is_success:
        raise HTTPException(
            status_code=502,
            detail=f"Backend internal provisioned failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def _notify_backend_revoked(
    asset_id: str, container_id: str, reason: str
) -> dict[str, Any]:
    url = f"{BACKEND_BASE_URL}/api/v1/internal/assets/{asset_id}/revoked"
    headers = {
        "Content-Type": "application/json",
        "X-Internal-Token": INTERNAL_API_TOKEN,
    }
    payload = {"container_id": container_id, "reason": reason}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.patch(url, json=payload, headers=headers)
            if resp.is_success:
                return resp.json()
            return {"status": "error", "http_status": resp.status_code, "detail": resp.text}
    except Exception as exc:
        logger.warning("Failed to notify backend revoked for asset %s: %s", asset_id, exc)
        return {"status": "error", "detail": str(exc)}


async def _run_sweep(force_all_expired: bool = False) -> dict[str, Any]:
    swept = await asyncio.to_thread(_find_and_destroy_expired_sync, force_all_expired)
    results = []
    for item in swept:
        sync_res = await _notify_backend_revoked(
            asset_id=item["asset_id"],
            container_id=item["container_id"],
            reason=item["reason"],
        )
        results.append({**item, "backend_sync": sync_res})

    return {
        "status": "completed",
        "swept_count": len(results),
        "force_all_expired": force_all_expired,
        "swept": results,
    }


async def _background_sweeper() -> None:
    while True:
        try:
            await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
            res = await _run_sweep(force_all_expired=False)
            if res["swept_count"] > 0:
                logger.info("Background sweep revoked %d expired sandbox(es).", res["swept_count"])
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Background sweep iteration failed: %s", exc)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    sweeper_task = asyncio.create_task(_background_sweeper())
    try:
        yield
    finally:
        sweeper_task.cancel()
        with suppress(asyncio.CancelledError):
            await sweeper_task


app = FastAPI(
    title="ITAsset DX-OS Infra Provisioner Plugin",
    version="0.1.0",
    description="Docker sandbox provisioner and TTL reaper for ITAsset DX-OS.",
    lifespan=lifespan,
)


@app.get("/health")
async def health() -> dict[str, Any]:
    docker_ok = await asyncio.to_thread(_ping_docker_sync)
    return {
        "status": "ok",
        "service": "plugin-infra-provisioner",
        "docker_connected": docker_ok,
    }


@app.post("/webhooks/provision-approved")
async def handle_provision_approved(event: ProvisionApprovedEvent) -> dict[str, Any]:
    data = event.resolve_data()
    provisioned = await asyncio.to_thread(_provision_container_sync, data)
    sync_res = await _notify_backend_provisioned(
        asset_id=data.asset_id,
        container_id=provisioned["container_id"],
        expires_at=provisioned["expires_at"],
        request_id=data.request_id,
    )
    return {
        "status": "provisioned",
        "event_id": event.event_id,
        "container": provisioned,
        "backend_sync": sync_res,
    }


@app.post("/jobs/sweep-expired")
async def sweep_expired(
    force_all_expired: bool = Query(default=False),
    body: Optional[SweepRequest] = Body(default=None),
) -> dict[str, Any]:
    force = force_all_expired or (body.force_all_expired if body else False)
    return await _run_sweep(force_all_expired=force)
