# SPDX-License-Identifier: Apache-2.0
"""TTL labels from the timestamp stored on the asset, not a synthetic clock."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

EXPIRING_WITHIN = timedelta(days=2)


def parse_expires_at(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def ttl_view(expires_at: Any, *, now: Optional[datetime] = None) -> dict[str, Any]:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    parsed = parse_expires_at(expires_at)
    if parsed is None:
        return {
            "expires_at": None,
            "remaining_seconds": None,
            "state": "NONE",
        }
    remaining = int((parsed - moment).total_seconds())
    if remaining <= 0:
        state = "EXPIRED"
    elif parsed - moment < EXPIRING_WITHIN:
        state = "EXPIRING"
    else:
        state = "ACTIVE"
    return {
        "expires_at": parsed.isoformat(),
        "remaining_seconds": remaining,
        "state": state,
    }


def annotate_asset_ttl(item: dict[str, Any], *, now: Optional[datetime] = None) -> dict[str, Any]:
    specs = item.get("specs") if isinstance(item.get("specs"), dict) else {}
    item["ttl"] = ttl_view(specs.get("expires_at"), now=now)
    return item


def spec_cpu_and_memory(specs: dict[str, Any]) -> tuple[Optional[float], Optional[int]]:
    cpu = specs.get("cpu", specs.get("vcpu"))
    memory_mb = specs.get("memory_mb")
    if memory_mb is None and specs.get("memory_gb") is not None:
        memory_mb = float(specs["memory_gb"]) * 1024
    try:
        cpu_val = float(cpu) if cpu is not None else None
        memory_val = int(round(float(memory_mb))) if memory_mb is not None else None
    except (TypeError, ValueError):
        return None, None
    if cpu_val is None or memory_val is None or cpu_val <= 0 or memory_val <= 0:
        return None, None
    return cpu_val, memory_val
