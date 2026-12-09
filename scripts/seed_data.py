# SPDX-License-Identifier: Apache-2.0
"""Idempotent open-data & identity seeder for ITAsset DX-OS (PostgreSQL + Keycloak)."""

from __future__ import annotations

import csv
import datetime as dt
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any

import httpx
import psycopg
from faker import Faker

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "processed"
ENV_PATH = REPO_ROOT / ".env"

DEPARTMENTS_SEED: list[tuple[str, str, float]] = [
    ("ENG", "Engineering", 20000.00),
    ("MKT", "Marketing", 12000.00),
    ("SALES", "Sales", 12000.00),
    ("HR", "Human Resources", 11000.00),
    ("FIN", "Finance", 12000.00),
]

CORE_USERS: list[dict[str, Any]] = [
    {
        "username": "staff01",
        "email": "staff01@itasset.local",
        "first_name": "Staff",
        "last_name": "User",
        "full_name": "Staff User",
        "role": "Staff",
        "dept": "ENG",
        "is_active": True,
    },
    {
        "username": "lead01",
        "email": "lead01@itasset.local",
        "first_name": "Department",
        "last_name": "Lead",
        "full_name": "Department Lead",
        "role": "Lead",
        "dept": "ENG",
        "is_active": True,
    },
    {
        "username": "admin01",
        "email": "admin01@itasset.local",
        "first_name": "IT",
        "last_name": "Admin",
        "full_name": "IT Admin",
        "role": "IT_Admin",
        "dept": "ENG",
        "is_active": True,
    },
    {
        "username": "finops01",
        "email": "finops01@itasset.local",
        "first_name": "FinOps",
        "last_name": "Analyst",
        "full_name": "FinOps Analyst",
        "role": "FinOps",
        "dept": "FIN",
        "is_active": True,
    },
]

OFFBOARDED_USERS: list[dict[str, Any]] = [
    {
        "username": "staff_offboard_01",
        "email": "staff_offboard_01@dxos-demo.local",
        "role": "Staff",
        "dept": "ENG",
        "is_active": False,
    },
    {
        "username": "staff_offboard_02",
        "email": "staff_offboard_02@dxos-demo.local",
        "role": "Staff",
        "dept": "MKT",
        "is_active": False,
    },
]


def load_env_file(path: Path) -> None:
    """Load key=value entries from .env into os.environ when not already set."""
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


def resolve_pg_dsn() -> str:
    host = os.getenv("POSTGRES_HOST", "postgres")
    if host == "postgres" and not _can_resolve("postgres"):
        host = "127.0.0.1"
    port = os.getenv("POSTGRES_PORT", "5432")
    db = os.getenv("POSTGRES_DB", "itasset_dxos")
    user = os.getenv("POSTGRES_APP_USER") or os.getenv("POSTGRES_USER", "app_user")
    password = os.getenv("POSTGRES_APP_PASSWORD") or os.getenv(
        "POSTGRES_PASSWORD", "changeme_postgres_app_password"
    )
    return f"host={host} port={port} dbname={db} user={user} password={password}"


def resolve_keycloak_url() -> str:
    raw = os.getenv("KEYCLOAK_URL", "http://keycloak:8080").rstrip("/")
    if "://keycloak:" in raw and not _can_resolve("keycloak"):
        return raw.replace("://keycloak:", "://127.0.0.1:")
    return raw


def build_faker_users(count: int = 46) -> list[dict[str, Any]]:
    """Build 46 deterministic synthetic users (including 2 offboarded trap users) using Faker(seed=2026)."""
    Faker.seed(2026)
    fake = Faker()
    dept_cycle = ["ENG", "MKT", "SALES", "HR", "FIN"]
    role_cycle = ["Staff", "Staff", "Staff", "Lead", "Staff", "FinOps"]
    users: list[dict[str, Any]] = []

    for idx, trap in enumerate(OFFBOARDED_USERS):
        first = fake.first_name()
        last = fake.last_name()
        users.append(
            {
                "username": trap["username"],
                "email": trap["email"],
                "first_name": first,
                "last_name": last,
                "full_name": f"{first} {last}",
                "role": trap["role"],
                "dept": trap["dept"],
                "is_active": False,
            }
        )

    for num in range(1, count - len(OFFBOARDED_USERS) + 1):
        first = fake.first_name()
        last = fake.last_name()
        username = f"dxos_user_{num:02d}"
        users.append(
            {
                "username": username,
                "email": f"{username}@dxos-demo.local",
                "first_name": first,
                "last_name": last,
                "full_name": f"{first} {last}",
                "role": role_cycle[(num - 1) % len(role_cycle)],
                "dept": dept_cycle[(num - 1) % len(dept_cycle)],
                "is_active": True,
            }
        )
    return users


def get_keycloak_admin_token(client: httpx.Client, kc_url: str, realm: str) -> str:
    """Acquire Keycloak Admin REST token using service account or master admin credentials."""
    auth_mode = os.getenv("KEYCLOAK_AUTH_MODE", "client_credentials")
    client_id = os.getenv("KEYCLOAK_CLIENT_ID", "backend-service")
    client_secret = os.getenv("KEYCLOAK_CLIENT_SECRET", "changeme_keycloak_client_secret")
    admin_user = os.getenv("KEYCLOAK_ADMIN_USER", "admin")
    admin_password = os.getenv("KEYCLOAK_ADMIN_PASSWORD", "changeme_keycloak_admin_password")

    if auth_mode != "master_admin":
        token_url = f"{kc_url}/realms/{realm}/protocol/openid-connect/token"
        resp = client.post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        if resp.status_code == 200 and resp.json().get("access_token"):
            return resp.json()["access_token"]

    master_url = f"{kc_url}/realms/master/protocol/openid-connect/token"
    resp = client.post(
        master_url,
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": admin_user,
            "password": admin_password,
        },
    )
    if resp.status_code != 200 or not resp.json().get("access_token"):
        raise RuntimeError(f"Keycloak admin authentication failed ({resp.status_code}): {resp.text}")
    return resp.json()["access_token"]


def sync_keycloak_users(users: list[dict[str, Any]]) -> dict[str, str]:
    """Create or update all users in Keycloak and return {username: keycloak_sub}."""
    kc_url = resolve_keycloak_url()
    realm = os.getenv("KEYCLOAK_REALM", "itasset-core")
    default_pass = os.getenv("SEED_DEFAULT_PASSWORD", "123456")

    sub_map: dict[str, str] = {}
    with httpx.Client(timeout=15.0) as client:
        token = get_keycloak_admin_token(client, kc_url, realm)
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        users_base = f"{kc_url}/admin/realms/{realm}/users"
        roles_base = f"{kc_url}/admin/realms/{realm}/roles"

        role_defs: dict[str, dict[str, Any]] = {}
        for role_name in ("Staff", "Lead", "IT_Admin", "FinOps"):
            r_resp = client.get(f"{roles_base}/{role_name}", headers=headers)
            if r_resp.status_code == 200:
                role_defs[role_name] = r_resp.json()

        for user in users:
            username = user["username"]
            search = client.get(users_base, params={"username": username, "exact": "true"}, headers=headers)
            if search.status_code != 200:
                raise RuntimeError(f"Keycloak user search failed for {username}: {search.status_code} {search.text}")
            matches = search.json()

            if matches:
                kc_id = matches[0]["id"]
                upd = client.put(
                    f"{users_base}/{kc_id}",
                    headers=headers,
                    json={
                        "username": username,
                        "enabled": bool(user["is_active"]),
                        "emailVerified": True,
                        "firstName": user["first_name"],
                        "lastName": user["last_name"],
                        "email": user["email"],
                        "requiredActions": [],
                    },
                )
                if upd.status_code not in (200, 204):
                    raise RuntimeError(f"Keycloak update failed for {username}: {upd.status_code} {upd.text}")
            else:
                create_resp = client.post(
                    users_base,
                    headers=headers,
                    json={
                        "username": username,
                        "enabled": bool(user["is_active"]),
                        "emailVerified": True,
                        "firstName": user["first_name"],
                        "lastName": user["last_name"],
                        "email": user["email"],
                        "requiredActions": [],
                        "credentials": [
                            {
                                "type": "password",
                                "value": default_pass,
                                "temporary": False,
                            }
                        ],
                    },
                )
                if create_resp.status_code not in (201, 204):
                    raise RuntimeError(f"Keycloak create failed for {username}: {create_resp.status_code} {create_resp.text}")
                again = client.get(users_base, params={"username": username, "exact": "true"}, headers=headers)
                if again.status_code != 200 or not again.json():
                    raise RuntimeError(f"Unable to fetch created Keycloak user {username}")
                kc_id = again.json()[0]["id"]

            if not user["is_active"]:
                client.post(f"{users_base}/{kc_id}/logout", headers=headers)

            role_obj = role_defs.get(user["role"])
            if role_obj:
                rm_resp = client.post(
                    f"{users_base}/{kc_id}/role-mappings/realm",
                    headers=headers,
                    json=[{"id": role_obj["id"], "name": role_obj["name"]}],
                )
                if rm_resp.status_code not in (200, 204):
                    raise RuntimeError(f"Keycloak role mapping failed for {username}: {rm_resp.status_code} {rm_resp.text}")

            sub_map[username] = kc_id

    return sub_map


def seed_departments(cur: psycopg.Cursor[Any]) -> dict[str, str]:
    dept_ids: dict[str, str] = {}
    for code, name, budget in DEPARTMENTS_SEED:
        cur.execute(
            """
            INSERT INTO departments (code, name, budget_limit)
            VALUES (%s, %s, %s)
            ON CONFLICT (code) DO UPDATE
                SET name = EXCLUDED.name,
                    budget_limit = EXCLUDED.budget_limit,
                    updated_at = NOW()
            RETURNING id::text
            """,
            (code, name, budget),
        )
        dept_ids[code] = cur.fetchone()[0]
    return dept_ids


def seed_users(
    cur: psycopg.Cursor[Any],
    users: list[dict[str, Any]],
    dept_ids: dict[str, str],
    kc_subs: dict[str, str],
) -> dict[str, str]:
    user_ids: dict[str, str] = {}
    for user in users:
        username = user["username"]
        cur.execute(
            """
            INSERT INTO users (keycloak_sub, username, email, full_name, role, department_id, is_active)
            VALUES (%s, %s, %s, %s, %s, %s::uuid, %s)
            ON CONFLICT (username) DO UPDATE
                SET keycloak_sub = EXCLUDED.keycloak_sub,
                    email = EXCLUDED.email,
                    full_name = EXCLUDED.full_name,
                    role = EXCLUDED.role,
                    department_id = EXCLUDED.department_id,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
            RETURNING id::text
            """,
            (
                kc_subs[username],
                username,
                user["email"],
                user["full_name"],
                user["role"],
                dept_ids[user["dept"]],
                bool(user["is_active"]),
            ),
        )
        user_ids[username] = cur.fetchone()[0]
    return user_ids


def seed_cloud_pricing(cur: psycopg.Cursor[Any]) -> dict[tuple[str, str, str], float]:
    pricing_csv = DATA_DIR / "cloud_pricing.csv"
    if not pricing_csv.exists():
        raise FileNotFoundError(f"Missing required dataset: {pricing_csv}")

    price_lookup: dict[tuple[str, str, str], float] = {}
    batch: list[tuple[Any, ...]] = []
    with pricing_csv.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            provider = row["provider"].strip().lower()
            region = row["region"].strip()
            instance_type = row["instance_type"].strip()
            vcpu = int(float(row["vcpu"]))
            mem = round(float(row["memory_gb"]), 2)
            hourly = round(float(row["hourly_price"]), 6)
            monthly = round(float(row["monthly_price"]), 2)
            currency = row["currency"].strip()
            meta = {
                k: row[k].strip()
                for k in ("family", "arch", "physical_processor")
                if k in row and row[k].strip()
            }
            price_lookup[(provider, region, instance_type)] = monthly
            batch.append(
                (provider, region, instance_type, vcpu, mem, hourly, monthly, currency, json.dumps(meta))
            )

    cur.executemany(
        """
        INSERT INTO cloud_pricing (provider, region, instance_type, vcpu, memory_gb, hourly_price, monthly_price, currency, metadata)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
        ON CONFLICT (provider, region, instance_type) DO UPDATE
            SET vcpu = EXCLUDED.vcpu,
                memory_gb = EXCLUDED.memory_gb,
                hourly_price = EXCLUDED.hourly_price,
                monthly_price = EXCLUDED.monthly_price,
                currency = EXCLUDED.currency,
                metadata = EXCLUDED.metadata,
                effective_at = NOW()
        """,
        batch,
    )
    return price_lookup


def seed_vm_assets_and_telemetry(
    cur: psycopg.Cursor[Any],
    users: list[dict[str, Any]],
    user_ids: dict[str, str],
    dept_ids: dict[str, str],
    price_lookup: dict[tuple[str, str, str], float],
) -> tuple[int, int]:
    traces_csv = DATA_DIR / "server_traces_sample.csv"
    if not traces_csv.exists():
        raise FileNotFoundError(f"Missing required dataset: {traces_csv}")

    active_users = [u for u in users if u["is_active"]]
    vm_meta: dict[str, dict[str, Any]] = {}
    telemetry_raw: list[dict[str, Any]] = []

    with traces_csv.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            tag = row["asset_tag"].strip()
            provider = (row.get("provider") or "azure").strip().lower()
            region = (row.get("region") or "eastus").strip()
            sku = row["instance_type"].strip()

            if tag not in vm_meta:
                vm_meta[tag] = {
                    "provider": provider,
                    "region": region,
                    "instance_type": sku,
                    "vcpu": int(float(row["vcpu"])) if row.get("vcpu") else None,
                    "memory_gb": float(row["memory_gb"]) if row.get("memory_gb") else None,
                    "vm_category": (row.get("vm_category") or "").strip() or "General",
                    "is_idle_candidate": (row.get("is_idle_candidate") or "").strip().lower() == "true",
                }
            telemetry_raw.append(
                {
                    "asset_tag": tag,
                    "recorded_at": row["recorded_at"].strip(),
                    "metric_name": row["metric_name"].strip(),
                    "metric_value": float(row["metric_value"]),
                    "unit": row["unit"].strip(),
                    "labels": json.dumps({"instance_type": sku, "provider": provider, "region": region}),
                }
            )

    sku_fallback_price: dict[str, float] = {sku: price for (_, _, sku), price in price_lookup.items()}
    sorted_tags = sorted(vm_meta.keys())

    # Assign 2 non-zombie VMs (az-vm-021, az-vm-022) to the 2 offboarded trap users with status='ORPHANED'
    non_zombie_tags = [t for t in sorted_tags if not vm_meta[t]["is_idle_candidate"]]
    orphan_assignments: dict[str, str] = {}
    for off_user, vtag in zip(OFFBOARDED_USERS, non_zombie_tags):
        orphan_assignments[vtag] = off_user["username"]

    asset_id_map: dict[str, str] = {}
    for idx, tag in enumerate(sorted_tags):
        meta = vm_meta[tag]
        monthly_cost = price_lookup.get(
            (meta["provider"], meta["region"], meta["instance_type"]),
            sku_fallback_price.get(meta["instance_type"], 0.0),
        )
        if tag in orphan_assignments:
            owner_username = orphan_assignments[tag]
            owner_dept = next(u["dept"] for u in OFFBOARDED_USERS if u["username"] == owner_username)
            status_val = "ORPHANED"
        else:
            owner_obj = active_users[idx % len(active_users)]
            owner_username = owner_obj["username"]
            owner_dept = owner_obj["dept"]
            status_val = "PROVISIONED"

        cur.execute(
            """
            INSERT INTO assets (
                asset_tag, name, asset_type, status, serial_or_external_id,
                department_id, assigned_to, specs, monthly_cost, currency
            )
            VALUES (%s, %s, 'CLOUD_VM', %s, %s, %s::uuid, %s::uuid, %s::jsonb, %s, 'USD')
            ON CONFLICT (asset_tag) DO UPDATE
                SET name = EXCLUDED.name,
                    asset_type = EXCLUDED.asset_type,
                    status = EXCLUDED.status,
                    serial_or_external_id = EXCLUDED.serial_or_external_id,
                    department_id = EXCLUDED.department_id,
                    assigned_to = EXCLUDED.assigned_to,
                    specs = EXCLUDED.specs,
                    monthly_cost = EXCLUDED.monthly_cost,
                    currency = EXCLUDED.currency,
                    updated_at = NOW()
            RETURNING id::text
            """,
            (
                tag,
                f"Azure VM {tag} ({meta['instance_type']})",
                status_val,
                meta["instance_type"],
                dept_ids[owner_dept],
                user_ids[owner_username],
                json.dumps(meta),
                round(monthly_cost, 2),
            ),
        )
        asset_id_map[tag] = cur.fetchone()[0]

    # Shift telemetry timestamps relative to current UTC day so the 30-day Azure trace window
    # always ends today and satisfies FinOps P1-1 freshness (<=48h) and trailing NOW()-14d checks.
    parsed_timestamps = [
        dt.datetime.fromisoformat(item["recorded_at"].replace("Z", "+00:00"))
        for item in telemetry_raw
    ]
    time_shift = dt.timedelta(0)
    if parsed_timestamps:
        max_ts = max(parsed_timestamps)
        anchor_utc = dt.datetime.now(dt.timezone.utc).replace(
            hour=max_ts.hour, minute=max_ts.minute, second=max_ts.second, microsecond=0
        )
        time_shift = anchor_utc - max_ts

    # Idempotent telemetry reload: delete existing metrics for seeded asset IDs in same tx then batch insert
    asset_uuid_list = list(asset_id_map.values())
    cur.execute("DELETE FROM telemetry_metrics WHERE asset_id = ANY(%s::uuid[])", (asset_uuid_list,))
    telemetry_batch = [
        (
            asset_id_map[item["asset_tag"]],
            item["metric_name"],
            item["metric_value"],
            item["unit"],
            item["labels"],
            (ts + time_shift).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        for item, ts in zip(telemetry_raw, parsed_timestamps)
    ]
    cur.executemany(
        """
        INSERT INTO telemetry_metrics (asset_id, metric_name, metric_value, unit, labels, recorded_at)
        VALUES (%s::uuid, %s, %s, %s, %s::jsonb, %s::timestamptz)
        """,
        telemetry_batch,
    )
    return len(asset_id_map), len(telemetry_batch)


def seed_saas_assets(
    cur: psycopg.Cursor[Any],
    users: list[dict[str, Any]],
    user_ids: dict[str, str],
    dept_ids: dict[str, str],
) -> int:
    """Seed SaaS license assets from saas_catalog.csv including >= 3 high-cost inactive (>30d) licenses."""
    saas_csv = DATA_DIR / "saas_catalog.csv"
    if not saas_csv.exists():
        raise FileNotFoundError(f"Missing required dataset: {saas_csv}")

    active_users = [u for u in users if u["is_active"]]
    high_cost_apps = {"Figma", "Figma Enterprise", "GitHub", "GitHub Enterprise", "Jira Software", "GitLab"}
    anchor_utc = dt.datetime.now(dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    stale_login_ts = (anchor_utc - dt.timedelta(days=48)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent_login_ts = (anchor_utc - dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

    count = 0
    with saas_csv.open("r", encoding="utf-8", newline="") as fh:
        for idx, row in enumerate(csv.DictReader(fh), start=1):
            app_name = row["app_name"].strip()
            license_type = row["license_type"].strip()
            cost = round(float(row["monthly_cost_per_user"]), 2)
            currency = row["currency"].strip()
            vendor = row["vendor"].strip()

            # Ensure Jira Software trap reflects multi-seat/enterprise high cost while keeping catalog reference
            seats = 2 if app_name == "Jira Software" and cost < 15.0 else 1
            effective_cost = round(cost * seats, 2)
            is_stale = app_name in high_cost_apps or effective_cost >= 20.0
            last_login = stale_login_ts if is_stale else recent_login_ts
            inactive_days = 48 if is_stale else 2

            display_name = app_name
            if app_name == "Figma":
                display_name = "Figma Enterprise"
            elif app_name == "GitHub":
                display_name = "GitHub Enterprise"

            slug = "".join(ch if ch.isalnum() else "-" for ch in app_name.upper()).strip("-")
            asset_tag = f"SAAS-{slug}-{idx:02d}"[:64]
            owner = active_users[idx % len(active_users)]
            specs = {
                "app_name": display_name,
                "catalog_app_name": app_name,
                "vendor": vendor,
                "license_type": license_type,
                "seats": seats,
                "last_login_at": last_login,
                "inactive_days": inactive_days,
                "category": (row.get("category") or "").strip(),
                "pricing_url": (row.get("pricing_url") or "").strip(),
            }

            cur.execute(
                """
                INSERT INTO assets (
                    asset_tag, name, asset_type, status, serial_or_external_id,
                    department_id, assigned_to, specs, monthly_cost, currency
                )
                VALUES (%s, %s, 'SAAS_LICENSE', 'PROVISIONED', %s, %s::uuid, %s::uuid, %s::jsonb, %s, %s)
                ON CONFLICT (asset_tag) DO UPDATE
                    SET name = EXCLUDED.name,
                        asset_type = EXCLUDED.asset_type,
                        status = EXCLUDED.status,
                        serial_or_external_id = EXCLUDED.serial_or_external_id,
                        department_id = EXCLUDED.department_id,
                        assigned_to = EXCLUDED.assigned_to,
                        specs = EXCLUDED.specs,
                        monthly_cost = EXCLUDED.monthly_cost,
                        currency = EXCLUDED.currency,
                        updated_at = NOW()
                """,
                (
                    asset_tag,
                    f"{display_name} ({license_type})",
                    vendor,
                    dept_ids[owner["dept"]],
                    user_ids[owner["username"]],
                    json.dumps(specs),
                    effective_cost,
                    currency,
                ),
            )
            count += 1
    return count


def main() -> int:
    load_env_file(ENV_PATH)
    pg_dsn = resolve_pg_dsn()

    all_users = CORE_USERS + build_faker_users(46)
    print(f"[SEED] Prepared {len(all_users)} users ({len(CORE_USERS)} core + {len(all_users) - len(CORE_USERS)} Faker seed=2026).")

    try:
        kc_subs = sync_keycloak_users(all_users)
    except Exception as exc:
        print(f"[ERROR] Keycloak unreachable or sync failed: {exc}", file=sys.stderr)
        return 1
    print(f"[SEED] Synced {len(kc_subs)} users to Keycloak (disabled={sum(1 for u in all_users if not u['is_active'])}).")

    try:
        with psycopg.connect(pg_dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_role', 'System', true)")
                dept_ids = seed_departments(cur)
                user_ids = seed_users(cur, all_users, dept_ids, kc_subs)
                price_lookup = seed_cloud_pricing(cur)
                vm_count, tel_count = seed_vm_assets_and_telemetry(cur, all_users, user_ids, dept_ids, price_lookup)
                saas_count = seed_saas_assets(cur, all_users, user_ids, dept_ids)
            conn.commit()
    except Exception as exc:
        print(f"[ERROR] PostgreSQL connection or seed failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"[DONE] Seeded departments={len(dept_ids)}, users={len(user_ids)}, "
        f"cloud_pricing={len(price_lookup)}, vm_assets={vm_count}, "
        f"telemetry_metrics={tel_count}, saas_assets={saas_count}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
