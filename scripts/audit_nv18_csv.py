#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Strict 5-gate independent DoD audit script for NV-10 & NV-18 open datasets."""

from __future__ import annotations

import csv
import datetime as dt
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
PROCESSED_DIR = DATA_DIR / "processed"
POLICIES_DIR = DATA_DIR / "policies"

RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def is_empty_or_nan(val: str | None) -> bool:
    if val is None:
        return True
    s = val.strip()
    return s == "" or s.lower() in {"null", "none", "nan", "na", "n/a"}


def check_bytes(path: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not path.exists():
        return False, [f"Missing file: {path}"]
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append("Contains UTF-8 BOM")
    if b"\r\n" in raw:
        errors.append(f"Contains {raw.count(b'\\r\\n')} CRLF line endings")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"Invalid UTF-8: {exc}")
    return len(errors) == 0, errors


def parse_positive_int(val: str) -> int | None:
    try:
        f = float(val)
        if math.isnan(f) or math.isinf(f) or not f.is_integer() or int(f) <= 0:
            return None
        return int(f)
    except (TypeError, ValueError):
        return None


def parse_positive_float(val: str) -> float | None:
    try:
        f = float(val)
        if math.isnan(f) or math.isinf(f) or f <= 0:
            return None
        return f
    except (TypeError, ValueError):
        return None


def audit_cloud_pricing() -> tuple[bool, set[str], list[str]]:
    path = PROCESSED_DIR / "cloud_pricing.csv"
    ok, byte_errs = check_bytes(path)
    errors = list(byte_errs)
    required = ["provider", "region", "instance_type", "vcpu", "memory_gb", "hourly_price", "monthly_price", "currency"]
    instance_types: set[str] = set()
    providers: Counter[str] = Counter()

    if not path.exists():
        return False, instance_types, errors

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        headers = reader.fieldnames or []
        missing = [c for c in required if c not in headers]
        if missing:
            errors.append(f"cloud_pricing.csv missing required cols: {missing}")
        rows = list(reader)

    seen_keys: set[tuple[str, str, str]] = set()
    for idx, row in enumerate(rows, start=2):
        for col in required:
            val = row.get(col)
            if is_empty_or_nan(val):
                errors.append(f"Line {idx}: empty/NaN in {col}")
            elif EMAIL_RE.search(val or ""):
                errors.append(f"Line {idx}: potential PII email in {col}")

        if parse_positive_int(row.get("vcpu", "")) is None:
            errors.append(f"Line {idx}: invalid vcpu={row.get('vcpu')}")
        if parse_positive_float(row.get("memory_gb", "")) is None:
            errors.append(f"Line {idx}: invalid memory_gb={row.get('memory_gb')}")
        if parse_positive_float(row.get("hourly_price", "")) is None:
            errors.append(f"Line {idx}: invalid hourly_price={row.get('hourly_price')}")
        if parse_positive_float(row.get("monthly_price", "")) is None:
            errors.append(f"Line {idx}: invalid monthly_price={row.get('monthly_price')}")
        if (row.get("currency") or "").strip() != "USD":
            errors.append(f"Line {idx}: currency != USD ({row.get('currency')})")

        key = (
            (row.get("provider") or "").strip(),
            (row.get("region") or "").strip(),
            (row.get("instance_type") or "").strip(),
        )
        if key in seen_keys:
            errors.append(f"Line {idx}: duplicate unique key {key}")
        seen_keys.add(key)
        providers[key[0]] += 1
        if key[2]:
            instance_types.add(key[2])

    if providers.get("azure", 0) < 30:
        errors.append(f"Expected >= 30 Azure SKUs in cloud_pricing.csv, got {providers.get('azure', 0)}")
    if providers.get("aws", 0) < 10:
        errors.append(f"Expected >= 10 AWS rows in cloud_pricing.csv, got {providers.get('aws', 0)}")

    print(
        f"[AUDIT cloud_pricing.csv] rows={len(rows)} | providers={dict(providers)} | "
        f"unique_skus={len(instance_types)} | size={path.stat().st_size} B | errors={len(errors)}"
    )
    return len(errors) == 0, instance_types, errors


def audit_server_traces(valid_skus: set[str]) -> tuple[bool, list[str]]:
    path = PROCESSED_DIR / "server_traces_sample.csv"
    ok, byte_errs = check_bytes(path)
    errors = list(byte_errs)
    required = ["asset_tag", "recorded_at", "metric_name", "metric_value", "unit", "instance_type"]

    if not path.exists():
        return False, errors

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        headers = reader.fieldnames or []
        missing = [c for c in required if c not in headers]
        if missing:
            errors.append(f"server_traces_sample.csv missing required cols: {missing}")
        rows = list(reader)

    vm_days: dict[str, list[dt.date]] = defaultdict(list)
    vm_cpus: dict[str, list[float]] = defaultdict(list)
    vm_skus: dict[str, set[str]] = defaultdict(set)
    metric_counts: Counter[str] = Counter()
    rfc3339_count = 0

    for idx, row in enumerate(rows, start=2):
        for col in required:
            val = row.get(col)
            if is_empty_or_nan(val):
                errors.append(f"Line {idx}: empty/NaN in {col}")
            elif EMAIL_RE.search(val or ""):
                errors.append(f"Line {idx}: potential PII email in {col}")

        tag = (row.get("asset_tag") or "").strip()
        ts = (row.get("recorded_at") or "").strip()
        mname = (row.get("metric_name") or "").strip()
        metric_counts[mname] += 1

        if RFC3339_RE.match(ts):
            rfc3339_count += 1
            vm_days[tag].append(dt.date.fromisoformat(ts[:10]))
        else:
            errors.append(f"Line {idx}: recorded_at not RFC3339 ({ts})")

        if (row.get("unit") or "").strip() != "percent":
            errors.append(f"Line {idx}: unit != percent ({row.get('unit')})")

        try:
            mv = float(row.get("metric_value", ""))
            if math.isnan(mv) or math.isinf(mv) or mv < 0.0 or mv > 100.0:
                errors.append(f"Line {idx}: metric_value out of [0,100] ({mv})")
            elif mname == "cpu_utilization_percent":
                vm_cpus[tag].append(mv)
        except (TypeError, ValueError):
            errors.append(f"Line {idx}: non-numeric metric_value ({row.get('metric_value')})")

        sku = (row.get("instance_type") or "").strip()
        vm_skus[tag].add(sku)
        if sku not in valid_skus:
            errors.append(f"Line {idx}: orphan instance_type '{sku}' not found in cloud_pricing.csv")

    if metric_counts.get("cpu_utilization_percent", 0) == 0:
        errors.append("Missing metric_name='cpu_utilization_percent' rows")
    if len(vm_cpus) < 100:
        errors.append(f"Expected >= 100 unique VMs, got {len(vm_cpus)}")

    matched_vms = sum(1 for skus in vm_skus.values() if skus and skus.issubset(valid_skus))
    if matched_vms < len(vm_skus):
        errors.append(f"Pricing linkage mismatch: {matched_vms}/{len(vm_skus)} VMs matched")

    for tag, dates in sorted(vm_days.items()):
        uniq = sorted(set(dates))
        if len(uniq) < 14:
            errors.append(f"VM {tag}: days {len(uniq)} < 14")
            continue
        for a, b in zip(uniq, uniq[1:]):
            if (b - a).days != 1:
                errors.append(f"VM {tag}: gap in recorded_at {a} -> {b}")
                break

    zombies = [(tag, round(sum(vals) / len(vals), 4), len(vals)) for tag, vals in sorted(vm_cpus.items()) if sum(vals) / len(vals) < 5.0]
    if len(zombies) < 20:
        errors.append(f"Expected >= 20 Zombie VMs (<5% CPU), got {len(zombies)}")

    print(
        f"[AUDIT server_traces_sample.csv] rows={len(rows)} | metrics={dict(metric_counts)} | "
        f"unique_vms={len(vm_cpus)} | rfc3339={rfc3339_count}/{len(rows)} | "
        f"pricing_matched={matched_vms}/{len(vm_skus)} | zombie_vms={len(zombies)} | "
        f"size={path.stat().st_size} B | errors={len(errors)}"
    )
    return len(errors) == 0, errors


def audit_saas_catalog() -> tuple[bool, list[str]]:
    path = PROCESSED_DIR / "saas_catalog.csv"
    ok, byte_errs = check_bytes(path)
    errors = list(byte_errs)
    required = ["app_name", "license_type", "monthly_cost_per_user", "currency", "vendor"]

    if not path.exists():
        return False, errors

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        headers = reader.fieldnames or []
        missing = [c for c in required if c not in headers]
        if missing:
            errors.append(f"saas_catalog.csv missing required cols: {missing}")
        rows = list(reader)

    high_cost = 0
    for idx, row in enumerate(rows, start=2):
        for col in required:
            val = row.get(col)
            if is_empty_or_nan(val):
                errors.append(f"Line {idx}: empty/NaN in {col}")
            elif EMAIL_RE.search(val or ""):
                errors.append(f"Line {idx}: potential PII email in {col}")

        cost = parse_positive_float(row.get("monthly_cost_per_user", ""))
        if cost is None:
            errors.append(f"Line {idx}: invalid monthly_cost_per_user ({row.get('monthly_cost_per_user')})")
        elif cost >= 15.0:
            high_cost += 1

        if (row.get("currency") or "").strip() != "USD":
            errors.append(f"Line {idx}: currency != USD ({row.get('currency')})")

    if high_cost < 3:
        errors.append(f"Expected >= 3 high-cost SaaS items (>= $15), got {high_cost}")

    print(
        f"[AUDIT saas_catalog.csv] rows={len(rows)} | high_cost_count={high_cost} | "
        f"size={path.stat().st_size} B | errors={len(errors)}"
    )
    return len(errors) == 0, errors


def audit_policies_and_licenses() -> tuple[bool, list[str]]:
    errors: list[str] = []
    checks = [
        (POLICIES_DIR / "nist_sp800_53_ac2.md", ["NIST SP 800-53", "AC-2", "ISO/IEC 27001 A.9.2.6"]),
        (POLICIES_DIR / "finops_idle_resources_policy.md", ["FinOps Foundation", "< 5% CPU", "14 ngày"]),
        (POLICIES_DIR / "saas_license_governance.md", ["SaaS", "30 ngày"]),
    ]

    for fpath, required_terms in checks:
        ok, byte_errs = check_bytes(fpath)
        errors.extend(f"{fpath.name}: {e}" for e in byte_errs)
        if not fpath.exists():
            continue
        text = fpath.read_text(encoding="utf-8")
        if "<!-- SPDX-License-Identifier: Apache-2.0 -->" not in text.splitlines()[0]:
            errors.append(f"{fpath.name}: missing SPDX Markdown header on line 1")
        words = len([w for w in re.split(r"\s+", text) if w and not w.startswith("<!--")])
        if words < 250:
            errors.append(f"{fpath.name}: word count {words} < 250")
        for term in required_terms:
            if term not in text:
                errors.append(f"{fpath.name}: missing required citation/term '{term}'")
        print(f"[AUDIT policy] {fpath.relative_to(REPO_ROOT)}: words={words}, crlf=0")

    lic_path = DATA_DIR / "DATA_LICENSES.md"
    ok, byte_errs = check_bytes(lic_path)
    errors.extend(f"DATA_LICENSES.md: {e}" for e in byte_errs)
    if lic_path.exists():
        ltext = lic_path.read_text(encoding="utf-8")
        for term in ["Azure Public Dataset", "CC-BY 4.0", "SOSP '17", "Azure Retail Prices API", "NIST SP 800-53", "FinOps Framework", "0 PII"]:
            if term not in ltext:
                errors.append(f"DATA_LICENSES.md: missing '{term}'")
        print(f"[AUDIT license] {lic_path.relative_to(REPO_ROOT)}: ok")

    return len(errors) == 0, errors


def main() -> int:
    ok1, skus, errs1 = audit_cloud_pricing()
    ok2, errs2 = audit_server_traces(skus)
    ok3, errs3 = audit_saas_catalog()
    ok4, errs4 = audit_policies_and_licenses()

    all_errors = errs1 + errs2 + errs3 + errs4
    if all_errors:
        print("\n[FAIL] Audit detected errors:")
        for err in all_errors[:30]:
            print(" -", err)
        return 1

    print("\n[PASS] ALL NV-10 & NV-18 AUDIT GATES PASSED 100%.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
