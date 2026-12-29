"""Apply and verify an App Store Connect app price schedule via REST API v1.

This script only reads appPricePoints and writes/reads appPriceSchedules.
It never modifies promotionalText and never submits an app version for review.
"""
from __future__ import annotations

import argparse
import base64
import datetime
from decimal import Decimal, InvalidOperation
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

ASC_BASE_URL = "https://api.appstoreconnect.apple.com"
TRANSIENT_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})


def normalize_price(value: Any) -> Decimal:
    """Parse a customerPrice string or number into a 2-decimal-place Decimal."""
    if value is None or isinstance(value, bool):
        raise ValueError(f"Invalid price value: {value!r}")
    raw = str(value).strip()
    if not raw:
        raise ValueError("Empty price value")
    try:
        dec = Decimal(raw)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid decimal price {value!r}") from exc
    if not dec.is_finite() or dec < Decimal("0"):
        raise ValueError(f"Price must be non-negative and finite, got {value!r}")
    return dec.quantize(Decimal("0.01"))


def validate_iso_date(value: Any, field_name: str) -> str | None:
    """Validate an optional YYYY-MM-DD date string."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a YYYY-MM-DD string or null, got {value!r}")
    text = value.strip()
    if len(text) != 10:
        raise ValueError(f"{field_name} must be YYYY-MM-DD, got {value!r}")
    try:
        datetime.date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid ISO date: {value!r}") from exc
    return text


def load_and_validate_config(path: str) -> dict[str, Any]:
    """Load and validate price-schedule-target.json."""
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("Price schedule config root must be a JSON object")

    app_id = str(raw.get("app_id") or "").strip()
    if not app_id or not app_id.isdigit():
        raise ValueError(f"app_id must be a numeric string, got {raw.get('app_id')!r}")

    base_territory = str(raw.get("base_territory") or "").strip().upper()
    if len(base_territory) != 3 or not base_territory.isalpha():
        raise ValueError(
            f"base_territory must be a 3-letter territory code (e.g. USA), got {raw.get('base_territory')!r}"
        )

    manual_prices_raw = raw.get("manual_prices")
    if not isinstance(manual_prices_raw, list) or not manual_prices_raw:
        raise ValueError("manual_prices must be a non-empty list")

    manual_prices: list[dict[str, Any]] = []
    seen_keys: set[tuple[Decimal, str | None, str | None]] = set()
    for idx, item in enumerate(manual_prices_raw):
        if not isinstance(item, dict):
            raise ValueError(f"manual_prices[{idx}] must be an object")
        price_dec = normalize_price(item.get("price"))
        start_date = validate_iso_date(item.get("start_date"), f"manual_prices[{idx}].start_date")
        end_date = validate_iso_date(item.get("end_date"), f"manual_prices[{idx}].end_date")
        if start_date and end_date and start_date >= end_date:
            raise ValueError(
                f"manual_prices[{idx}] start_date ({start_date}) must be earlier than end_date ({end_date})"
            )
        dedup_key = (price_dec, start_date, end_date)
        if dedup_key in seen_keys:
            raise ValueError(f"Duplicate manual_prices entry at index {idx}: {item!r}")
        seen_keys.add(dedup_key)
        manual_prices.append(
            {
                "price": price_dec,
                "start_date": start_date,
                "end_date": end_date,
            }
        )

    return {
        "app_id": app_id,
        "base_territory": base_territory,
        "manual_prices": manual_prices,
    }


def _resolve_ref_date(
    today: datetime.date | None = None,
    now_utc: datetime.datetime | None = None,
) -> datetime.date:
    """Resolve conservative reference calendar date in UTC-12 (AoE).

    App Store Connect applies startDate/endDate per storefront local calendar
    date. Using UTC-12 guarantees no storefront is still on the previous day
    when a promo protection window closes or an interval is pruned.
    """
    if today is not None:
        return today
    now = now_utc if now_utc is not None else datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    else:
        now = now.astimezone(datetime.timezone.utc)
    return (now - datetime.timedelta(hours=12)).date()


def has_active_promo(
    cfg: dict[str, Any],
    today: datetime.date | None = None,
    now_utc: datetime.datetime | None = None,
) -> bool:
    """Return True if the schedule contains an active or upcoming limited-time promo.

    A limited-time promo is active/upcoming whenever any manual_prices entry has
    a finite end_date strictly after the conservative UTC-12 reference date
    (since Apple's endDate is the date on which the next price takes effect).
    """
    ref_date = _resolve_ref_date(today=today, now_utc=now_utc)
    for entry in cfg.get("manual_prices") or []:
        end_date_str = entry.get("end_date")
        if end_date_str:
            end_d = datetime.date.fromisoformat(end_date_str)
            if ref_date < end_d:
                return True
    return False


def resolve_effective_manual_prices(
    manual_prices: list[dict[str, Any]],
    today: datetime.date | None = None,
    now_utc: datetime.datetime | None = None,
) -> list[dict[str, Any]]:
    """Drop expired intervals and normalize already-started current intervals.

    - Entries with ``end_date <= ref_date`` have already ended and are dropped
      so we never POST past dates to Apple (which causes HTTP 409).
    - Entries that are already in effect (``start_date <= ref_date`` and
      ``end_date is None or end_date > ref_date``) have ``start_date``
      normalized to ``None`` (immediate effective price).
    - Raises ``ValueError`` if all intervals have expired.
    """
    ref_date = _resolve_ref_date(today=today, now_utc=now_utc)
    effective: list[dict[str, Any]] = []
    for entry in manual_prices:
        start_str: str | None = entry.get("start_date")
        end_str: str | None = entry.get("end_date")
        end_d = datetime.date.fromisoformat(end_str) if end_str is not None else None
        if end_d is not None and end_d <= ref_date:
            continue

        start_d = datetime.date.fromisoformat(start_str) if start_str is not None else None
        norm_start: str | None = start_str
        if start_d is not None and start_d <= ref_date:
            norm_start = None

        effective.append(
            {
                "price": entry["price"],
                "start_date": norm_start,
                "end_date": end_str,
            }
        )

    if not effective:
        raise ValueError(
            f"All manual_prices entries have expired on or before {ref_date.isoformat()}; "
            "no effective price remains to apply."
        )
    return effective


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_to_raw_ecdsa(der: bytes) -> bytes:
    """Convert an ASN.1 DER-encoded ECDSA signature to raw 64-byte R||S."""
    idx = 0
    if idx >= len(der) or der[idx] != 0x30:
        raise ValueError("Expected DER SEQUENCE")
    idx += 1
    seq_len = der[idx]
    idx += 1
    if seq_len & 0x80:
        idx += seq_len & 0x7F

    def read_int(pos: int) -> tuple[bytes, int]:
        if pos >= len(der) or der[pos] != 0x02:
            raise ValueError("Expected DER INTEGER")
        pos += 1
        ilen = der[pos]
        pos += 1
        if ilen & 0x80:
            n = ilen & 0x7F
            ilen = int.from_bytes(der[pos : pos + n], "big")
            pos += n
        val = int.from_bytes(der[pos : pos + ilen], "big")
        return val.to_bytes(32, "big"), pos + ilen

    r_bytes, idx = read_int(idx)
    s_bytes, idx = read_int(idx)
    return r_bytes + s_bytes


def make_jwt(key_id: str, issuer_id: str, p8_path: str, now: int | None = None) -> str:
    """Generate a short-lived ES256 App Store Connect JWT using openssl."""
    ts = int(time.time()) if now is None else int(now)
    hdr = b64u(json.dumps({"alg": "ES256", "kid": key_id, "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    pay = b64u(
        json.dumps(
            {"iss": issuer_id, "iat": ts - 15, "exp": ts + 900, "aud": "appstoreconnect-v1"},
            separators=(",", ":"),
        ).encode("utf-8")
    )
    sig_in = f"{hdr}.{pay}".encode("ascii")
    der = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", p8_path], input=sig_in)
    return f"{hdr}.{pay}.{b64u(der_to_raw_ecdsa(der))}"


def make_asc_requester(
    key_id: str,
    issuer_id: str,
    p8_path: str,
    max_retries: int = 3,
    base_backoff: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> Callable[[str, str, Any], dict[str, Any]]:
    """Build an authenticated App Store Connect REST API v1 requester with retries."""

    def asc(method: str, path: str, body: Any = None) -> dict[str, Any]:
        url = path if path.startswith("http") else f"{ASC_BASE_URL}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None

        for attempt in range(max_retries + 1):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", f"Bearer {make_jwt(key_id, issuer_id, p8_path)}")
            req.add_header("Accept", "application/json")
            if data is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with opener(req, timeout=30) as resp:
                    raw = resp.read()
                    return json.loads(raw.decode("utf-8")) if raw else {}
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", "replace")[:800]
                if exc.code in TRANSIENT_HTTP_STATUSES and attempt < max_retries:
                    sleep_fn(base_backoff * (2**attempt))
                    continue
                raise RuntimeError(f"{method} {path} failed: HTTP {exc.code} {err_body}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt < max_retries:
                    sleep_fn(base_backoff * (2**attempt))
                    continue
                raise RuntimeError(f"{method} {path} network error: {exc}") from exc

        raise RuntimeError(f"{method} {path} failed after {max_retries + 1} attempts")

    return asc


def asc_paginate(
    asc_req: Callable[[str, str, Any], dict[str, Any]],
    path: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Paginate through a GET endpoint following links.next."""
    items: list[dict[str, Any]] = []
    included: list[dict[str, Any]] = []
    next_url: str | None = path
    while next_url:
        resp = asc_req("GET", next_url, None)
        items.extend(resp.get("data") or [])
        included.extend(resp.get("included") or [])
        next_url = (resp.get("links") or {}).get("next")
    return items, included


def resolve_price_points(
    asc_req: Callable[[str, str, Any], dict[str, Any]],
    app_id: str,
    base_territory: str,
    target_prices: set[Decimal],
) -> dict[Decimal, str]:
    """Find exact App Store Connect appPricePoint IDs for each target price."""
    query = urllib.parse.urlencode({"filter[territory]": base_territory, "limit": 200})
    path = f"/v1/apps/{app_id}/appPricePoints?{query}"
    points, _ = asc_paginate(asc_req, path)

    resolved: dict[Decimal, str] = {}
    for pt in points:
        pt_id = pt.get("id")
        raw_price = (pt.get("attributes") or {}).get("customerPrice")
        if not pt_id or raw_price is None:
            continue
        try:
            dec_price = normalize_price(raw_price)
        except ValueError:
            continue
        if dec_price in target_prices and dec_price not in resolved:
            resolved[dec_price] = pt_id

    missing = sorted(target_prices - set(resolved.keys()))
    if missing:
        missing_str = ", ".join(f"${p}" for p in missing)
        raise RuntimeError(
            f"Could not find {base_territory} appPricePoint(s) for app {app_id}: {missing_str}"
        )
    return resolved


def build_price_schedule_payload(
    app_id: str,
    base_territory: str,
    manual_prices: list[dict[str, Any]],
    price_point_ids: dict[Decimal, str],
) -> dict[str, Any]:
    """Construct the POST /v1/appPriceSchedules JSON:API payload."""
    rel_manual_prices: list[dict[str, str]] = []
    included_prices: list[dict[str, Any]] = []

    for idx, entry in enumerate(manual_prices):
        inline_id = f"${{price-{idx}}}"
        price_dec: Decimal = entry["price"]
        rel_manual_prices.append({"type": "appPrices", "id": inline_id})
        included_prices.append(
            {
                "type": "appPrices",
                "id": inline_id,
                "attributes": {
                    "startDate": entry["start_date"],
                    "endDate": entry["end_date"],
                },
                "relationships": {
                    "appPricePoint": {
                        "data": {
                            "type": "appPricePoints",
                            "id": price_point_ids[price_dec],
                        }
                    }
                },
            }
        )

    return {
        "data": {
            "type": "appPriceSchedules",
            "attributes": {},
            "relationships": {
                "app": {"data": {"type": "apps", "id": app_id}},
                "baseTerritory": {"data": {"type": "territories", "id": base_territory}},
                "manualPrices": {"data": rel_manual_prices},
            },
        },
        "included": included_prices,
    }


def _verify_price_schedule_once(
    asc_req: Callable[[str, str, Any], dict[str, Any]],
    schedule_id: str,
    base_territory: str,
    expected_entries: list[dict[str, Any]],
    expected_point_ids: dict[Decimal, str],
) -> list[dict[str, Any]]:
    bt_resp = asc_req("GET", f"/v1/appPriceSchedules/{schedule_id}/baseTerritory", None)
    actual_bt = str(((bt_resp.get("data") or {}).get("id")) or "").upper()
    if actual_bt != base_territory:
        raise RuntimeError(
            f"Read-back baseTerritory mismatch: expected {base_territory!r}, got {actual_bt!r}"
        )

    manual_items, included = asc_paginate(
        asc_req,
        f"/v1/appPriceSchedules/{schedule_id}/manualPrices?include=appPricePoint,territory&limit=50",
    )
    points_by_id: dict[str, dict[str, Any]] = {
        inc["id"]: inc for inc in included if inc.get("type") == "appPricePoints" and inc.get("id")
    }

    observed: list[dict[str, Any]] = []
    for item in manual_items:
        attrs = item.get("attributes") or {}
        rels = item.get("relationships") or {}
        pt_id = ((rels.get("appPricePoint") or {}).get("data") or {}).get("id")
        terr_id = ((rels.get("territory") or {}).get("data") or {}).get("id")
        pt_attrs = (points_by_id.get(pt_id or "") or {}).get("attributes") or {}
        raw_customer_price = pt_attrs.get("customerPrice")
        price_dec: Decimal | None = None
        if raw_customer_price is not None:
            try:
                price_dec = normalize_price(raw_customer_price)
            except ValueError:
                price_dec = None
        observed.append(
            {
                "price_point_id": pt_id,
                "customer_price": price_dec,
                "start_date": attrs.get("startDate"),
                "end_date": attrs.get("endDate"),
                "territory": terr_id or base_territory,
            }
        )

    base_observed = [
        row for row in observed if not row["territory"] or str(row["territory"]).upper() == base_territory
    ]
    if len(base_observed) != len(expected_entries):
        observed_desc = ", ".join(
            f"${r['customer_price']} (start={r['start_date']}, end={r['end_date']}, terr={r['territory']})"
            for r in base_observed
        )
        raise RuntimeError(
            f"Read-back manualPrices count mismatch for {base_territory}: "
            f"expected {len(expected_entries)}, got {len(base_observed)}. "
            f"Observed manualPrices: [{observed_desc}]"
        )

    missing_entries: list[dict[str, Any]] = []
    matched_indices: set[int] = set()
    for exp in expected_entries:
        exp_price: Decimal = exp["price"]
        exp_start: str | None = exp["start_date"]
        exp_end: str | None = exp["end_date"]
        exp_pt_id = expected_point_ids[exp_price]

        matched = False
        for idx, row in enumerate(base_observed):
            if idx in matched_indices:
                continue
            if row["customer_price"] != exp_price:
                continue
            if row["price_point_id"] and row["price_point_id"] != exp_pt_id:
                continue
            if row["end_date"] != exp_end:
                continue
            if exp_start is None:
                # Immediate prices read back with startDate=null (or at most an effective date <= end_date)
                actual_start = row["start_date"]
                if actual_start is None or (exp_end is not None and str(actual_start) < exp_end):
                    matched = True
                    matched_indices.add(idx)
                    break
            else:
                if row["start_date"] == exp_start:
                    matched = True
                    matched_indices.add(idx)
                    break
        if not matched:
            missing_entries.append(exp)

    if missing_entries:
        missing_desc = ", ".join(
            f"${e['price']} (start={e['start_date']}, end={e['end_date']})" for e in missing_entries
        )
        observed_desc = ", ".join(
            f"${r['customer_price']} (start={r['start_date']}, end={r['end_date']}, terr={r['territory']})"
            for r in base_observed
        )
        raise RuntimeError(
            f"Read-back assertion failed; missing expected manualPrices: [{missing_desc}]. "
            f"Observed manualPrices: [{observed_desc}]"
        )

    return observed


def verify_price_schedule(
    asc_req: Callable[[str, str, Any], dict[str, Any]],
    schedule_id: str,
    base_territory: str,
    expected_entries: list[dict[str, Any]],
    expected_point_ids: dict[Decimal, str],
    max_attempts: int = 4,
    retry_delay: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> list[dict[str, Any]]:
    """Read back baseTerritory & manualPrices with propagation retries and hard assertions."""
    last_err: RuntimeError | None = None
    for attempt in range(max_attempts):
        try:
            return _verify_price_schedule_once(
                asc_req=asc_req,
                schedule_id=schedule_id,
                base_territory=base_territory,
                expected_entries=expected_entries,
                expected_point_ids=expected_point_ids,
            )
        except RuntimeError as exc:
            last_err = exc
            if attempt + 1 < max_attempts:
                sleep_fn(retry_delay)
                continue
            raise
    assert last_err is not None
    raise last_err


def format_summary_table(
    app_id: str,
    base_territory: str,
    observed: list[dict[str, Any]],
) -> str:
    """Format a redacted, human-readable summary table of verified manual prices."""
    lines = [
        f"[price-schedule] Verified App Store Connect price schedule for app {app_id} (baseTerritory={base_territory}):",
        "  Territory | Customer Price | Start Date  | End Date    | Price Point",
        "  ----------|----------------|-------------|-------------|------------",
    ]
    for row in observed:
        terr = str(row.get("territory") or base_territory)
        price_str = f"${row['customer_price']}" if row.get("customer_price") is not None else "unknown"
        start_str = str(row.get("start_date") or "IMMEDIATE")
        end_str = str(row.get("end_date") or "OPEN-ENDED")
        pt_id = str(row.get("price_point_id") or "")
        pt_short = f"{pt_id[:10]}..." if len(pt_id) > 13 else pt_id
        lines.append(f"  {terr:<9} | {price_str:<14} | {start_str:<11} | {end_str:<11} | {pt_short}")
    return "\n".join(lines)


def apply_price_schedule(
    cfg: dict[str, Any],
    asc_req: Callable[[str, str, Any], dict[str, Any]],
    today: datetime.date | None = None,
    now_utc: datetime.datetime | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> list[dict[str, Any]]:
    """Resolve effective intervals, POST /v1/appPriceSchedules, and hard-assert read-back."""
    app_id: str = cfg["app_id"]
    base_territory: str = cfg["base_territory"]
    effective_prices = resolve_effective_manual_prices(
        cfg["manual_prices"],
        today=today,
        now_utc=now_utc,
    )

    target_prices = {entry["price"] for entry in effective_prices}
    price_point_ids = resolve_price_points(asc_req, app_id, base_territory, target_prices)
    payload = build_price_schedule_payload(app_id, base_territory, effective_prices, price_point_ids)

    created = asc_req("POST", "/v1/appPriceSchedules", payload)
    schedule_id = str(((created.get("data") or {}).get("id")) or app_id)

    observed = verify_price_schedule(
        asc_req=asc_req,
        schedule_id=schedule_id,
        base_territory=base_territory,
        expected_entries=effective_prices,
        expected_point_ids=price_point_ids,
        sleep_fn=sleep_fn,
    )
    return observed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Apply and verify App Store Connect app price schedule via REST API v1."
    )
    parser.add_argument("config_path", help="Path to price-schedule-target.json")
    parser.add_argument(
        "--check-active-promo",
        action="store_true",
        help="Exit 0 if an active/upcoming promo is scheduled in config_path, else exit 1 (no network calls).",
    )
    args = parser.parse_args(argv)

    cfg = load_and_validate_config(args.config_path)

    if args.check_active_promo:
        active = has_active_promo(cfg)
        if active:
            print(
                f"[price-schedule] Active/upcoming promo detected in {args.config_path} "
                f"for app {cfg['app_id']}; refusing unconditional price overwrite."
            )
            return 0
        print(f"[price-schedule] No active promo in {args.config_path} for app {cfg['app_id']}.")
        return 1

    key_id = os.environ.get("ASC_KEY_ID", "").strip()
    issuer_id = os.environ.get("ASC_ISSUER_ID", "").strip()
    p8_path = os.environ.get("ASC_PRIVATE_KEY_PATH", "").strip()
    if not key_id or not issuer_id or not p8_path:
        sys.exit("Missing ASC_KEY_ID / ASC_ISSUER_ID / ASC_PRIVATE_KEY_PATH environment variables")

    asc_req = make_asc_requester(key_id, issuer_id, p8_path)
    observed = apply_price_schedule(cfg, asc_req)
    print(format_summary_table(cfg["app_id"], cfg["base_territory"], observed))
    print("[price-schedule] done; promotionalText untouched and nothing submitted for review")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
