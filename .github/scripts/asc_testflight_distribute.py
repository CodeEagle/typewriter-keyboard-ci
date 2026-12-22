#!/usr/bin/env python3
"""
App Store Connect TestFlight Diagnostic & Automatic Internal Distribution Gate.

1. Diagnoses and compares an optional reference build (e.g. Build 550) against the target
   VALID build (e.g. Build 555), printing minOsVersion, expired, usesNonExemptEncryption,
   preReleaseVersions (detecting any higher-semver legacy build shadowing the current train,
   such as 1.3.0 Build 10 shadowing 1.0.1 Build 555), buildBetaDetail (internalBuildState,
   externalBuildState, autoNotifyEnabled), betaGroups, betaTesters, individualTesters, and
   active ASC team users with app visibility (all emails masked).
2. Enforces export compliance (usesNonExemptEncryption = false), expires any legacy prototype
   build that has a lower CFBundleVersion + older uploadedDate but higher semantic marketing
   version (preventing iOS TestFlight UI from pinning an older prototype train above 1.0.1),
   enables autoNotifyEnabled on buildBetaDetails when supported, and populates zh-Hans / en-US
   betaBuildLocalizations (What to Test notes).
3. Ensures all internal betaGroups have hasAccessToAllBuilds = true (creating a writable
   custom internal group if none exists or if Apple-managed system groups reject PATCH),
   syncs all app-visible active ASC /v1/users (+ default admin tester) into internal group
   betaTesters (filtering existing betaTesters by filter[apps]={app_id} to avoid cross-app
   HTTP 409 collisions), and calls POST /v1/betaGroups/{group_id}/relationships/builds.
4. Performs a hard-gate read-back verification asserting processingState == VALID,
   usesNonExemptEncryption == false, internalBuildState == IN_BETA_TESTING, zero shadowing
   higher-semver legacy builds, and >= 1 internal betaGroup containing >= 1 betaTesters with
   the target build attached.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_APP_ID = "6841386928"
DEFAULT_REF_BUILD_ID = "92b7708c-1362-4b97-a319-2fdbf3aa882a"  # Build 550
KNOWN_BUILD_IDS = {
    "550": "92b7708c-1362-4b97-a319-2fdbf3aa882a",
    "555": "c327da38-f6e9-4664-80ef-babb5c227942",
}

DEFAULT_WHATS_NEW_ZH = (
    "1. 修复选完 Emoji 后候选栏显示异常，恢复实时联想候选；\n"
    "2. 消除切层与切换英语时的持续闪电震动反馈；\n"
    "3. 优化横屏键盘按键排布与底部地球键栏间距。"
)
DEFAULT_WHATS_NEW_EN = (
    "1. Fixed candidate bar display after picking Emoji and restored immediate predictions;\n"
    "2. Eliminated continuous lightning haptic vibration when switching layers or toggling English;\n"
    "3. Optimized landscape keyboard keycap layout and bottom globe bar spacing."
)

# Default fallback internal admin tester (stored base64-encoded to avoid plaintext scraping in public CI repo)
_DEFAULT_ADMIN_EMAIL_B64 = "aW52b2tlcmxhd0BnbWFpbC5jb20="

_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_ENCODED_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-]+)%40([A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.IGNORECASE)


def mask_email(raw: str) -> str:
    s = (raw or "").strip()
    if "@" not in s:
        return s[:3] + "***" if len(s) > 3 else "***"
    local, domain = s.split("@", 1)
    if len(local) <= 1:
        m_local = "*"
    elif len(local) <= 3:
        m_local = local[:1] + "***"
    else:
        m_local = local[:3] + "***"
    parts = domain.split(".")
    if len(parts) >= 2:
        head = parts[0]
        m_head = (head[:2] + "***") if len(head) > 2 else (head[:1] + "***")
        m_domain = ".".join([m_head, *parts[1:]])
    else:
        m_domain = domain[:2] + "***"
    return f"{m_local}@{m_domain}"


def sanitize_log_text(text: str) -> str:
    if not text:
        return ""
    out = _EMAIL_RE.sub(lambda m: mask_email(f"{m.group(1)}@{m.group(2)}"), text)
    out = _ENCODED_EMAIL_RE.sub(lambda m: mask_email(f"{m.group(1)}@{m.group(2)}"), out)
    return out


def log(msg: str) -> None:
    print(sanitize_log_text(msg), flush=True)


def semver_tuple(ver_str: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", str(ver_str or ""))
    if not parts:
        return (0,)
    nums = [int(p) for p in parts[:4]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_to_raw_ecdsa(der: bytes) -> bytes:
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("Invalid ASN.1 DER ECDSA signature sequence")
    idx = 2
    if der[1] & 0x80:
        idx = 2 + (der[1] & 0x7F)
    if der[idx] != 0x02:
        raise ValueError("Expected DER INTEGER for ECDSA R")
    r_len = der[idx + 1]
    idx += 2
    if r_len & 0x80:
        n = r_len & 0x7F
        r_len = int.from_bytes(der[idx : idx + n], "big")
        idx += n
    r = der[idx : idx + r_len].lstrip(b"\x00").rjust(32, b"\x00")[-32:]
    idx += r_len
    if der[idx] != 0x02:
        raise ValueError("Expected DER INTEGER for ECDSA S")
    s_len = der[idx + 1]
    idx += 2
    if s_len & 0x80:
        n = s_len & 0x7F
        s_len = int.from_bytes(der[idx : idx + n], "big")
        idx += n
    s = der[idx : idx + s_len].lstrip(b"\x00").rjust(32, b"\x00")[-32:]
    return r + s


class ASCClient:
    def __init__(self, key_id: str, issuer_id: str, p8_path: str) -> None:
        self.key_id = key_id.strip()
        self.issuer_id = issuer_id.strip()
        self.p8_path = p8_path
        self.openssl_bin = shutil.which("openssl") or "/usr/bin/openssl"
        self._cached_token = ""
        self._token_exp = 0

    def get_jwt(self) -> str:
        now = int(time.time())
        if self._cached_token and now < self._token_exp - 60:
            return self._cached_token
        hdr = b64u(json.dumps({"alg": "ES256", "kid": self.key_id, "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        exp = now + 900
        pay = b64u(
            json.dumps(
                {"iss": self.issuer_id, "iat": now - 15, "exp": exp, "aud": "appstoreconnect-v1"},
                separators=(",", ":"),
            ).encode("utf-8")
        )
        sig_in = f"{hdr}.{pay}".encode("ascii")
        der = subprocess.check_output([self.openssl_bin, "dgst", "-sha256", "-sign", self.p8_path], input=sig_in)
        self._cached_token = f"{hdr}.{pay}.{b64u(der_to_raw_ecdsa(der))}"
        self._token_exp = exp
        return self._cached_token

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        allow_statuses: set[int] | None = None,
        quiet_errors: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        url = path if path.startswith("http") else f"https://api.appstoreconnect.apple.com{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method.upper())
        req.add_header("Authorization", f"Bearer {self.get_jwt()}")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                return resp.status, parsed
        except urllib.error.HTTPError as exc:
            err_txt = exc.read().decode("utf-8", errors="replace")
            if allow_statuses and exc.code in allow_statuses:
                try:
                    parsed_err = json.loads(err_txt) if err_txt.strip() else {}
                except Exception:
                    parsed_err = {"raw": sanitize_log_text(err_txt[:500])}
                return exc.code, parsed_err
            if not quiet_errors:
                print(
                    sanitize_log_text(f"[ASC HTTP {exc.code}] {method} {url}: {err_txt[:900]}"),
                    file=sys.stderr,
                    flush=True,
                )
            raise

    def paginate(self, path: str, max_pages: int = 15) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        items: list[dict[str, Any]] = []
        included: list[dict[str, Any]] = []
        next_url: str | None = path
        pages = 0
        while next_url and pages < max_pages:
            _, payload = self.request("GET", next_url)
            items.extend(payload.get("data") or [])
            included.extend(payload.get("included") or [])
            next_url = (payload.get("links") or {}).get("next")
            pages += 1
        return items, included


def resolve_p8_file(explicit_path: str | None) -> tuple[str, bool]:
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path, False

    raw_p8 = (os.environ.get("ASC_PRIVATE_KEY_P8") or "").strip()
    raw_b64 = (os.environ.get("ASC_PRIVATE_KEY_BASE64") or "").strip()
    chosen = raw_p8 or raw_b64
    if not chosen:
        raise RuntimeError(
            "Missing ASC private key: provide --p8-path or set ASC_PRIVATE_KEY_P8 / ASC_PRIVATE_KEY_BASE64"
        )

    if "-----BEGIN" in chosen:
        pem_bytes = (chosen.replace("\\n", "\n").strip() + "\n").encode("utf-8")
    else:
        cleaned = re.sub(r"\s+", "", chosen)
        decoded = base64.b64decode(cleaned)
        if b"-----BEGIN" in decoded:
            pem_bytes = decoded.decode("utf-8", errors="replace").replace("\\n", "\n").strip().encode("utf-8") + b"\n"
        else:
            pem_bytes = decoded

    tmp_dir = os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    fd, tmp_path = tempfile.mkstemp(prefix="asc_auth_", suffix=".p8", dir=tmp_dir)
    os.close(fd)
    with open(tmp_path, "wb") as f:
        f.write(pem_bytes)
    os.chmod(tmp_path, 0o600)
    return tmp_path, True


def parse_whats_new_strings(fp: pathlib.Path) -> str:
    if not fp.exists():
        return ""
    raw_s = fp.read_text(encoding="utf-8", errors="replace")
    m = re.search(r'"whatsNew"\s*=\s*"((?:[^"\\]|\\.)*)"\s*;', raw_s, re.S)
    if not m:
        return ""
    val = m.group(1)
    val = val.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
    return val.strip()


def fetch_all_groups_and_maps(
    client: ASCClient, app_id: str
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, set[str]]]:
    groups, _ = client.paginate(f"/v1/apps/{app_id}/betaGroups?limit=50")
    testers_by_gid: dict[str, list[dict[str, Any]]] = {}
    build_ids_by_gid: dict[str, set[str]] = {}
    for g in groups:
        gid = g["id"]
        g_testers, _ = client.paginate(f"/v1/betaGroups/{gid}/betaTesters?limit=100")
        testers_by_gid[gid] = g_testers

        b_ids: set[str] = set()
        g_builds, _ = client.paginate(
            f"/v1/betaGroups/{gid}/builds?limit=200&fields[builds]=version,processingState,expired",
            max_pages=10,
        )
        for b in g_builds:
            b_ids.add(b["id"])
        build_ids_by_gid[gid] = b_ids
    return groups, testers_by_gid, build_ids_by_gid


def inspect_prerelease_trains(client: ASCClient, app_id: str) -> list[dict[str, Any]]:
    prvs, _ = client.paginate(f"/v1/preReleaseVersions?filter[app]={app_id}&limit=50")
    trains: list[dict[str, Any]] = []
    for prv in prvs:
        pid = prv["id"]
        pa = prv.get("attributes") or {}
        v_str = str(pa.get("version") or "")
        platform = str(pa.get("platform") or "IOS")
        pbs, _ = client.paginate(f"/v1/preReleaseVersions/{pid}/builds?limit=100")
        active_builds = []
        for b in pbs:
            ba = b.get("attributes") or {}
            if ba.get("expired") is False and ba.get("processingState") == "VALID":
                active_builds.append(
                    {
                        "id": b["id"],
                        "version": str(ba.get("version") or ""),
                        "uploadedDate": str(ba.get("uploadedDate") or ""),
                        "usesNonExemptEncryption": ba.get("usesNonExemptEncryption"),
                    }
                )
        trains.append(
            {
                "preReleaseVersionId": pid,
                "marketingVersion": v_str,
                "platform": platform,
                "totalBuilds": len(pbs),
                "activeNonExpiredBuildsCount": len(active_builds),
                "activeNonExpiredBuilds": active_builds,
            }
        )
    trains.sort(key=lambda t: semver_tuple(t["marketingVersion"]), reverse=True)
    return trains


def inspect_build(
    client: ASCClient,
    build_id: str,
    groups: list[dict[str, Any]],
    testers_by_gid: dict[str, list[dict[str, Any]]],
    build_ids_by_gid: dict[str, set[str]],
) -> dict[str, Any] | None:
    include_candidates = [
        "preReleaseVersion,buildBetaDetail,betaGroups,individualTesters",
        "preReleaseVersion,buildBetaDetail,individualTesters",
        "preReleaseVersion,buildBetaDetail",
    ]
    payload: dict[str, Any] | None = None
    for inc in include_candidates:
        try:
            code, resp = client.request(
                "GET",
                f"/v1/builds/{build_id}?include={inc}",
                allow_statuses={404},
                quiet_errors=True,
            )
            if code == 404:
                return None
            payload = resp
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 400:
                continue
            raise

    if payload is None:
        code, resp = client.request("GET", f"/v1/builds/{build_id}", allow_statuses={404})
        if code == 404:
            return None
        payload = resp

    b_data = payload.get("data") or {}
    b_attrs = b_data.get("attributes") or {}
    included = payload.get("included") or []

    pre_ver = None
    bbd_obj = None
    inc_groups: dict[str, dict[str, Any]] = {}
    indiv_testers: dict[str, dict[str, Any]] = {}

    for item in included:
        itype = item.get("type")
        if itype == "preReleaseVersions":
            pre_ver = item
        elif itype == "buildBetaDetails":
            bbd_obj = item
        elif itype == "betaGroups":
            inc_groups[item["id"]] = item
        elif itype == "betaTesters":
            indiv_testers[item["id"]] = item

    if bbd_obj is None:
        try:
            _, bbd_resp = client.request("GET", f"/v1/builds/{build_id}/buildBetaDetail", quiet_errors=True)
            bbd_obj = bbd_resp.get("data")
        except Exception:
            bbd_obj = None

    try:
        it_list, _ = client.paginate(f"/v1/builds/{build_id}/individualTesters?limit=50")
        for t in it_list:
            indiv_testers[t["id"]] = t
    except Exception:
        pass

    locs: list[dict[str, Any]] = []
    try:
        locs, _ = client.paginate(f"/v1/builds/{build_id}/betaBuildLocalizations?limit=50")
    except Exception:
        pass

    usages_summary = None
    try:
        u_code, u_resp = client.request("GET", f"/v1/builds/{build_id}/metrics/betaBuildUsages", allow_statuses={400, 404}, quiet_errors=True)
        if u_code == 200:
            usages_summary = (((u_resp.get("data") or [{}])[0].get("dataPoints") or [{}])[0].get("values") or {})
    except Exception:
        pass

    attached_groups_summary = []
    for g in groups:
        gid = g["id"]
        if build_id in build_ids_by_gid.get(gid, set()) or gid in inc_groups:
            g_attrs = g.get("attributes") or {}
            g_testers = testers_by_gid.get(gid) or []
            masked_members = [
                f"{mask_email(str((t.get('attributes') or {}).get('email') or ''))} "
                f"({(t.get('attributes') or {}).get('inviteType')}/{(t.get('attributes') or {}).get('state')})"
                for t in g_testers
            ]
            attached_groups_summary.append(
                {
                    "id": gid,
                    "name": g_attrs.get("name"),
                    "isInternalGroup": g_attrs.get("isInternalGroup"),
                    "hasAccessToAllBuilds": g_attrs.get("hasAccessToAllBuilds"),
                    "feedbackEnabled": g_attrs.get("feedbackEnabled"),
                    "publicLinkEnabled": g_attrs.get("publicLinkEnabled"),
                    "testerCount": len(g_testers),
                    "testersMasked": masked_members,
                }
            )

    bbd_attrs = (bbd_obj or {}).get("attributes") or {}
    pre_attrs = (pre_ver or {}).get("attributes") or {}
    indiv_summary = [
        {
            "id": tid,
            "emailMasked": mask_email(str((t.get("attributes") or {}).get("email") or "")),
            "inviteType": (t.get("attributes") or {}).get("inviteType"),
            "state": (t.get("attributes") or {}).get("state"),
        }
        for tid, t in indiv_testers.items()
    ]

    return {
        "buildId": build_id,
        "version": b_attrs.get("version"),
        "marketingVersion": pre_attrs.get("version"),
        "platform": pre_attrs.get("platform") or "IOS",
        "processingState": b_attrs.get("processingState"),
        "buildAudienceType": b_attrs.get("buildAudienceType"),
        "usesNonExemptEncryption": b_attrs.get("usesNonExemptEncryption"),
        "minOsVersion": b_attrs.get("minOsVersion"),
        "expired": b_attrs.get("expired"),
        "uploadedDate": b_attrs.get("uploadedDate"),
        "expirationDate": b_attrs.get("expirationDate"),
        "computedMinMacOsVersion": b_attrs.get("computedMinMacOsVersion"),
        "lsMinimumSystemVersion": b_attrs.get("lsMinimumSystemVersion"),
        "betaBuildUsages": usages_summary,
        "buildBetaDetail": {
            "id": (bbd_obj or {}).get("id"),
            "autoNotifyEnabled": bbd_attrs.get("autoNotifyEnabled"),
            "internalBuildState": bbd_attrs.get("internalBuildState"),
            "externalBuildState": bbd_attrs.get("externalBuildState"),
        },
        "betaGroups": attached_groups_summary,
        "individualTestersCount": len(indiv_summary),
        "individualTesters": indiv_summary,
        "individualTesterIds": list(indiv_testers.keys()),
        "betaBuildLocalizations": [
            {
                "id": loc["id"],
                "locale": (loc.get("attributes") or {}).get("locale"),
                "whatsNewLen": len(str((loc.get("attributes") or {}).get("whatsNew") or "")),
            }
            for loc in locs
        ],
        "_raw_locs": locs,
    }


def resolve_target_build_id(client: ASCClient, app_id: str, build_id: str, build_number: str) -> tuple[str, str]:
    if build_id:
        _, b_resp = client.request("GET", f"/v1/builds/{build_id}")
        b_data = b_resp.get("data") or {}
        b_ver = str((b_data.get("attributes") or {}).get("version") or build_number or "")
        return build_id, b_ver

    b_num_clean = (build_number or "").strip()
    if b_num_clean:
        if b_num_clean in KNOWN_BUILD_IDS:
            known_id = KNOWN_BUILD_IDS[b_num_clean]
            code, b_resp = client.request("GET", f"/v1/builds/{known_id}", allow_statuses={404}, quiet_errors=True)
            if code == 200 and (b_resp.get("data") or {}).get("id") == known_id:
                return known_id, b_num_clean

        _, resp = client.request(
            "GET",
            f"/v1/builds?filter[app]={app_id}&filter[version]={urllib.parse.quote(b_num_clean)}&sort=-uploadedDate&limit=10",
        )
        items = resp.get("data") or []
        if not items:
            raise RuntimeError(f"No build found in App Store Connect for app {app_id} with version={b_num_clean!r}")
        valid_item = next(
            (b for b in items if (b.get("attributes") or {}).get("processingState") == "VALID"),
            items[0],
        )
        return valid_item["id"], str((valid_item.get("attributes") or {}).get("version") or b_num_clean)

    # Empty build_number -> automatically pick the latest VALID build
    _, resp = client.request("GET", f"/v1/builds?filter[app]={app_id}&sort=-uploadedDate&limit=25")
    candidates: list[tuple[int, str, dict[str, Any]]] = []
    for b in resp.get("data") or []:
        attrs = b.get("attributes") or {}
        if attrs.get("processingState") != "VALID" or attrs.get("expired") is True:
            continue
        v_str = str(attrs.get("version") or "").strip()
        v_int = int(v_str) if v_str.isdigit() else -1
        candidates.append((v_int, str(attrs.get("uploadedDate") or ""), b))
    if not candidates:
        raise RuntimeError(f"No non-expired VALID build found in App Store Connect for app {app_id}")
    candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
    chosen = candidates[0][2]
    return chosen["id"], str((chosen.get("attributes") or {}).get("version") or "")


def create_custom_internal_group(client: ASCClient, app_id: str, existing_names: set[str]) -> dict[str, Any]:
    base_name = "Internal Testers"
    candidate_name = base_name if base_name.lower() not in existing_names else "KeyboardSmith Internal Testers"
    idx = 2
    while candidate_name.lower() in existing_names:
        candidate_name = f"KeyboardSmith Internal Testers {idx}"
        idx += 1

    payload_full = {
        "data": {
            "type": "betaGroups",
            "attributes": {
                "name": candidate_name,
                "isInternalGroup": True,
                "hasAccessToAllBuilds": True,
                "feedbackEnabled": True,
            },
            "relationships": {
                "app": {"data": {"type": "apps", "id": app_id}},
            },
        }
    }
    code, resp = client.request("POST", "/v1/betaGroups", payload_full, allow_statuses={400, 409, 422}, quiet_errors=True)
    if 200 <= code < 300 and resp.get("data"):
        g = resp["data"]
        log(f"[ASC] Created custom internal betaGroup '{candidate_name}' (id={g['id']}, hasAccessToAllBuilds=True)")
        return g

    payload_min = {
        "data": {
            "type": "betaGroups",
            "attributes": {
                "name": candidate_name,
                "isInternalGroup": True,
            },
            "relationships": {
                "app": {"data": {"type": "apps", "id": app_id}},
            },
        }
    }
    _, resp2 = client.request("POST", "/v1/betaGroups", payload_min)
    g = resp2["data"]
    gid = g["id"]
    p_code, p_resp = client.request(
        "PATCH",
        f"/v1/betaGroups/{gid}",
        {"data": {"type": "betaGroups", "id": gid, "attributes": {"hasAccessToAllBuilds": True, "feedbackEnabled": True}}},
        allow_statuses={400, 403, 409, 422},
        quiet_errors=True,
    )
    if 200 <= p_code < 300 and p_resp.get("data"):
        g = p_resp["data"]
    log(f"[ASC] Created custom internal betaGroup '{candidate_name}' (id={gid})")
    return g


def expire_shadowing_legacy_trains(
    client: ASCClient,
    app_id: str,
    target_id: str,
    target_ver: str,
    target_marketing_ver: str,
    target_uploaded_date: str,
    trains: list[dict[str, Any]],
) -> list[str]:
    """
    In iOS TestFlight, the primary app entry & top-level UPDATE button always pick the highest
    non-expired semantic CFBundleShortVersionString (preReleaseVersion). If an older prototype
    build with a lower CFBundleVersion (e.g. v1.3.0 Build 10 from Dec 6) remains non-expired,
    it shadows newer builds on lower marketing versions (e.g. v1.0.1 Build 555 from Dec 21)
    and hides them inside 'Previous Builds'. Safely expire only older, lower-build-number,
    non-AppStoreVersion-attached legacy builds whose semver > target_marketing_ver.
    """
    if not target_marketing_ver or not target_ver.isdigit():
        return []
    target_sv = semver_tuple(target_marketing_ver)
    target_bnum = int(target_ver)

    # Never expire any build currently attached to an App Store Version
    _, asv_resp = client.request("GET", f"/v1/apps/{app_id}/appStoreVersions?include=build&limit=20")
    protected_build_ids = set()
    for v in asv_resp.get("data") or []:
        bid = (((v.get("relationships") or {}).get("build") or {}).get("data") or {}).get("id")
        if bid:
            protected_build_ids.add(bid)

    expired_ids: list[str] = []
    for tr in trains:
        tr_mv = str(tr.get("marketingVersion") or "")
        if semver_tuple(tr_mv) <= target_sv:
            continue
        for b in tr.get("activeNonExpiredBuilds") or []:
            bid = b["id"]
            bver_str = str(b.get("version") or "")
            bup = str(b.get("uploadedDate") or "")
            if bid == target_id or bid in protected_build_ids:
                continue
            if bver_str.isdigit() and int(bver_str) < target_bnum and (not target_uploaded_date or bup < target_uploaded_date):
                log(
                    f"[ASC] Expiring shadowing legacy prototype build v{tr_mv} ({bver_str}, id={bid}, uploaded={bup}) "
                    f"so v{target_marketing_ver} ({target_ver}) surfaces at top of iOS TestFlight..."
                )
                e_code, _ = client.request(
                    "PATCH",
                    f"/v1/builds/{bid}",
                    {"data": {"type": "builds", "id": bid, "attributes": {"expired": True}}},
                    allow_statuses={400, 403, 409, 422},
                    quiet_errors=True,
                )
                if 200 <= e_code < 300:
                    expired_ids.append(bid)
                    log(f"[ASC] Successfully expired shadowing build v{tr_mv} ({bver_str}, id={bid})")
                else:
                    log(f"[ASC Warning] PATCH expired=True on {bid} returned HTTP {e_code}")
    return expired_ids


def run_distribution(args: argparse.Namespace) -> int:
    key_id = (args.key_id or os.environ.get("ASC_KEY_ID") or "").strip()
    issuer_id = (args.issuer_id or os.environ.get("ASC_ISSUER_ID") or "").strip()
    if not key_id or not issuer_id:
        raise RuntimeError("Missing ASC_KEY_ID or ASC_ISSUER_ID")

    p8_path, should_cleanup_p8 = resolve_p8_file(args.p8_path)
    try:
        client = ASCClient(key_id=key_id, issuer_id=issuer_id, p8_path=p8_path)
        app_id = args.app_id

        log(f"=== [Step 1/4] Resolving Target Build & Querying Live ASC State (App {app_id}) ===")
        target_id, target_ver = resolve_target_build_id(client, app_id, args.build_id, args.build_number)
        log(f"[ASC] Target Build resolved: Build {target_ver} (id={target_id})")

        groups, testers_by_gid, build_ids_by_gid = fetch_all_groups_and_maps(client, app_id)
        trains_before = inspect_prerelease_trains(client, app_id)
        users, _ = client.paginate("/v1/users?limit=50")

        users_summary = []
        desired_testers: dict[str, tuple[str, str, str]] = {}
        default_admin_email = base64.b64decode(_DEFAULT_ADMIN_EMAIL_B64).decode("utf-8").strip()
        if default_admin_email:
            desired_testers[default_admin_email.lower()] = (default_admin_email, "Lincoln", "Law")

        for u in users:
            uid = u.get("id")
            u_attrs = u.get("attributes") or {}
            uname = str(u_attrs.get("username") or u_attrs.get("email") or "").strip()
            fname = str(u_attrs.get("firstName") or "Tester").strip()
            lname = str(u_attrs.get("lastName") or "Internal").strip()
            roles = u_attrs.get("roles") or []
            all_vis = u_attrs.get("allAppsVisible")
            has_app_access = bool(all_vis)
            if not has_app_access and uid:
                try:
                    vis_apps, _ = client.paginate(f"/v1/users/{uid}/visibleApps?limit=50")
                    has_app_access = any(a.get("id") == app_id for a in vis_apps)
                except Exception:
                    has_app_access = False

            users_summary.append(
                {
                    "id": uid,
                    "usernameMasked": mask_email(uname),
                    "roles": roles,
                    "allAppsVisible": all_vis,
                    "hasTargetAppAccess": has_app_access,
                }
            )
            if "@" in uname and has_app_access:
                desired_testers[uname.lower()] = (uname, fname, lname)

        groups_overview = []
        for g in groups:
            gid = g["id"]
            g_attrs = g.get("attributes") or {}
            g_testers = testers_by_gid.get(gid) or []
            groups_overview.append(
                {
                    "id": gid,
                    "name": g_attrs.get("name"),
                    "isInternalGroup": g_attrs.get("isInternalGroup"),
                    "hasAccessToAllBuilds": g_attrs.get("hasAccessToAllBuilds"),
                    "feedbackEnabled": g_attrs.get("feedbackEnabled"),
                    "publicLinkEnabled": g_attrs.get("publicLinkEnabled"),
                    "attachedBuildsCount": len(build_ids_by_gid.get(gid, set())),
                    "testerCount": len(g_testers),
                    "testersMasked": [
                        f"{mask_email(str((t.get('attributes') or {}).get('email') or ''))} "
                        f"({(t.get('attributes') or {}).get('inviteType')}/{(t.get('attributes') or {}).get('state')})"
                        for t in g_testers
                    ],
                }
            )

        ref_diag = None
        if args.reference_build_id and args.reference_build_id != target_id:
            try:
                ref_diag = inspect_build(client, args.reference_build_id, groups, testers_by_gid, build_ids_by_gid)
            except Exception as exc:
                log(f"[ASC Warning] Could not inspect reference build {args.reference_build_id}: {exc}")

        before_target_diag = inspect_build(client, target_id, groups, testers_by_gid, build_ids_by_gid)
        if before_target_diag is None:
            raise RuntimeError(f"Target build {target_id} (Build {target_ver}) returned 404 from App Store Connect")

        diag_report = {
            "appId": app_id,
            "preReleaseVersionTrainsBefore": trains_before,
            "activeTeamUsersCount": len(users_summary),
            "activeTeamUsers": users_summary,
            "allBetaGroupsCount": len(groups_overview),
            "allBetaGroupsBefore": groups_overview,
            "referenceBuildBefore": {k: v for k, v in (ref_diag or {}).items() if not k.startswith("_")} if ref_diag else None,
            "targetBuildBefore": {k: v for k, v in before_target_diag.items() if not k.startswith("_")},
        }
        log("=== [Diagnostic Comparison: Old Reference Build vs Target Build BEFORE Fix] ===")
        log(json.dumps(diag_report, indent=2, ensure_ascii=False))

        if before_target_diag["processingState"] != "VALID":
            raise RuntimeError(
                f"Target Build {target_ver} ({target_id}) is not VALID: processingState={before_target_diag['processingState']!r}"
            )
        if before_target_diag["expired"] is True:
            raise RuntimeError(f"Target Build {target_ver} ({target_id}) is expired=True!")

        log(f"=== [Step 2/4] Expiring Shadowing Prototype Trains, Compliance, Auto-Notify & What-to-Test on Build {target_ver} ===")
        # 2a. Expire any higher-semver older prototype builds (e.g. 1.3.0 Build 10 shadowing 1.0.1 Build 555)
        expire_shadowing_legacy_trains(
            client=client,
            app_id=app_id,
            target_id=target_id,
            target_ver=target_ver,
            target_marketing_ver=str(before_target_diag.get("marketingVersion") or ""),
            target_uploaded_date=str(before_target_diag.get("uploadedDate") or ""),
            trains=trains_before,
        )

        # 2b. usesNonExemptEncryption = false
        if before_target_diag["usesNonExemptEncryption"] is not False:
            client.request(
                "PATCH",
                f"/v1/builds/{target_id}",
                {
                    "data": {
                        "type": "builds",
                        "id": target_id,
                        "attributes": {"usesNonExemptEncryption": False},
                    }
                },
            )
            log(f"[ASC] Patched usesNonExemptEncryption=False on Build {target_ver} ({target_id})")
        else:
            log(f"[ASC] Confirmed usesNonExemptEncryption=False already set on Build {target_ver}")

        # 2c. buildBetaDetails autoNotifyEnabled = true
        bbd_id = (before_target_diag.get("buildBetaDetail") or {}).get("id")
        bbd_auto = (before_target_diag.get("buildBetaDetail") or {}).get("autoNotifyEnabled")
        if bbd_id and bbd_auto is not True:
            p_code, _ = client.request(
                "PATCH",
                f"/v1/buildBetaDetails/{bbd_id}",
                {
                    "data": {
                        "type": "buildBetaDetails",
                        "id": bbd_id,
                        "attributes": {"autoNotifyEnabled": True},
                    }
                },
                allow_statuses={400, 403, 409, 422},
                quiet_errors=True,
            )
            if 200 <= p_code < 300:
                log(f"[ASC] Enabled autoNotifyEnabled=True on buildBetaDetails ({bbd_id})")
            else:
                log(f"[ASC Info] PATCH buildBetaDetails/{bbd_id} autoNotifyEnabled returned HTTP {p_code} (continuing)")
        else:
            log(f"[ASC] buildBetaDetails ({bbd_id}) autoNotifyEnabled={bbd_auto}")

        # 2d. Bilingual betaBuildLocalizations (zh-Hans & en-US)
        zh_note = (args.whats_new_zh or "").strip()
        en_note = (args.whats_new_en or "").strip()
        if args.src_root:
            wn_dir = pathlib.Path(args.src_root) / "AppStore" / "metadata" / "whats-new"
            if not zh_note:
                zh_note = parse_whats_new_strings(wn_dir / "zh-Hans.strings")
            if not en_note:
                en_note = parse_whats_new_strings(wn_dir / "en-US.strings")
        zh_note = (zh_note or DEFAULT_WHATS_NEW_ZH)[:3900]
        en_note = (en_note or DEFAULT_WHATS_NEW_EN)[:3900]

        existing_locs_by_code = {
            str((loc.get("attributes") or {}).get("locale") or ""): loc["id"]
            for loc in (before_target_diag.get("_raw_locs") or [])
        }
        for locale_code, note_text in (("zh-Hans", zh_note), ("en-US", en_note)):
            if locale_code in existing_locs_by_code:
                loc_id = existing_locs_by_code[locale_code]
                l_code, _ = client.request(
                    "PATCH",
                    f"/v1/betaBuildLocalizations/{loc_id}",
                    {
                        "data": {
                            "type": "betaBuildLocalizations",
                            "id": loc_id,
                            "attributes": {"whatsNew": note_text},
                        }
                    },
                    allow_statuses={400, 403, 409, 422},
                    quiet_errors=True,
                )
                log(f"[ASC] Updated betaBuildLocalization {locale_code} ({loc_id}) -> HTTP {l_code}")
            else:
                l_code, _ = client.request(
                    "POST",
                    "/v1/betaBuildLocalizations",
                    {
                        "data": {
                            "type": "betaBuildLocalizations",
                            "attributes": {"locale": locale_code, "whatsNew": note_text},
                            "relationships": {"build": {"data": {"type": "builds", "id": target_id}}},
                        }
                    },
                    allow_statuses={400, 403, 409, 422},
                    quiet_errors=True,
                )
                log(f"[ASC] Created betaBuildLocalization {locale_code} -> HTTP {l_code}")

        log(f"=== [Step 3/4] Syncing Internal betaGroups, hasAccessToAllBuilds=True, Team betaTesters & Build {target_ver} ===")
        existing_group_names = {
            str((g.get("attributes") or {}).get("name") or "").strip().lower()
            for g in groups
        }
        internal_groups = [g for g in groups if (g.get("attributes") or {}).get("isInternalGroup") is True]

        if not internal_groups:
            created_g = create_custom_internal_group(client, app_id, existing_group_names)
            internal_groups.append(created_g)
            existing_group_names.add(str((created_g.get("attributes") or {}).get("name") or "").strip().lower())

        has_any_auto_access_group = False
        for idx, g in enumerate(list(internal_groups)):
            gid = g["id"]
            g_attrs = g.get("attributes") or {}
            g_name = g_attrs.get("name")
            if g_attrs.get("hasAccessToAllBuilds") is True:
                has_any_auto_access_group = True
                log(f"[ASC] Internal group '{g_name}' ({gid}) already has hasAccessToAllBuilds=True")
                continue

            p_code, p_resp = client.request(
                "PATCH",
                f"/v1/betaGroups/{gid}",
                {
                    "data": {
                        "type": "betaGroups",
                        "id": gid,
                        "attributes": {"hasAccessToAllBuilds": True, "feedbackEnabled": True},
                    }
                },
                allow_statuses={400, 403, 409, 422},
                quiet_errors=True,
            )
            if p_code in (400, 422):
                p_code, p_resp = client.request(
                    "PATCH",
                    f"/v1/betaGroups/{gid}",
                    {
                        "data": {
                            "type": "betaGroups",
                            "id": gid,
                            "attributes": {"hasAccessToAllBuilds": True},
                        }
                    },
                    allow_statuses={400, 403, 409, 422},
                    quiet_errors=True,
                )
            if 200 <= p_code < 300 and p_resp.get("data"):
                internal_groups[idx] = p_resp["data"]
                if ((p_resp["data"].get("attributes") or {}).get("hasAccessToAllBuilds")) is True:
                    has_any_auto_access_group = True
                log(f"[ASC] Patched internal group '{g_name}' ({gid}) -> hasAccessToAllBuilds=True")
            else:
                log(
                    f"[ASC Info] System/managed internal group '{g_name}' ({gid}) rejected PATCH hasAccessToAllBuilds "
                    f"(HTTP {p_code}); continuing with explicit build attachment"
                )

        if not has_any_auto_access_group:
            log("[ASC] No existing internal group permitted hasAccessToAllBuilds=True; creating custom writable internal group...")
            created_g = create_custom_internal_group(client, app_id, existing_group_names)
            internal_groups.append(created_g)

        # Pre-lookup existing betaTesters SCOPED TO THIS APP (filter[apps]={app_id}) so foreign-app
        # betaTester IDs never trigger HTTP 409 STATE_ERROR!
        known_tester_id_by_email: dict[str, str] = {}
        app_testers, _ = client.paginate(f"/v1/betaTesters?filter[apps]={app_id}&limit=100")
        for t in app_testers:
            em = str((t.get("attributes") or {}).get("email") or "").strip().lower()
            if em:
                known_tester_id_by_email[em] = t["id"]

        # Sync testers & attach target build on every internal group
        for g in internal_groups:
            gid = g["id"]
            g_attrs = g.get("attributes") or {}
            g_name = g_attrs.get("name")
            cur_testers, _ = client.paginate(f"/v1/betaGroups/{gid}/betaTesters?limit=100")
            cur_emails_low = {
                str((t.get("attributes") or {}).get("email") or "").strip().lower()
                for t in cur_testers
            }
            for t in cur_testers:
                em = str((t.get("attributes") or {}).get("email") or "").strip().lower()
                if em:
                    known_tester_id_by_email.setdefault(em, t["id"])

            for email_low, (email_orig, fname, lname) in desired_testers.items():
                if email_low in cur_emails_low:
                    log(f"[ASC] Confirmed betaTester {mask_email(email_orig)} already in internal group '{g_name}' ({gid})")
                    continue
                attached_ok = False
                existing_tid = known_tester_id_by_email.get(email_low)
                if existing_tid:
                    r_code, _ = client.request(
                        "POST",
                        f"/v1/betaGroups/{gid}/relationships/betaTesters",
                        {"data": [{"type": "betaTesters", "id": existing_tid}]},
                        allow_statuses={400, 403, 409, 422},
                        quiet_errors=True,
                    )
                    if 200 <= r_code < 300:
                        log(f"[ASC] Linked app betaTester {mask_email(email_orig)} -> group '{g_name}' ({gid}) [HTTP {r_code}]")
                        attached_ok = True

                if not attached_ok:
                    c_code, c_resp = client.request(
                        "POST",
                        "/v1/betaTesters",
                        {
                            "data": {
                                "type": "betaTesters",
                                "attributes": {
                                    "email": email_orig,
                                    "firstName": fname or "Tester",
                                    "lastName": lname or "Internal",
                                },
                                "relationships": {
                                    "betaGroups": {"data": [{"type": "betaGroups", "id": gid}]},
                                },
                            }
                        },
                        allow_statuses={400, 403, 409, 422},
                        quiet_errors=True,
                    )
                    if 200 <= c_code < 300:
                        new_tid = ((c_resp.get("data") or {}).get("id") or "")
                        if new_tid:
                            known_tester_id_by_email[email_low] = new_tid
                        log(f"[ASC] Created & linked betaTester {mask_email(email_orig)} -> group '{g_name}' ({gid}) [HTTP {c_code}]")
                    else:
                        err_detail = "; ".join(
                            str(e.get("detail") or e.get("title") or "")
                            for e in (c_resp.get("errors") or [])
                        )
                        log(
                            f"[ASC Info] POST /v1/betaTesters for {mask_email(email_orig)} on group '{g_name}' "
                            f"({gid}) returned HTTP {c_code}: {err_detail}"
                        )

            # Explicitly call POST /v1/betaGroups/{gid}/relationships/builds
            b_code, b_err = client.request(
                "POST",
                f"/v1/betaGroups/{gid}/relationships/builds",
                {"data": [{"type": "builds", "id": target_id}]},
                allow_statuses={400, 403, 409, 422},
                quiet_errors=True,
            )
            if (200 <= b_code < 300) or b_code == 409:
                log(f"[ASC] Attached Build {target_ver} ({target_id}) -> internal group '{g_name}' ({gid}) [HTTP {b_code}]")
            elif b_code == 422 and g_attrs.get("hasAccessToAllBuilds") is True and target_id in build_ids_by_gid.get(gid, set()):
                log(
                    f"[ASC] Confirmed Build {target_ver} ({target_id}) is auto-attached to '{g_name}' ({gid}) "
                    f"via hasAccessToAllBuilds=True (manual POST returned expected HTTP 422)"
                )
            else:
                rev_code, _ = client.request(
                    "POST",
                    f"/v1/builds/{target_id}/relationships/betaGroups",
                    {"data": [{"type": "betaGroups", "id": gid}]},
                    allow_statuses={400, 403, 409, 422},
                    quiet_errors=True,
                )
                log(
                    f"[ASC] Fallback POST /v1/builds/{target_id}/relationships/betaGroups for '{g_name}' ({gid}) "
                    f"returned HTTP {rev_code} (primary HTTP {b_code}: {b_err})"
                )

        # If reference build (Build 550) had individualTesters, sync them to target build as well
        ref_indiv_ids = (ref_diag or {}).get("individualTesterIds") or []
        if ref_indiv_ids:
            it_code, _ = client.request(
                "POST",
                f"/v1/builds/{target_id}/relationships/individualTesters",
                {"data": [{"type": "betaTesters", "id": tid} for tid in ref_indiv_ids]},
                allow_statuses={400, 403, 409, 422},
                quiet_errors=True,
            )
            log(f"[ASC] Synced {len(ref_indiv_ids)} reference individualTesters onto Build {target_ver} [HTTP {it_code}]")

        log(f"=== [Step 4/4] Hard-Gate Read-Back Verification (Asserting IN_BETA_TESTING & Top Active Train on Build {target_ver}) ===")
        verify_deadline = time.time() + 90
        after_diag: dict[str, Any] | None = None
        trains_after: list[dict[str, Any]] = []
        qualified_internal_groups: list[dict[str, Any]] = []

        while True:
            groups_after, testers_after, builds_after = fetch_all_groups_and_maps(client, app_id)
            trains_after = inspect_prerelease_trains(client, app_id)
            after_diag = inspect_build(client, target_id, groups_after, testers_after, builds_after)
            if after_diag is None:
                raise RuntimeError(f"Read-back failed: Build {target_ver} ({target_id}) returned 404")

            internal_state = (after_diag.get("buildBetaDetail") or {}).get("internalBuildState")
            p_state = after_diag.get("processingState")
            non_exempt = after_diag.get("usesNonExemptEncryption")
            is_expired = after_diag.get("expired")
            target_mv = str(after_diag.get("marketingVersion") or "")

            qualified_internal_groups = [
                g
                for g in (after_diag.get("betaGroups") or [])
                if g.get("isInternalGroup") is True and int(g.get("testerCount") or 0) >= 1
            ]

            shadowing_active = [
                tr["marketingVersion"]
                for tr in trains_after
                if target_mv
                and semver_tuple(tr["marketingVersion"]) > semver_tuple(target_mv)
                and any(
                    str(b.get("version") or "").isdigit() and int(b["version"]) < int(target_ver)
                    for b in (tr.get("activeNonExpiredBuilds") or [])
                )
            ]

            log(
                f"[ASC Verify Poll] Build {target_ver} (v{target_mv}, {target_id}): processingState={p_state}, "
                f"usesNonExemptEncryption={non_exempt}, expired={is_expired}, "
                f"internalBuildState={internal_state}, qualifiedInternalGroups={len(qualified_internal_groups)}, "
                f"shadowingLegacyTrains={shadowing_active}"
            )

            if (
                p_state == "VALID"
                and non_exempt is False
                and is_expired is False
                and internal_state == "IN_BETA_TESTING"
                and len(qualified_internal_groups) >= 1
                and not shadowing_active
            ):
                break

            if time.time() >= verify_deadline:
                raise RuntimeError(
                    f"HARD GATE FAILED for Build {target_ver} ({target_id}): "
                    f"processingState={p_state!r}, usesNonExemptEncryption={non_exempt!r}, "
                    f"expired={is_expired!r}, internalBuildState={internal_state!r}, "
                    f"qualifiedInternalGroups={qualified_internal_groups}, shadowing={shadowing_active}"
                )
            time.sleep(5)

        clean_after = {k: v for k, v in after_diag.items() if not k.startswith("_")}
        clean_after["activePreReleaseTrainsAfter"] = [
            tr for tr in trains_after if tr.get("activeNonExpiredBuildsCount", 0) > 0
        ]
        log("=== [TestFlight Internal Distribution VERIFIED PASS] ===")
        log(json.dumps(clean_after, indent=2, ensure_ascii=False))

        if args.output_json:
            out_payload = {
                "before": diag_report,
                "after": clean_after,
                "qualifiedInternalGroupsCount": len(qualified_internal_groups),
            }
            pathlib.Path(args.output_json).write_text(
                sanitize_log_text(json.dumps(out_payload, indent=2, ensure_ascii=False)) + "\n",
                encoding="utf-8",
            )

        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            grp_desc = ", ".join(
                f"`{g['name']}` ({g['testerCount']} testers, autoAllBuilds=`{g['hasAccessToAllBuilds']}`)"
                for g in qualified_internal_groups
            )
            with open(summary_path, "a", encoding="utf-8") as sf:
                sf.write(
                    f"- **testflight-distribute**: Build `{target_ver}` (`{target_id}`, "
                    f"v`{clean_after.get('marketingVersion') or '1.0.1'}`) verified **`VALID`** + "
                    f"**`IN_BETA_TESTING`** (`usesNonExemptEncryption=false`, top active train, internal groups: {grp_desc})\n"
                )

        return 0
    finally:
        if should_cleanup_p8 and os.path.exists(p8_path):
            try:
                os.unlink(p8_path)
            except OSError:
                pass


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Diagnose and distribute an ASC VALID build to TestFlight internal testers.")
    p.add_argument("--app-id", default=os.environ.get("ASC_APP_ID") or DEFAULT_APP_ID)
    p.add_argument("--key-id", default="")
    p.add_argument("--issuer-id", default="")
    p.add_argument("--p8-path", default="")
    p.add_argument("--build-id", default="")
    p.add_argument("--build-number", default="")
    p.add_argument("--reference-build-id", default=DEFAULT_REF_BUILD_ID)
    p.add_argument("--src-root", default="")
    p.add_argument("--whats-new-zh", default="")
    p.add_argument("--whats-new-en", default="")
    p.add_argument("--output-json", default="")
    return p


if __name__ == "__main__":
    sys.exit(run_distribution(build_arg_parser().parse_args()))
