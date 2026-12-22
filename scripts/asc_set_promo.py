"""Set promotionalText on the app's iOS App Store versions for chosen locales.

Promotional text can be changed on a READY_FOR_SALE (live) version without
App Review. This script only PATCHes promotionalText; it never submits.
"""
import base64, json, os, subprocess, sys, time, urllib.error, urllib.request

LIVE_OR_EDITABLE = {
    "READY_FOR_SALE", "PREPARE_FOR_SUBMISSION", "DEVELOPER_REJECTED",
    "REJECTED", "METADATA_REJECTED", "INVALID_BINARY",
}

cfg = json.load(open(sys.argv[1], encoding="utf-8"))
app_id = cfg["app_id"]
locales = set(cfg["locales"])
text = cfg["promotional_text"]
if len(text) > 170:
    sys.exit(f"promotional_text is {len(text)} characters; Apple allows 170")

key_id = os.environ["ASC_KEY_ID"]
issuer_id = os.environ["ASC_ISSUER_ID"]
p8_path = os.environ["ASC_PRIVATE_KEY_PATH"]


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_to_raw_ecdsa(der: bytes) -> bytes:
    idx = 2
    if der[1] & 0x80:
        idx = 2 + (der[1] & 0x7F)
    r_len = der[idx + 1]
    r = der[idx + 2: idx + 2 + r_len].lstrip(b"\x00").rjust(32, b"\x00")
    idx = idx + 2 + r_len
    s_len = der[idx + 1]
    s = der[idx + 2: idx + 2 + s_len].lstrip(b"\x00").rjust(32, b"\x00")
    return r + s


def make_jwt() -> str:
    now = int(time.time())
    hdr = b64u(json.dumps({"alg": "ES256", "kid": key_id, "typ": "JWT"}, separators=(",", ":")).encode())
    pay = b64u(json.dumps({"iss": issuer_id, "iat": now - 15, "exp": now + 900, "aud": "appstoreconnect-v1"}, separators=(",", ":")).encode())
    sig_in = f"{hdr}.{pay}".encode("ascii")
    der = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", p8_path], input=sig_in)
    return f"{hdr}.{pay}.{b64u(der_to_raw_ecdsa(der))}"


def asc(method: str, path: str, body=None):
    url = path if path.startswith("http") else f"https://api.appstoreconnect.apple.com{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {make_jwt()}")
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path} failed: HTTP {e.code} {e.read().decode('utf-8', 'replace')[:800]}")


versions = asc("GET", f"/v1/apps/{app_id}/appStoreVersions?filter[platform]=IOS&limit=20").get("data") or []
targets = [v for v in versions if (v.get("attributes") or {}).get("appStoreState") in LIVE_OR_EDITABLE]
if not any((v.get("attributes") or {}).get("appStoreState") == "READY_FOR_SALE" for v in targets):
    sys.exit("No READY_FOR_SALE iOS version found; nothing live to update")

failures = 0
for v in targets:
    attrs = v.get("attributes") or {}
    label = f"{attrs.get('versionString')} ({attrs.get('appStoreState')})"
    locs = asc("GET", f"/v1/appStoreVersions/{v['id']}/appStoreVersionLocalizations?limit=50").get("data") or []
    for loc in locs:
        code = (loc.get("attributes") or {}).get("locale")
        if code not in locales:
            continue
        asc("PATCH", f"/v1/appStoreVersionLocalizations/{loc['id']}", {
            "data": {"type": "appStoreVersionLocalizations", "id": loc["id"],
                     "attributes": {"promotionalText": text}}
        })
        now = (asc("GET", f"/v1/appStoreVersionLocalizations/{loc['id']}").get("data") or {}).get("attributes") or {}
        ok = now.get("promotionalText") == text
        failures += 0 if ok else 1
        print(f"[promo] {label} {code}: {'set' if ok else 'MISMATCH after PATCH'}")

if failures:
    sys.exit(f"{failures} locale(s) did not read back the new text")
print("[promo] done; nothing was submitted for review")
