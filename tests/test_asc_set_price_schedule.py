"""Unit tests for App Store Connect price schedule automation and CI guard."""
from __future__ import annotations

import contextlib
import datetime
from decimal import Decimal
import io
import json
import pathlib
import sys
import tempfile
import unittest
import urllib.parse

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import asc_set_price_schedule as mod  # noqa: E402


class FakeAscServer:
    """In-memory fake of App Store Connect REST API v1 pricing endpoints."""

    def __init__(
        self,
        price_points_pages: list[list[dict]],
        readback_manual_prices: list[dict] | None = None,
        readback_included: list[dict] | None = None,
        readback_base_territory: str = "USA",
        schedule_id: str = "6841386928",
    ) -> None:
        self.price_points_pages = price_points_pages
        self.readback_manual_prices = readback_manual_prices
        self.readback_included = readback_included
        self.readback_base_territory = readback_base_territory
        self.schedule_id = schedule_id
        self.calls: list[tuple[str, str, dict | None]] = []
        self.posted_payload: dict | None = None

    def __call__(self, method: str, path: str, body: dict | None = None) -> dict:
        self.calls.append((method, path, body))
        parsed = urllib.parse.urlparse(path)
        route = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if method == "GET" and route == "/v1/apps/6841386928/appPricePoints":
            page = int(qs.get("page", ["0"])[0])
            data = self.price_points_pages[page]
            links = {}
            if page + 1 < len(self.price_points_pages):
                links["next"] = (
                    f"{mod.ASC_BASE_URL}/v1/apps/6841386928/appPricePoints"
                    f"?filter[territory]=USA&limit=200&page={page + 1}"
                )
            return {"data": data, "links": links}

        if method == "POST" and route == "/v1/appPriceSchedules":
            self.posted_payload = body
            return {
                "data": {
                    "type": "appPriceSchedules",
                    "id": self.schedule_id,
                    "attributes": {},
                }
            }

        if method == "GET" and route == f"/v1/appPriceSchedules/{self.schedule_id}/baseTerritory":
            return {"data": {"type": "territories", "id": self.readback_base_territory}}

        if method == "GET" and route == f"/v1/appPriceSchedules/{self.schedule_id}/manualPrices":
            if self.readback_manual_prices is not None:
                return {
                    "data": self.readback_manual_prices,
                    "included": self.readback_included or [],
                    "links": {},
                }
            assert self.posted_payload is not None
            data = []
            included = []
            points_lookup = {
                pt["id"]: pt
                for page in self.price_points_pages
                for pt in page
            }
            for idx, inc in enumerate(self.posted_payload["included"]):
                pt_id = inc["relationships"]["appPricePoint"]["data"]["id"]
                data.append(
                    {
                        "type": "appPrices",
                        "id": f"manual-{idx}",
                        "attributes": dict(inc["attributes"]),
                        "relationships": {
                            "appPricePoint": {"data": {"type": "appPricePoints", "id": pt_id}},
                            "territory": {"data": {"type": "territories", "id": self.readback_base_territory}},
                        },
                    }
                )
                included.append(points_lookup[pt_id])
            return {"data": data, "included": included, "links": {}}

        raise AssertionError(f"Unexpected ASC call: {method} {path}")


class TestPriceScheduleScript(unittest.TestCase):
    def test_repo_target_config_matches_spec(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        self.assertEqual(cfg["app_id"], "6841386928")
        self.assertEqual(cfg["base_territory"], "USA")
        self.assertEqual(
            cfg["manual_prices"],
            [
                {"price": Decimal("2.99"), "start_date": None, "end_date": "2027-01-05"},
                {"price": Decimal("6.99"), "start_date": "2027-01-05", "end_date": None},
            ],
        )

    def test_config_validation_rejects_bad_inputs(self) -> None:
        bad_configs = [
            {"app_id": "abc", "base_territory": "USA", "manual_prices": [{"price": "2.99", "start_date": None, "end_date": None}]},
            {"app_id": "6841386928", "base_territory": "US", "manual_prices": [{"price": "2.99", "start_date": None, "end_date": None}]},
            {"app_id": "6841386928", "base_territory": "USA", "manual_prices": []},
            {"app_id": "6841386928", "base_territory": "USA", "manual_prices": [{"price": "-1.00", "start_date": None, "end_date": None}]},
            {"app_id": "6841386928", "base_territory": "USA", "manual_prices": [{"price": "2.99", "start_date": "2027-01-05", "end_date": "2027-01-05"}]},
            {"app_id": "6841386928", "base_territory": "USA", "manual_prices": [{"price": "2.99", "start_date": "2027/01/05", "end_date": None}]},
        ]
        for bad in bad_configs:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                json.dump(bad, tf)
                tmp_path = tf.name
            try:
                with self.assertRaises(ValueError):
                    mod.load_and_validate_config(tmp_path)
            finally:
                pathlib.Path(tmp_path).unlink(missing_ok=True)

    def test_end_to_end_pagination_post_and_readback_pass(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        server = FakeAscServer(
            price_points_pages=[
                [
                    {"type": "appPricePoints", "id": "pp-099", "attributes": {"customerPrice": "0.99"}},
                    {"type": "appPricePoints", "id": "pp-299", "attributes": {"customerPrice": "2.990"}},
                ],
                [
                    {"type": "appPricePoints", "id": "pp-499", "attributes": {"customerPrice": "4.99"}},
                    {"type": "appPricePoints", "id": "pp-699", "attributes": {"customerPrice": "6.99"}},
                ],
            ]
        )

        observed = mod.apply_price_schedule(cfg, server)
        self.assertEqual(len(observed), 2)

        posted = server.posted_payload
        assert posted is not None
        self.assertEqual(posted["data"]["type"], "appPriceSchedules")
        self.assertEqual(posted["data"]["relationships"]["app"]["data"], {"type": "apps", "id": "6841386928"})
        self.assertEqual(posted["data"]["relationships"]["baseTerritory"]["data"], {"type": "territories", "id": "USA"})
        self.assertEqual(
            posted["data"]["relationships"]["manualPrices"]["data"],
            [
                {"type": "appPrices", "id": "${price-0}"},
                {"type": "appPrices", "id": "${price-1}"},
            ],
        )
        self.assertEqual(
            posted["included"],
            [
                {
                    "type": "appPrices",
                    "id": "${price-0}",
                    "attributes": {"startDate": None, "endDate": "2027-01-05"},
                    "relationships": {"appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-299"}}},
                },
                {
                    "type": "appPrices",
                    "id": "${price-1}",
                    "attributes": {"startDate": "2027-01-05", "endDate": None},
                    "relationships": {"appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-699"}}},
                },
            ],
        )

        for _, path, _ in server.calls:
            self.assertNotIn("promotionalText", path)
            self.assertNotIn("reviewSubmissions", path)
            self.assertNotIn("appStoreVersionLocalizations", path)

        summary = mod.format_summary_table("6841386928", "USA", observed)
        self.assertIn("$2.99", summary)
        self.assertIn("$6.99", summary)
        self.assertIn("2027-01-05", summary)
        self.assertNotIn("BEGIN PRIVATE KEY", summary)

    def test_missing_price_point_fails(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        server = FakeAscServer(
            price_points_pages=[
                [{"type": "appPricePoints", "id": "pp-699", "attributes": {"customerPrice": "6.99"}}]
            ]
        )
        with self.assertRaisesRegex(RuntimeError, r"\$2\.99"):
            mod.apply_price_schedule(cfg, server)

    def test_readback_mismatch_fails_hard(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        server = FakeAscServer(
            price_points_pages=[
                [
                    {"type": "appPricePoints", "id": "pp-299", "attributes": {"customerPrice": "2.99"}},
                    {"type": "appPricePoints", "id": "pp-699", "attributes": {"customerPrice": "6.99"}},
                ]
            ],
            readback_manual_prices=[
                {
                    "type": "appPrices",
                    "id": "manual-only-699",
                    "attributes": {"startDate": None, "endDate": None},
                    "relationships": {
                        "appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-699"}},
                        "territory": {"data": {"type": "territories", "id": "USA"}},
                    },
                }
            ],
            readback_included=[
                {"type": "appPricePoints", "id": "pp-699", "attributes": {"customerPrice": "6.99"}}
            ],
        )
        with self.assertRaisesRegex(RuntimeError, r"Read-back assertion failed"):
            mod.apply_price_schedule(cfg, server)

    def test_readback_wrong_base_territory_fails(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        server = FakeAscServer(
            price_points_pages=[
                [
                    {"type": "appPricePoints", "id": "pp-299", "attributes": {"customerPrice": "2.99"}},
                    {"type": "appPricePoints", "id": "pp-699", "attributes": {"customerPrice": "6.99"}},
                ]
            ],
            readback_base_territory="CHN",
        )
        with self.assertRaisesRegex(RuntimeError, r"baseTerritory mismatch"):
            mod.apply_price_schedule(cfg, server)

    def test_has_active_promo_boundary_dates(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        self.assertTrue(mod.has_active_promo(cfg, today=datetime.date(2026, 12, 29)))
        self.assertTrue(mod.has_active_promo(cfg, today=datetime.date(2027, 1, 4)))
        self.assertFalse(mod.has_active_promo(cfg, today=datetime.date(2027, 1, 5)))
        self.assertFalse(mod.has_active_promo(cfg, today=datetime.date(2027, 1, 6)))

    def test_cli_check_active_promo_mode(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mod.main(["--check-active-promo", str(REPO_ROOT / "price-schedule-target.json")])
        self.assertEqual(rc, 0)
        self.assertIn("Active/upcoming promo detected", buf.getvalue())

    def test_workflows_yaml_and_contracts(self) -> None:
        price_wf_path = REPO_ROOT / ".github/workflows/asc-price-schedule.yml"
        price_wf = yaml.safe_load(price_wf_path.read_text(encoding="utf-8"))
        on_block = price_wf.get("on", price_wf.get(True))
        self.assertIn("push", on_block)
        self.assertIn("workflow_dispatch", on_block)
        self.assertEqual(on_block["push"]["branches"], ["main"])
        self.assertEqual(
            set(on_block["push"]["paths"]),
            {
                "price-schedule-target.json",
                "scripts/asc_set_price_schedule.py",
                ".github/workflows/asc-price-schedule.yml",
            },
        )
        job = price_wf["jobs"]["set-price-schedule"]
        self.assertEqual(job["runs-on"], "ubuntu-24.04")

        tf_wf_path = REPO_ROOT / ".github/workflows/ios-testflight.yml"
        tf_text = tf_wf_path.read_text(encoding="utf-8")
        tf_wf = yaml.safe_load(tf_text)
        self.assertNotIn("asc app-setup pricing set --app 6841386928 --price 6.99", tf_text)
        tf_on = tf_wf.get("on", tf_wf.get(True))
        self.assertFalse(tf_on["workflow_dispatch"]["inputs"]["sync_pricing"]["default"])
        for token in (
            "/betaGroups",
            "relationships/builds",
            "hasAccessToAllBuilds",
            "betaBuildLocalizations",
            "usesNonExemptEncryption",
            "IN_BETA_TESTING",
        ):
            self.assertIn(token, tf_text)

    def test_make_jwt_es256_structure_and_signature_length(self) -> None:
        import base64
        import subprocess

        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = pathlib.Path(tmpdir) / "ephemeral_test.p8"
            subprocess.check_call(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            token = mod.make_jwt("TESTKEYID1", "test-issuer-uuid", str(key_path), now=1767000000)
            parts = token.split(".")
            self.assertEqual(len(parts), 3)

            def decode_seg(seg: str) -> bytes:
                pad = "=" * ((4 - len(seg) % 4) % 4)
                return base64.urlsafe_b64decode(seg + pad)

            hdr = json.loads(decode_seg(parts[0]).decode("utf-8"))
            pay = json.loads(decode_seg(parts[1]).decode("utf-8"))
            sig = decode_seg(parts[2])
            self.assertEqual(hdr, {"alg": "ES256", "kid": "TESTKEYID1", "typ": "JWT"})
            self.assertEqual(
                pay,
                {
                    "iss": "test-issuer-uuid",
                    "iat": 1767000000 - 15,
                    "exp": 1767000000 + 900,
                    "aud": "appstoreconnect-v1",
                },
            )
            self.assertEqual(len(sig), 64)


if __name__ == "__main__":
    unittest.main()
