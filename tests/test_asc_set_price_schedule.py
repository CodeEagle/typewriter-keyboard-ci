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
import urllib.error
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
        readback_sequence: list[tuple[list[dict], list[dict]]] | None = None,
        readback_base_territory: str = "USA",
        schedule_id: str = "6841386928",
    ) -> None:
        self.price_points_pages = price_points_pages
        self.readback_manual_prices = readback_manual_prices
        self.readback_included = readback_included
        self.readback_sequence = list(readback_sequence) if readback_sequence is not None else None
        self.readback_base_territory = readback_base_territory
        self.schedule_id = schedule_id
        self.calls: list[tuple[str, str, dict | None]] = []
        self.posted_payload: dict | None = None
        self.manual_readback_calls = 0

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
            self.manual_readback_calls += 1
            if self.readback_sequence is not None:
                idx = min(self.manual_readback_calls - 1, len(self.readback_sequence) - 1)
                seq_data, seq_inc = self.readback_sequence[idx]
                return {"data": seq_data, "included": seq_inc, "links": {}}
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


class FakeHttpResponse:
    """Context-manager mock for urllib.request.urlopen responses."""

    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "FakeHttpResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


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

        observed = mod.apply_price_schedule(
            cfg,
            server,
            today=datetime.date(2026, 12, 29),
            sleep_fn=lambda _: None,
        )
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
            mod.apply_price_schedule(
                cfg,
                server,
                today=datetime.date(2026, 12, 29),
                sleep_fn=lambda _: None,
            )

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
        sleeps: list[float] = []
        with self.assertRaisesRegex(RuntimeError, r"count mismatch"):
            mod.apply_price_schedule(
                cfg,
                server,
                today=datetime.date(2026, 12, 29),
                sleep_fn=sleeps.append,
            )
        self.assertEqual(sleeps, [2.0, 2.0, 2.0])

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
            mod.apply_price_schedule(
                cfg,
                server,
                today=datetime.date(2026, 12, 29),
                sleep_fn=lambda _: None,
            )

    def test_has_active_promo_boundary_dates_and_utc_minus_12_guard(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        self.assertTrue(mod.has_active_promo(cfg, today=datetime.date(2026, 12, 29)))
        self.assertTrue(mod.has_active_promo(cfg, today=datetime.date(2027, 1, 4)))
        self.assertFalse(mod.has_active_promo(cfg, today=datetime.date(2027, 1, 5)))
        self.assertFalse(mod.has_active_promo(cfg, today=datetime.date(2027, 1, 6)))

        # At 2027-01-05T03:00:00Z, western storefronts (UTC-8 / UTC-12) are still on 2027-01-04.
        self.assertTrue(
            mod.has_active_promo(
                cfg,
                now_utc=datetime.datetime(2027, 1, 5, 3, 0, 0, tzinfo=datetime.timezone.utc),
            )
        )
        # At 2027-01-05T13:00:00Z, even UTC-12 has entered 2027-01-05.
        self.assertFalse(
            mod.has_active_promo(
                cfg,
                now_utc=datetime.datetime(2027, 1, 5, 13, 0, 0, tzinfo=datetime.timezone.utc),
            )
        )

    def test_resolve_effective_manual_prices_and_post_expiry_collapse(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))

        # (a) Active promo day: preserve both ($2.99, None, 2027-01-05) and ($6.99, 2027-01-05, None).
        active_entries = mod.resolve_effective_manual_prices(
            cfg["manual_prices"], today=datetime.date(2026, 12, 29)
        )
        self.assertEqual(
            active_entries,
            [
                {"price": Decimal("2.99"), "start_date": None, "end_date": "2027-01-05"},
                {"price": Decimal("6.99"), "start_date": "2027-01-05", "end_date": None},
            ],
        )

        # (b) Post-expiry day (2027-01-06): drop expired $2.99 and normalize $6.99 start_date -> None.
        expired_entries = mod.resolve_effective_manual_prices(
            cfg["manual_prices"], today=datetime.date(2027, 1, 6)
        )
        self.assertEqual(
            expired_entries,
            [{"price": Decimal("6.99"), "start_date": None, "end_date": None}],
        )

        # End-to-end POST + read-back after expiry sends only immediate $6.99 (no past dates -> no HTTP 409).
        server = FakeAscServer(
            price_points_pages=[
                [
                    {"type": "appPricePoints", "id": "pp-299", "attributes": {"customerPrice": "2.99"}},
                    {"type": "appPricePoints", "id": "pp-699", "attributes": {"customerPrice": "6.99"}},
                ]
            ]
        )
        observed = mod.apply_price_schedule(
            cfg,
            server,
            today=datetime.date(2027, 1, 6),
            sleep_fn=lambda _: None,
        )
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]["customer_price"], Decimal("6.99"))
        self.assertIsNone(observed[0]["start_date"])
        self.assertIsNone(observed[0]["end_date"])
        assert server.posted_payload is not None
        self.assertEqual(
            server.posted_payload["included"],
            [
                {
                    "type": "appPrices",
                    "id": "${price-0}",
                    "attributes": {"startDate": None, "endDate": None},
                    "relationships": {"appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-699"}}},
                }
            ],
        )

        # (c) All intervals expired raises ValueError.
        with self.assertRaisesRegex(ValueError, "expired"):
            mod.resolve_effective_manual_prices(
                [{"price": Decimal("2.99"), "start_date": None, "end_date": "2027-01-05"}],
                today=datetime.date(2027, 1, 6),
            )

    def test_verify_price_schedule_retries_propagation_and_rejects_extra_rows(self) -> None:
        cfg = mod.load_and_validate_config(str(REPO_ROOT / "price-schedule-target.json"))
        stale_data = [
            {
                "type": "appPrices",
                "id": "old-699",
                "attributes": {"startDate": None, "endDate": None},
                "relationships": {
                    "appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-699"}},
                    "territory": {"data": {"type": "territories", "id": "USA"}},
                },
            }
        ]
        fresh_data = [
            {
                "type": "appPrices",
                "id": "m-0",
                "attributes": {"startDate": None, "endDate": "2027-01-05"},
                "relationships": {
                    "appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-299"}},
                    "territory": {"data": {"type": "territories", "id": "USA"}},
                },
            },
            {
                "type": "appPrices",
                "id": "m-1",
                "attributes": {"startDate": "2027-01-05", "endDate": None},
                "relationships": {
                    "appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-699"}},
                    "territory": {"data": {"type": "territories", "id": "USA"}},
                },
            },
        ]
        inc_points = [
            {"type": "appPricePoints", "id": "pp-299", "attributes": {"customerPrice": "2.99"}},
            {"type": "appPricePoints", "id": "pp-699", "attributes": {"customerPrice": "6.99"}},
        ]

        # Propagates on 3rd read-back attempt.
        server = FakeAscServer(
            price_points_pages=[inc_points],
            readback_sequence=[
                (stale_data, inc_points),
                (stale_data, inc_points),
                (fresh_data, inc_points),
            ],
        )
        sleeps: list[float] = []
        observed = mod.apply_price_schedule(
            cfg,
            server,
            today=datetime.date(2026, 12, 29),
            sleep_fn=sleeps.append,
        )
        self.assertEqual(len(observed), 2)
        self.assertEqual(server.manual_readback_calls, 3)
        self.assertEqual(sleeps, [2.0, 2.0])

        # Extra stale segment in base_territory must fail exact count assertion.
        extra_data = fresh_data + [
            {
                "type": "appPrices",
                "id": "extra-499",
                "attributes": {"startDate": "2027-02-01", "endDate": None},
                "relationships": {
                    "appPricePoint": {"data": {"type": "appPricePoints", "id": "pp-499"}},
                    "territory": {"data": {"type": "territories", "id": "USA"}},
                },
            }
        ]
        extra_inc = inc_points + [
            {"type": "appPricePoints", "id": "pp-499", "attributes": {"customerPrice": "4.99"}}
        ]
        server_extra = FakeAscServer(
            price_points_pages=[extra_inc],
            readback_manual_prices=extra_data,
            readback_included=extra_inc,
        )
        with self.assertRaisesRegex(RuntimeError, r"expected 2, got 3"):
            mod.apply_price_schedule(
                cfg,
                server_extra,
                today=datetime.date(2026, 12, 29),
                sleep_fn=lambda _: None,
            )

    def test_make_asc_requester_retries_transient_errors_only(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = pathlib.Path(tmpdir) / "ephemeral_test.p8"
            subprocess.check_call(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            # Transient HTTP 429 -> URLError -> HTTP 503 -> 200 OK.
            attempts = {"n": 0}
            sleeps: list[float] = []

            def flaky_opener(req, timeout=30):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, io.BytesIO(b"rate limit"))
                if attempts["n"] == 2:
                    raise urllib.error.URLError("temporary dns glitch")
                if attempts["n"] == 3:
                    raise urllib.error.HTTPError(req.full_url, 503, "Service Unavailable", {}, io.BytesIO(b"busy"))
                return FakeHttpResponse({"data": {"ok": True}})

            asc = mod.make_asc_requester(
                "TESTKEYID1",
                "test-issuer-uuid",
                str(key_path),
                max_retries=3,
                base_backoff=1.0,
                sleep_fn=sleeps.append,
                opener=flaky_opener,
            )
            res = asc("GET", "/v1/apps/6841386928/appPricePoints", None)
            self.assertEqual(res, {"data": {"ok": True}})
            self.assertEqual(attempts["n"], 4)
            self.assertEqual(sleeps, [1.0, 2.0, 4.0])

            # Non-transient HTTP 409 fails immediately without retry.
            non_retry_sleeps: list[float] = []
            non_retry_attempts = {"n": 0}

            def conflict_opener(req, timeout=30):
                non_retry_attempts["n"] += 1
                raise urllib.error.HTTPError(req.full_url, 409, "Conflict", {}, io.BytesIO(b"INVALID_INTERVAL"))

            asc_conflict = mod.make_asc_requester(
                "TESTKEYID1",
                "test-issuer-uuid",
                str(key_path),
                max_retries=3,
                base_backoff=1.0,
                sleep_fn=non_retry_sleeps.append,
                opener=conflict_opener,
            )
            with self.assertRaisesRegex(RuntimeError, "HTTP 409"):
                asc_conflict("POST", "/v1/appPriceSchedules", {"data": {}})
            self.assertEqual(non_retry_attempts["n"], 1)
            self.assertEqual(non_retry_sleeps, [])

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
        step_runs = [str(s.get("run") or "") for s in job["steps"]]
        unittest_idx = next((i for i, r in enumerate(step_runs) if "unittest discover -s tests" in r), -1)
        apply_idx = next((i for i, r in enumerate(step_runs) if "scripts/asc_set_price_schedule.py" in r), -1)
        self.assertGreaterEqual(unittest_idx, 0)
        self.assertGreater(apply_idx, unittest_idx)

        tf_wf_path = REPO_ROOT / ".github/workflows/ios-testflight.yml"
        tf_text = tf_wf_path.read_text(encoding="utf-8")
        tf_wf = yaml.safe_load(tf_text)
        self.assertNotIn("asc app-setup pricing set --app 6841386928 --price 6.99", tf_text)
        tf_on = tf_wf.get("on", tf_wf.get(True))
        self.assertEqual(tf_on["push"]["paths"], ["testflight-target.json"])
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

        source_ci_path = REPO_ROOT / ".github/workflows/source-ci.yml"
        source_ci_wf = yaml.safe_load(source_ci_path.read_text(encoding="utf-8"))
        source_ci_on = source_ci_wf.get("on", source_ci_wf.get(True))
        paths_ignore = set(source_ci_on["push"]["paths-ignore"])
        for expected_ignored in (
            ".github/workflows/asc-price-schedule.yml",
            "price-schedule-target.json",
            "scripts/asc_set_price_schedule.py",
            "tests/**",
            ".github/workflows/asc-live-promo.yml",
            "promo-target.json",
            "scripts/asc_set_promo.py",
        ):
            self.assertIn(expected_ignored, paths_ignore)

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
