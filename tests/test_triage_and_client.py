"""Unit tests for multi-authority triage precedence, path containment, REST client, and CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.request
from unittest.mock import patch

from vciy import (
    TriageRoute,
    VCIYAPIError,
    VCIYClient,
    receipt_url,
    route_precedence,
    safe_contained_join,
)
from vciy.cli import main as cli_main


class TriageAndContainmentTests(unittest.TestCase):
    def test_null_nvd_never_coalesces_to_zero(self) -> None:
        p0 = route_precedence(cve_id="cve-2026-76519", kev_listed=True, nvd_score=None, cna_v31=None)
        self.assertEqual(p0.route, TriageRoute.P0_IMMEDIATE)
        self.assertEqual(p0.receipt_url, "https://vciy.com/cve/CVE-2026-76519")

        p1 = route_precedence(cve_id="CVE-2026-20079", kev_listed=False, nvd_score=None, cna_v31=10.0)
        self.assertEqual(p1.route, TriageRoute.P1_CRITICAL)

        p2 = route_precedence(cve_id="CVE-2023-22894", kev_listed=False, nvd_score=4.9, cna_v31=7.2)
        self.assertEqual(p2.route, TriageRoute.P2_HIGH)

        unscored = route_precedence(cve_id="CVE-2026-99999", kev_listed=False)
        self.assertEqual(unscored.route, TriageRoute.UNSCORED_TRIAGE)
        self.assertEqual(receipt_url("cve-2024-3094"), "https://vciy.com/cve/CVE-2024-3094")

    def test_safe_contained_join_rejects_reflexive_and_traversal(self) -> None:
        base = "/srv/uploads/url"
        with self.assertRaises(ValueError):
            safe_contained_join(base, ".")
        with self.assertRaises(ValueError):
            safe_contained_join(base, "nested/..")
        with self.assertRaises(ValueError):
            safe_contained_join(base, "../etc/passwd")
        with self.assertRaises(ValueError):
            safe_contained_join(base, "/etc/passwd")
        self.assertEqual(safe_contained_join(base, "item.txt"), Path("/srv/uploads/url/item.txt"))


class ClientAndCLITests(unittest.TestCase):
    def test_get_cve_and_check_version_transport(self) -> None:
        captured: list[urllib.request.Request] = []

        def fake_transport(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
            captured.append(req)
            url = req.full_url
            if url.endswith("/api/v1/cve/CVE-2024-23113"):
                body = {
                    "cve": "CVE-2024-23113",
                    "url": "https://vciy.com/cve/CVE-2024-23113",
                    "title": "Fortinet FortiOS Format String Vulnerability",
                    "assigner": "fortinet",
                    "kev": {"listed": True, "date_added": "2024-02-09", "due_date": "2024-02-16"},
                    "epss": {"score": 0.9412, "percentile": 0.9981},
                    "cvss": {
                        "cna": {"score": "9.8", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                        "nvd": {"score": "9.8"},
                    },
                    "cwe": {"cna": "CWE-134"},
                    "affected": {"product": "Fortinet FortiOS", "ranges": [">= 7.2.0 < 7.2.7"]},
                    "fixed": "7.2.7",
                    "receipts": {"kev_listed": "https://app.vciy.com/app/receipt?e=CVE-2024-23113&f=kev_listed&p=i"},
                }
                return 200, json.dumps(body).encode("utf-8")
            if "/api/v1/cve/CVE-2024-23113/check?" in url:
                body = {
                    "cve": "CVE-2024-23113",
                    "version": "7.2.4",
                    "product": "Fortinet FortiOS",
                    "verdict": "affected",
                    "sentence": "7.2.4 falls inside >= 7.2.0 < 7.2.7.",
                    "matched_range": ">= 7.2.0 < 7.2.7",
                    "fixed_in": "7.2.7",
                    "url": "https://app.vciy.com/cve/CVE-2024-23113/check?v=7.2.4",
                }
                return 200, json.dumps(body).encode("utf-8")
            return 401, json.dumps({"error": "no_key", "message": "API key required"}).encode("utf-8")

        client = VCIYClient(api_key="vciy_test_token", transport=fake_transport)
        rec = client.get_cve("cve-2024-23113")
        self.assertEqual(rec.cve, "CVE-2024-23113")
        self.assertTrue(rec.kev is not None and rec.kev.listed)
        self.assertEqual(rec.cna_cvss.score if rec.cna_cvss else None, "9.8")
        self.assertEqual(captured[0].get_header("Authorization"), "Bearer vciy_test_token")

        chk = client.check_version("CVE-2024-23113", "7.2.4", product="Fortinet FortiOS")
        self.assertTrue(chk.is_affected)
        self.assertFalse(chk.is_clear)
        self.assertEqual(chk.fixed_in, "7.2.7")

        with self.assertRaises(VCIYAPIError) as ctx:
            client.get_cve("CVE-2099-0001")
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.code, "no_key")

    def test_cli_verify_vex_and_route(self) -> None:
        doc = {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "author": "SecOps <secops@acme.example>",
            "timestamp": "2026-12-19T00:00:00Z",
            "version": 1,
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2024-6387"},
                    "products": [{"@id": "pkg:deb/debian/openssh-server@9.2p1"}],
                    "status": "not_affected",
                    "justification": "inline_mitigations_already_exist",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            vex_path = Path(tmpdir) / "stmt.openvex.json"
            vex_path.write_text(json.dumps(doc), encoding="utf-8")
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main(["verify-vex", str(vex_path)])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["valid"])
            self.assertTrue(out["receipt_digest"].startswith("sha256:"))

            buf_rt = io.StringIO()
            with patch("sys.stdout", buf_rt):
                rc_rt = cli_main(["route", "--cve", "CVE-2026-20079", "--cna-v31", "10.0"])
            self.assertEqual(rc_rt, 0)
            self.assertEqual(json.loads(buf_rt.getvalue())["route"], "P1_CRITICAL")


if __name__ == "__main__":
    unittest.main()
