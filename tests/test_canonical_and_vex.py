"""Unit tests for RFC 8785 canonical JSON, SHA-256 digests, and OpenVEX/CycloneDX validation."""

from __future__ import annotations

import hashlib
import json
import math
import unittest

from vciy import canonical_json, canonical_sha256, validate_vex


class CanonicalJSONTests(unittest.TestCase):
    def test_key_sorting_and_compact_utf8(self) -> None:
        payload = {
            "z": 1,
            "a": [True, False, None, "hello"],
            "nested": {"b": 2.0, "a": -0.0},
        }
        expected = '{"a":[true,false,null,"hello"],"nested":{"a":0,"b":2},"z":1}'
        self.assertEqual(canonical_json(payload), expected)
        expected_sha = hashlib.sha256(expected.encode("utf-8")).hexdigest()
        self.assertEqual(canonical_sha256(payload), expected_sha)
        self.assertEqual(canonical_sha256(payload, prefix=True), f"sha256:{expected_sha}")

    def test_rfc8785_numbers_and_rejects_non_finite(self) -> None:
        self.assertEqual(canonical_json(0.0), "0")
        self.assertEqual(canonical_json(-0.0), "0")
        self.assertEqual(canonical_json(100.0), "100")
        self.assertEqual(canonical_json(0.87), "0.87")
        self.assertEqual(canonical_json(1e-6), "0.000001")
        self.assertEqual(canonical_json(1e-7), "1e-7")
        with self.assertRaises(ValueError):
            canonical_json(math.nan)
        with self.assertRaises(ValueError):
            canonical_json(math.inf)

    def test_utf16_surrogate_key_ordering(self) -> None:
        # RFC 8785 Section 3.2.3: U+E000 (0xE000 in UTF-16) sorts AFTER U+1F600 (0xD83D 0xDE00 in UTF-16)
        obj = {"\ue000": "bmp_high", "\U0001f600": "astral"}
        rendered = canonical_json(obj)
        self.assertTrue(rendered.index("astral") < rendered.index("bmp_high"))


class VEXValidationTests(unittest.TestCase):
    def test_valid_openvex_not_affected(self) -> None:
        doc = {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://vciy.com/vex/test-1",
            "author": "Platform Security <secops@acme.example>",
            "timestamp": "2026-12-19T00:00:00Z",
            "version": 1,
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2024-6387"},
                    "products": [{"@id": "pkg:deb/debian/openssh-server@9.2p1-2+deb12u3"}],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_present",
                }
            ],
        }
        report = validate_vex(doc)
        self.assertTrue(report.valid, report.errors)
        self.assertEqual(report.format, "openvex-0.2.0")
        self.assertEqual(report.cves, ("CVE-2024-6387",))
        self.assertEqual(report.author, "Platform Security <secops@acme.example>")

        # Verify expected_sha256 check passes on match and fails on mismatch
        matched = validate_vex(json.dumps(doc, indent=4), expected_sha256=report.receipt_digest)
        self.assertTrue(matched.valid)
        bad = validate_vex(doc, expected_sha256="0" * 64)
        self.assertFalse(bad.valid)

    def test_invalid_openvex_missing_justification_and_author(self) -> None:
        doc = {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "timestamp": "2026-12-19T00:00:00Z",
            "version": 1,
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2025-3248"},
                    "products": [{"@id": "pkg:pypi/langflow@1.2.0"}],
                    "status": "not_affected",
                }
            ],
        }
        report = validate_vex(doc)
        self.assertFalse(report.valid)
        self.assertGreaterEqual(len(report.errors), 2)

    def test_valid_and_invalid_cyclonedx_vex(self) -> None:
        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {"authors": [{"name": "AppSec Team", "email": "appsec@acme.example"}]},
            "vulnerabilities": [
                {
                    "id": "CVE-2024-3094",
                    "analysis": {
                        "state": "not_affected",
                        "justification": "code_not_present",
                    },
                }
            ],
        }
        ok = validate_vex(cdx)
        self.assertTrue(ok.valid, ok.errors)
        self.assertEqual(ok.format, "cyclonedx-1.5")

        bad_cdx = dict(cdx)
        bad_cdx["metadata"] = {}
        bad = validate_vex(bad_cdx)
        self.assertFalse(bad.valid)


if __name__ == "__main__":
    unittest.main()
