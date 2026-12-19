"""Unit tests for offline VDR v1/v2 hash-chain verification."""

from __future__ import annotations

import copy
import unittest

from vciy import GENESIS_PREV_HASH, compute_vdr_row_hash, verify_vdr_export

REAL_EXPORT_CVE_2021_44228 = {
    "format": "vdr.v1",
    "hash_version": "v1",
    "canonical_form": "canonical-form.v1.md",
    "chain_id": "80860e8a-6439-4227-9887-a065f8f682d6",
    "org_id": "free-aaaaaaaaaaaaaaaaaaaaaaaa",
    "head_version": 1,
    "versions": [
        {
            "prevHash": GENESIS_PREV_HASH,
            "orgId": "free-aaaaaaaaaaaaaaaaaaaaaaaa",
            "chainId": "80860e8a-6439-4227-9887-a065f8f682d6",
            "version": 1,
            "op": "mint",
            "subjectLabel": "CVE-2021-44228",
            "subjectIdentity": "CVE-2021-44228",
            "subjectIdentityKind": "cve",
            "verdict": "defer",
            "rationale": None,
            "reviewBy": None,
            "contextMd": None,
            "voidReason": None,
            "actorId": "email:aaaaaaaaaaaaaaaa",
            "actorDisplay": "o@example.com",
            "tsServer": "2026-10-02T15:58:05.154000000Z",
            "evidence": {
                "kev": {"listed": True, "date_added": "2021-12-10", "due_date": "2021-12-24"},
                "epss": {"score": "0.94358", "series_date": "2026-09-05", "model_version": "v2025.03.14"},
                "cwe": "CWE-502; CWE-400; CWE-20",
                "cwe_nvd": "CWE-917; CWE-20",
                "severity": "10.0 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "severity_nvd": "10.0 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "affected_ranges": ["apache log4j >= 2.13.0 < 2.15.0", "apache log4j >= 2.0.1 < 2.12.2"],
                "affected_ranges_total": 2,
                "fix_version": "2.15.0",
                "fact_dates": {
                    "kev": "2021-12-10",
                    "cwe": "2026-08-22",
                    "cwe_nvd": "2026-08-23",
                    "severity": "2026-08-22",
                    "severity_nvd": "2026-08-23",
                    "affected_ranges": "2026-08-23",
                    "fix_version": "2026-08-22",
                },
                "source_dates": {"kev": "2026-09-09", "epss": "2026-09-09"},
            },
            "evidenceSnapshotId": "sha256:57a514b4db3275cc3dbcec312d498ab8875967c28892c284117c220120570e6d",
            "prefillSource": "cve_page",
            "hash": "f6fc12514f90124458e54684287c5e725c7942d88fd3c79e3ce0c84d66673f36",
        }
    ],
}


class VDRVerifierTests(unittest.TestCase):
    def test_real_vdr_export_recomputes_row_and_snapshot_hashes(self) -> None:
        res = verify_vdr_export(REAL_EXPORT_CVE_2021_44228)
        self.assertTrue(res.valid, res.problems)
        self.assertEqual(res.versions_checked, 1)
        self.assertEqual(res.snapshots_checked, 1)
        self.assertEqual(
            compute_vdr_row_hash(REAL_EXPORT_CVE_2021_44228["versions"][0]),
            "f6fc12514f90124458e54684287c5e725c7942d88fd3c79e3ce0c84d66673f36",
        )

    def test_detects_tampered_verdict_and_truncated_head(self) -> None:
        tampered = copy.deepcopy(REAL_EXPORT_CVE_2021_44228)
        tampered["versions"][0]["verdict"] = "not-affected"
        res = verify_vdr_export(tampered)
        self.assertFalse(res.valid)
        self.assertTrue(any("hash_mismatch" in p for p in res.problems))

        truncated = copy.deepcopy(REAL_EXPORT_CVE_2021_44228)
        truncated["head_version"] = 2
        res_trunc = verify_vdr_export(truncated)
        self.assertFalse(res_trunc.valid)
        self.assertTrue(any("truncated" in p for p in res_trunc.problems))

    def test_v2_row_with_asserted_loss_fields(self) -> None:
        row_v2 = {
            "hashVersion": "v2",
            "prevHash": GENESIS_PREV_HASH,
            "orgId": "org_1",
            "chainId": "chain_1",
            "version": 1,
            "op": "mint",
            "subjectLabel": "CVE-2026-20079",
            "subjectIdentity": "CVE-2026-20079",
            "subjectIdentityKind": "cve",
            "verdict": "accept",
            "rationale": "Mitigated via perimeter ACL.",
            "reviewBy": "2027-01-15",
            "contextMd": None,
            "voidReason": None,
            "actorId": "usr_1",
            "actorDisplay": "SecOps Lead",
            "tsServer": "2026-12-19T00:00:00.000000000Z",
            "evidence": {"kev": {"listed": True}},
            "evidenceSnapshotId": None,
            "prefillSource": "api",
            "assertedLoss": 25000000,
            "assertedLossBasis": "subject_value",
            "assertedLossAsset": 100000000,
            "assertedLossExposure": 500000,
            "assertedLossLikelihood": 500000,
            "assertedLossSubject": "edge-fmc-cluster",
        }
        digest = compute_vdr_row_hash(row_v2)
        self.assertEqual(len(digest), 64)
        bundle = {
            "format": "vdr.v1",
            "chain_id": "chain_1",
            "org_id": "org_1",
            "head_version": 1,
            "versions": [{**row_v2, "hash": digest}],
        }
        res = verify_vdr_export(bundle)
        self.assertTrue(res.valid, res.problems)


if __name__ == "__main__":
    unittest.main()
