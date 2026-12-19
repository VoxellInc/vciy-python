"""Command-line interface for `vciy` REST queries and offline SHA-256 receipt verification."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .canonical import canonical_json, canonical_sha256
from .client import VCIYAPIError, VCIYClient
from .triage import route_precedence
from .vdr import verify_vdr_export
from .vex import validate_vex


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vciy",
        description="VCIY deterministic CVE client and offline RFC 8785 / OpenVEX / VDR receipt verifier.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_cve = sub.add_parser("cve", help="Look up deterministic CVE facts via GET /api/v1/cve/{id}")
    p_cve.add_argument("cve_id", help="CVE identifier, e.g. CVE-2024-3094")
    p_cve.add_argument("--api-key", default=None, help="VCIY API key (defaults to VCIY_API_KEY)")
    p_cve.add_argument("--base-url", default="https://app.vciy.com", help="VCIY API base URL")

    p_chk = sub.add_parser("check", help="Check exact version exposure via GET /api/v1/cve/{id}/check")
    p_chk.add_argument("cve_id", help="CVE identifier, e.g. CVE-2024-23113")
    p_chk.add_argument("--version", required=True, help="Product version string, e.g. 7.2.4")
    p_chk.add_argument("--product", default=None, help="Optional product name when CVE lists multiple products")
    p_chk.add_argument("--api-key", default=None, help="VCIY API key (defaults to VCIY_API_KEY)")
    p_chk.add_argument("--base-url", default="https://app.vciy.com", help="VCIY API base URL")

    p_vex = sub.add_parser("verify-vex", help="Offline OpenVEX v0.2.0 / CycloneDX VEX validator + RFC 8785 SHA-256 digest")
    p_vex.add_argument("file", help="Path to local OpenVEX or CycloneDX JSON file")
    p_vex.add_argument("--expect-sha256", default=None, help="Optional expected SHA-256 hex digest")
    p_vex.add_argument("--emit-canonical", action="store_true", help="Print normalized RFC 8785 JSON instead of summary")

    p_vdr = sub.add_parser("verify-vdr", help="Offline VDR v1/v2 hash-chain export verifier")
    p_vdr.add_argument("file", help="Path to local vdr.v1 export JSON file")

    p_jcs = sub.add_parser("canonical-sha256", help="Compute offline RFC 8785 canonical JSON SHA-256 digest")
    p_jcs.add_argument("file", help="Path to local JSON file")

    p_rt = sub.add_parser("route", help="Evaluate VCIY four-rung multi-authority CVE triage precedence")
    p_rt.add_argument("--cve", default="CVE-UNKNOWN", help="CVE identifier")
    p_rt.add_argument("--kev", action="store_true", help="Mark CVE as listed in CISA KEV")
    p_rt.add_argument("--nvd", type=float, default=None, help="NIST NVD CVSS score (omit when null)")
    p_rt.add_argument("--cna-v31", type=float, default=None, help="Assigning CNA CVSS v3.1 score")
    p_rt.add_argument("--cna-v40", type=float, default=None, help="Assigning CNA CVSS v4.0 score")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "cve":
        client = VCIYClient(api_key=args.api_key, base_url=args.base_url)
        try:
            rec = client.get_cve(args.cve_id)
        except VCIYAPIError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(json.dumps(rec.raw, indent=2, sort_keys=True))
        return 0

    if args.command == "check":
        client = VCIYClient(api_key=args.api_key, base_url=args.base_url)
        try:
            res = client.check_version(args.cve_id, args.version, product=args.product)
        except VCIYAPIError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(json.dumps(res.raw, indent=2, sort_keys=True))
        return 0

    if args.command == "verify-vex":
        report = validate_vex(Path(args.file), expected_sha256=args.expect_sha256)
        if args.emit_canonical:
            sys.stdout.write(report.canonical_json)
            return 0 if report.valid else 1
        out = {
            "valid": report.valid,
            "format": report.format,
            "sha256": report.sha256,
            "receipt_digest": report.receipt_digest,
            "statement_count": report.statement_count,
            "author": report.author,
            "cves": list(report.cves),
            "errors": list(report.errors),
            "warnings": list(report.warnings),
        }
        print(json.dumps(out, indent=2))
        return 0 if report.valid else 1

    if args.command == "verify-vdr":
        res = verify_vdr_export(Path(args.file))
        out = {
            "valid": res.valid,
            "chain_id": res.chain_id,
            "org_id": res.org_id,
            "head_version": res.head_version,
            "versions_checked": res.versions_checked,
            "snapshots_checked": res.snapshots_checked,
            "disclosed_redactions": list(res.disclosed_redactions),
            "problems": list(res.problems),
        }
        print(json.dumps(out, indent=2))
        return 0 if res.valid else 1

    if args.command == "canonical-sha256":
        raw_bytes = Path(args.file).read_bytes()
        parsed = json.loads(raw_bytes.decode("utf-8"))
        print(
            json.dumps(
                {
                    "sha256": canonical_sha256(parsed),
                    "receipt_digest": canonical_sha256(parsed, prefix=True),
                    "canonical_bytes": len(canonical_json(parsed).encode("utf-8")),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "route":
        dec = route_precedence(
            kev_listed=bool(args.kev),
            nvd_score=args.nvd,
            cna_v31=args.cna_v31,
            cna_v40=args.cna_v40,
            cve_id=args.cve,
        )
        print(
            json.dumps(
                {
                    "cve": dec.cve,
                    "route": dec.route.value,
                    "reason": dec.reason,
                    "receipt_url": dec.receipt_url,
                },
                indent=2,
            )
        )
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
