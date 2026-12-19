"""Offline OpenVEX v0.2.0 and CycloneDX VEX validator + canonical SHA-256 receipt verifier.

Matches the client-side validation rules and CISA BOD 26-04 justification checks at
https://vciy.com/verify without transmitting any bytes over the network.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canonical import canonical_json, canonical_sha256

OPENVEX_STATUSES = frozenset({
    "not_affected",
    "affected",
    "fixed",
    "under_investigation",
})

OPENVEX_JUSTIFICATIONS = frozenset({
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
})

CYCLONEDX_STATES = frozenset({
    "resolved",
    "resolved_with_pedigree",
    "exploitable",
    "in_triage",
    "false_positive",
    "not_affected",
})

CYCLONEDX_JUSTIFICATIONS = frozenset({
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
})


@dataclass(frozen=True)
class VEXReceiptReport:
    """Result of offline OpenVEX or CycloneDX VEX validation and canonical SHA-256 hashing."""

    valid: bool
    format: str
    sha256: str
    canonical_json: str
    statement_count: int
    author: str | None
    cves: tuple[str, ...]
    errors: tuple[str, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def receipt_digest(self) -> str:
        """Prefixed digest (`sha256:<hex>`)."""
        return f"sha256:{self.sha256}"


def _extract_cdx_author(doc: dict[str, Any]) -> str | None:
    meta = doc.get("metadata")
    if not isinstance(meta, dict):
        return None
    authors = meta.get("authors")
    if isinstance(authors, list):
        for entry in authors:
            if isinstance(entry, dict):
                name = str(entry.get("name") or "").strip()
                email = str(entry.get("email") or "").strip()
                if name and email:
                    return f"{name} <{email}>"
                if name:
                    return name
                if email:
                    return email
    supplier = meta.get("supplier")
    if isinstance(supplier, dict):
        sup_name = str(supplier.get("name") or "").strip()
        if sup_name:
            return sup_name
    author_str = str(meta.get("author") or "").strip()
    return author_str or None


def validate_vex(
    source: str | bytes | Path | dict[str, Any],
    *,
    expected_sha256: str | None = None,
) -> VEXReceiptReport:
    """Validate an OpenVEX v0.2.0 or CycloneDX VEX document offline and compute its RFC 8785 SHA-256 digest.

    Args:
        source: Raw JSON string/bytes, filesystem Path, or parsed dict.
        expected_sha256: Optional expected hex digest (with or without `sha256:` prefix) to verify against.
    """
    if isinstance(source, Path):
        parsed = json.loads(source.read_text(encoding="utf-8"))
    elif isinstance(source, (bytes, bytearray)):
        parsed = json.loads(source.decode("utf-8"))
    elif isinstance(source, str):
        stripped = source.lstrip()
        if not stripped.startswith("{") and Path(source).is_file():
            parsed = json.loads(Path(source).read_text(encoding="utf-8"))
        else:
            parsed = json.loads(source)
    elif isinstance(source, dict):
        parsed = source
    else:
        raise TypeError(f"Unsupported VEX source type: {type(source).__name__}")

    if not isinstance(parsed, dict):
        raise ValueError("VEX document root must be a JSON object")

    norm_json = canonical_json(parsed, normalize_nfc=False)
    digest = canonical_sha256(parsed, normalize_nfc=False, prefix=False)

    errors: list[str] = []
    warnings: list[str] = []
    cves: list[str] = []
    author: str | None = None
    statement_count = 0

    ctx = str(parsed.get("@context") or "")
    bom_format = str(parsed.get("bomFormat") or "")

    if "openvex.dev" in ctx:
        fmt = "openvex-0.2.0"
        raw_author = parsed.get("author")
        if isinstance(raw_author, str) and raw_author.strip():
            author = raw_author.strip()
        else:
            errors.append("OpenVEX envelope missing non-empty 'author' field")

        ts = parsed.get("timestamp")
        if not isinstance(ts, str) or not ts.strip():
            errors.append("OpenVEX envelope missing 'timestamp' field")

        ver = parsed.get("version")
        if ver is None or isinstance(ver, bool) or (isinstance(ver, int) and ver < 1):
            errors.append("OpenVEX envelope missing positive 'version' field")

        statements = parsed.get("statements")
        if not isinstance(statements, list) or len(statements) == 0:
            errors.append("OpenVEX envelope must contain a non-empty 'statements' array")
        else:
            statement_count = len(statements)
            for idx, stmt in enumerate(statements, start=1):
                if not isinstance(stmt, dict):
                    errors.append(f"statement[{idx}]: must be an object")
                    continue
                vuln = stmt.get("vulnerability")
                vuln_name = ""
                if isinstance(vuln, dict):
                    vuln_name = str(vuln.get("name") or vuln.get("@id") or "").strip()
                elif isinstance(vuln, str):
                    vuln_name = vuln.strip()
                if not vuln_name:
                    errors.append(f"statement[{idx}]: missing 'vulnerability.name'")
                else:
                    cves.append(vuln_name)

                products = stmt.get("products")
                if not isinstance(products, list) or len(products) == 0:
                    errors.append(f"statement[{idx}]: missing non-empty 'products' list")

                status = str(stmt.get("status") or "").strip()
                if status not in OPENVEX_STATUSES:
                    errors.append(
                        f"statement[{idx}]: invalid status {status!r}; expected one of {sorted(OPENVEX_STATUSES)}"
                    )
                elif status == "not_affected":
                    just = str(stmt.get("justification") or "").strip()
                    impact = str(stmt.get("impact_statement") or "").strip()
                    if not just and not impact:
                        errors.append(
                            f"statement[{idx}]: status 'not_affected' requires a machine-readable "
                            "'justification' or non-empty 'impact_statement' (OpenVEX v0.2.0 / CISA BOD 26-04)"
                        )
                    elif just and just not in OPENVEX_JUSTIFICATIONS:
                        errors.append(
                            f"statement[{idx}]: unrecognized OpenVEX justification {just!r}"
                        )
                elif status == "affected":
                    act = str(stmt.get("action_statement") or "").strip()
                    if not act:
                        warnings.append(
                            f"statement[{idx}]: status 'affected' should include an 'action_statement'"
                        )

    elif bom_format == "CycloneDX":
        spec_ver = str(parsed.get("specVersion") or "unknown")
        fmt = f"cyclonedx-{spec_ver}"
        author = _extract_cdx_author(parsed)
        if not author:
            errors.append(
                "CycloneDX VEX missing accountable signer in 'metadata.authors' or 'metadata.supplier'"
            )

        vulns = parsed.get("vulnerabilities")
        if not isinstance(vulns, list) or len(vulns) == 0:
            errors.append("CycloneDX VEX must contain a non-empty 'vulnerabilities' array")
        else:
            statement_count = len(vulns)
            for idx, vuln_obj in enumerate(vulns, start=1):
                if not isinstance(vuln_obj, dict):
                    errors.append(f"vulnerabilities[{idx}]: must be an object")
                    continue
                vid = str(vuln_obj.get("id") or "").strip()
                if not vid:
                    errors.append(f"vulnerabilities[{idx}]: missing vulnerability 'id'")
                else:
                    cves.append(vid)

                analysis = vuln_obj.get("analysis")
                if not isinstance(analysis, dict):
                    errors.append(f"vulnerabilities[{idx}]: missing 'analysis' object")
                    continue
                state = str(analysis.get("state") or "").strip()
                if state not in CYCLONEDX_STATES:
                    errors.append(
                        f"vulnerabilities[{idx}]: invalid analysis.state {state!r}"
                    )
                elif state in ("not_affected", "false_positive"):
                    just = str(analysis.get("justification") or "").strip()
                    detail = str(analysis.get("detail") or "").strip()
                    if not just and not detail:
                        errors.append(
                            f"vulnerabilities[{idx}]: state {state!r} requires 'analysis.justification' or 'analysis.detail'"
                        )
                    elif just and just not in CYCLONEDX_JUSTIFICATIONS:
                        errors.append(
                            f"vulnerabilities[{idx}]: unrecognized CycloneDX justification {just!r}"
                        )
    else:
        fmt = "unknown"
        errors.append(
            "Unrecognized VEX document format: expected OpenVEX ('@context' containing 'openvex.dev') "
            "or CycloneDX ('bomFormat': 'CycloneDX')"
        )

    if expected_sha256 is not None:
        want = expected_sha256.strip().lower()
        if want.startswith("sha256:"):
            want = want[len("sha256:") :]
        if digest != want:
            errors.append(f"SHA-256 receipt mismatch: expected {want}, computed {digest}")

    return VEXReceiptReport(
        valid=len(errors) == 0,
        format=fmt,
        sha256=digest,
        canonical_json=norm_json,
        statement_count=statement_count,
        author=author,
        cves=tuple(cves),
        errors=tuple(errors),
        warnings=tuple(warnings),
    )
