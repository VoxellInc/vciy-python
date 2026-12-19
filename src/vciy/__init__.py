"""VCIY Python SDK & Offline Cryptographic Receipt Verifier (`vciy`).

Zero-dependency Python 3.10+ package providing:
1. Deterministic CVE lookups (`GET /api/v1/cve/{id}`) and version checks (`GET /api/v1/cve/{id}/check`).
2. Offline RFC 8785 canonical JSON normalization and SHA-256 receipt digests matching https://vciy.com/verify.
3. Offline OpenVEX v0.2.0 and CycloneDX VEX validation with CISA BOD 26-04 justification enforcement.
4. Offline Vulnerability Decision Record (`vdr.v1` / `vdr.v2`) hash-chain, snapshot, redaction, and grant verification.
5. Multi-authority CVE triage precedence (`route_precedence`) and path-containment helpers matching `vciy-verify`.
"""

from __future__ import annotations

from .canonical import canonical_json, canonical_json_bytes, canonical_sha256
from .client import (
    CVERecord,
    CVSSAuthorityScore,
    EPSSStatus,
    KEVStatus,
    ProductCheckVerdict,
    VCIYAPIError,
    VCIYClient,
    VersionCheckResult,
)
from .triage import TriageDecision, TriageRoute, receipt_url, route_precedence, safe_contained_join
from .vdr import (
    GENESIS_PREV_HASH,
    VDRExportVerification,
    compute_vdr_row_hash,
    frame_field,
    vdr_canonical_bytes,
    verify_vdr_export,
)
from .vex import (
    CYCLONEDX_JUSTIFICATIONS,
    CYCLONEDX_STATES,
    OPENVEX_JUSTIFICATIONS,
    OPENVEX_STATUSES,
    VEXReceiptReport,
    validate_vex,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CYCLONEDX_JUSTIFICATIONS",
    "CYCLONEDX_STATES",
    "CVERecord",
    "CVSSAuthorityScore",
    "EPSSStatus",
    "GENESIS_PREV_HASH",
    "KEVStatus",
    "OPENVEX_JUSTIFICATIONS",
    "OPENVEX_STATUSES",
    "ProductCheckVerdict",
    "TriageDecision",
    "TriageRoute",
    "VCIYAPIError",
    "VCIYClient",
    "VDRExportVerification",
    "VEXReceiptReport",
    "VersionCheckResult",
    "canonical_json",
    "canonical_json_bytes",
    "canonical_sha256",
    "compute_vdr_row_hash",
    "frame_field",
    "receipt_url",
    "route_precedence",
    "safe_contained_join",
    "validate_vex",
    "vdr_canonical_bytes",
    "verify_vdr_export",
]
