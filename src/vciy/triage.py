"""Multi-authority CVE routing precedence and hardened path-containment helpers.

Matches the Go and Rust implementations in https://github.com/VoxellInc/vciy-verify so
missing (`None`) NIST NVD scores never coalesce to `0.0` or suppress CISA KEV / CNA alerts.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
from pathlib import Path, PurePath


class TriageRoute(str, Enum):
    """Priority tier returned by :func:`route_precedence`."""

    P0_IMMEDIATE = "P0_IMMEDIATE"
    P1_CRITICAL = "P1_CRITICAL"
    P2_HIGH = "P2_HIGH"
    P3_SCHEDULED = "P3_SCHEDULED"
    UNSCORED_TRIAGE = "UNSCORED_TRIAGE"


@dataclass(frozen=True)
class TriageDecision:
    """Multi-authority routing decision with human-readable rationale and receipt link."""

    cve: str
    route: TriageRoute
    reason: str
    receipt_url: str


def receipt_url(cve_id: str) -> str:
    """Return canonical VCIY receipt URL (`https://vciy.com/cve/<CVE>`)."""
    cleaned = cve_id.strip().upper()
    if not cleaned:
        raise ValueError("CVE identifier must not be empty")
    return f"https://vciy.com/cve/{cleaned}"


def route_precedence(
    *,
    kev_listed: bool,
    nvd_score: float | None = None,
    cna_v31: float | None = None,
    cna_v40: float | None = None,
    cve_id: str = "CVE-UNKNOWN",
) -> TriageDecision:
    """Evaluate CISA KEV first, then `max(nvd_score, cna_v31, cna_v40)` without coalescing None to 0.0."""
    norm_id = cve_id.strip().upper() or "CVE-UNKNOWN"
    url = f"https://vciy.com/cve/{norm_id}"
    if kev_listed:
        return TriageDecision(
            cve=norm_id,
            route=TriageRoute.P0_IMMEDIATE,
            reason="listed in CISA KEV (preempts numeric thresholds)",
            receipt_url=url,
        )

    best: float | None = None
    best_src = ""
    for src_name, score in (
        ("NVD", nvd_score),
        ("CNA v3.1", cna_v31),
        ("CNA v4.0", cna_v40),
    ):
        if score is not None and (best is None or score > best):
            best = float(score)
            best_src = src_name

    if best is None:
        return TriageDecision(
            cve=norm_id,
            route=TriageRoute.UNSCORED_TRIAGE,
            reason="all authorities null; routed to human review instead of 0.0",
            receipt_url=url,
        )
    if best >= 9.0:
        tier = TriageRoute.P1_CRITICAL
    elif best >= 7.0:
        tier = TriageRoute.P2_HIGH
    else:
        tier = TriageRoute.P3_SCHEDULED

    return TriageDecision(
        cve=norm_id,
        route=tier,
        reason=f"max authority {best:.1f} ({best_src})",
        receipt_url=url,
    )


def safe_contained_join(base: str | os.PathLike[str], part: str | os.PathLike[str]) -> Path:
    """Lexically join `part` onto `base`, rejecting parent traversal and reflexive base equality (`vciy-2026-0001`)."""
    base_pure = PurePath(os.path.normpath(str(base)))
    part_str = str(part)
    if os.path.isabs(part_str):
        raise ValueError("absolute target path rejected")
    joined_pure = PurePath(os.path.normpath(os.path.join(str(base), part_str)))
    if joined_pure == base_pure:
        raise ValueError("reflexive base match rejected")
    try:
        rel = joined_pure.relative_to(base_pure)
    except ValueError as exc:
        raise ValueError("directory traversal outside base rejected") from exc
    if not rel.parts or ".." in rel.parts:
        raise ValueError("directory traversal outside base rejected")
    return Path(joined_pure)
