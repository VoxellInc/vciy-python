"""Offline verifier for VCIY Vulnerability Decision Record (VDR) hash-chain exports.

Implements canonical-form.v1.md and canonical-form.v2.md byte-for-byte with zero external
dependencies, matching `verify-vdr-export.mjs` in https://github.com/VoxellInc/vciy-verify:
- Length-prefixed binary framing (`0x00` NULL vs `0x01` + uint64be length + NFC UTF-8 bytes)
- Genesis `prevHash` (`"0" * 64`), dense version sequence, and `head_version` truncation guard
- `evidenceSnapshotId` (`sha256:<hex>`) verification against canonical JSON of `evidence`
- Disclosed redaction witness cross-checks and `vdr-redaction-v1` commitment validation
- `vdr-access.v1` access history chain and `vdr-grants.v1` auditor/reader grant log verification
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import struct
from dataclasses import dataclass, field
from typing import Any
import unicodedata

from .canonical import canonical_json

GENESIS_PREV_HASH = "0" * 64
HASH_VERSION_V1 = "v1"
HASH_VERSION_V2 = "v2"
MILLIONTHS = 1_000_000

WITNESSED_BY_REDACT_ROW: tuple[str, ...] = (
    "orgId",
    "chainId",
    "subjectLabel",
    "subjectIdentity",
    "subjectIdentityKind",
    "verdict",
    "reviewBy",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_UNSET = object()


def _nfc(val: Any) -> str | None:
    if val is None:
        return None
    return unicodedata.normalize("NFC", str(val))


def frame_field(value: str | None) -> bytes:
    """Encode a nullable string field per canonical-form.v1.md."""
    if value is None:
        return b"\x00"
    body = value.encode("utf-8")
    return b"\x01" + struct.pack(">Q", len(body)) + body


def _get_field(row: dict[str, Any], camel: str, snake: str, *, default: Any = None) -> Any:
    if camel in row:
        return row[camel]
    if snake in row:
        return row[snake]
    return default


def _require_present(row: dict[str, Any], camel: str, snake: str) -> Any:
    if camel in row:
        return row[camel]
    if snake in row:
        return row[snake]
    return _UNSET


def _is_non_neg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _row_hash_version(row: dict[str, Any]) -> str:
    hv = _get_field(row, "hashVersion", "hash_version", default=None)
    version = hv if hv is not None else HASH_VERSION_V1
    if version not in (HASH_VERSION_V1, HASH_VERSION_V2):
        raise ValueError(f"unknown hash_version {version!r}")
    return str(version)


def _asserted_loss_field(row: dict[str, Any]) -> str | None:
    cents = _require_present(row, "assertedLoss", "asserted_loss")
    basis = _require_present(row, "assertedLossBasis", "asserted_loss_basis")
    if cents is _UNSET or basis is _UNSET:
        raise ValueError("a v2 row must state assertedLoss and assertedLossBasis explicitly, null included")
    if cents is None:
        if basis is not None:
            raise ValueError(f"assertedLossBasis {basis!r} with no figure to rest on")
        return None
    if basis is None:
        raise ValueError("a figure without its basis is not writable, see canonical-form.v2.md field 22")
    if not _is_non_neg_int(cents):
        raise ValueError(f"assertedLoss must be a non-negative integer of cents, got {cents!r}")
    return str(cents)


def _asserted_part_fields(row: dict[str, Any]) -> list[str | None]:
    cents = _get_field(row, "assertedLoss", "asserted_loss", default=None)
    basis = _get_field(row, "assertedLossBasis", "asserted_loss_basis", default=None)
    has_figure = cents is not None

    def part(camel: str, snake: str, max_val: int | None = None) -> str | None:
        val = _require_present(row, camel, snake)
        if val is _UNSET:
            raise ValueError(f"a v2 row must state {camel} explicitly, null included")
        if not has_figure:
            if val is not None:
                raise ValueError(f"{camel} is {val!r} on a row that asserts no figure")
            return None
        if val is None:
            raise ValueError(f"{camel} is null on a row that asserts a figure")
        if not _is_non_neg_int(val):
            raise ValueError(f"{camel} must be a non-negative integer, got {val!r}")
        if max_val is not None and val > max_val:
            raise ValueError(f"{camel} is {val}, above the maximum {max_val} millionths")
        return str(val)

    subject = _require_present(row, "assertedLossSubject", "asserted_loss_subject")
    if subject is _UNSET:
        raise ValueError("a v2 row must state assertedLossSubject explicitly, null included")
    if basis == "subject_value" and (subject is None or subject == ""):
        raise ValueError("basis subject_value names the decider figure for their own named system, so field 26 may not be empty")

    return [
        part("assertedLossAsset", "asserted_loss_asset"),
        part("assertedLossExposure", "asserted_loss_exposure", MILLIONTHS),
        part("assertedLossLikelihood", "asserted_loss_likelihood", MILLIONTHS),
        _nfc(subject),
    ]


def vdr_canonical_bytes(row: dict[str, Any]) -> bytes:
    """Serialize a VDR version row (camelCase export or snake_case test vector) to canonical bytes."""
    hash_version = _row_hash_version(row)
    prev_hash = _get_field(row, "prevHash", "prev_hash")
    version_num = _get_field(row, "version", "version")
    evidence = _get_field(row, "evidence", "evidence")
    if evidence is None:
        evidence = {}

    fields: list[str | None] = [
        hash_version,
        str(prev_hash) if prev_hash is not None else None,
        _nfc(_get_field(row, "orgId", "org_id")),
        _nfc(_get_field(row, "chainId", "chain_id")),
        str(version_num),
        _get_field(row, "op", "op"),
        _nfc(_get_field(row, "subjectLabel", "subject_label")),
        _nfc(_get_field(row, "subjectIdentity", "subject_identity")),
        _get_field(row, "subjectIdentityKind", "subject_identity_kind"),
        _nfc(_get_field(row, "verdict", "verdict")),
        _nfc(_get_field(row, "rationale", "rationale")),
        _get_field(row, "reviewBy", "review_by"),
        _nfc(_get_field(row, "contextMd", "context_md")),
        _nfc(_get_field(row, "voidReason", "void_reason")),
        _nfc(_get_field(row, "actorId", "actor_id")),
        _nfc(_get_field(row, "actorDisplay", "actor_display")),
        _get_field(row, "tsServer", "ts_server"),
        canonical_json(evidence, normalize_nfc=True),
        _nfc(_get_field(row, "evidenceSnapshotId", "evidence_snapshot_id")),
        _nfc(_get_field(row, "prefillSource", "prefill_source")),
    ]
    if hash_version == HASH_VERSION_V2:
        basis = _get_field(row, "assertedLossBasis", "asserted_loss_basis")
        fields.append(_asserted_loss_field(row))
        fields.append(basis)
        fields.extend(_asserted_part_fields(row))

    return b"".join(frame_field(f) for f in fields)


def compute_vdr_row_hash(row: dict[str, Any]) -> str:
    """Compute the lowercase SHA-256 hex digest of a VDR row."""
    return hashlib.sha256(vdr_canonical_bytes(row)).hexdigest()


def _parse_iso_epoch_ms(ts: str) -> float:
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Python 3.10 datetime.fromisoformat supports 3 or 6 fractional digits; normalize 9-digit ns
    if "." in s:
        head, tail = s.split(".", 1)
        tz_pos = max(tail.find("+"), tail.find("-"))
        if tz_pos != -1:
            frac, tz_part = tail[:tz_pos], tail[tz_pos:]
        else:
            frac, tz_part = tail, ""
        frac = (frac + "000000")[:6]
        s = f"{head}.{frac}{tz_part}"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp() * 1000.0


def _snapshot_id_problem(row: dict[str, Any]) -> str | None:
    snap_id = _get_field(row, "evidenceSnapshotId", "evidence_snapshot_id")
    if not isinstance(snap_id, str) or not snap_id.startswith("sha256:"):
        return None
    evidence = _get_field(row, "evidence", "evidence") or {}
    recomputed = "sha256:" + hashlib.sha256(
        canonical_json(evidence, normalize_nfc=True).encode("utf-8")
    ).hexdigest()
    return None if recomputed == snap_id else recomputed


def _redaction_excuse(versions: list[dict[str, Any]], version: dict[str, Any]) -> str | None:
    if version.get("rationale") is not None or version.get("contextMd") is not None:
        return "its rationale or context note is still present, so no redaction removed them"
    ver_num = int(version["version"])
    ver_hash = version.get("hash")
    redact_row = next(
        (
            v
            for v in versions
            if v.get("op") == "redact" and int(v.get("version", 0)) > ver_num and v.get("prevHash") == ver_hash
        ),
        None,
    )
    if redact_row is None:
        return "no redact event in this chain names this version as its target"
    for witness_field in WITNESSED_BY_REDACT_ROW:
        if version.get(witness_field) != redact_row.get(witness_field):
            return (
                f"its {witness_field} is {json.dumps(version.get(witness_field))} "
                f"but the redact row that names it carries {json.dumps(redact_row.get(witness_field))}, "
                "and a redaction does not change that field"
            )
    if str(version.get("tsServer") or "") > str(redact_row.get("tsServer") or ""):
        return (
            f"it claims to have been recorded at {version.get('tsServer')}, "
            f"after the redaction at {redact_row.get('tsServer')} that removed its text"
        )
    return None


def _redaction_commitment_problem(versions: list[dict[str, Any]], row: dict[str, Any]) -> str | None:
    evidence = row.get("evidence")
    if not isinstance(evidence, dict) or "redaction" not in evidence:
        return "none"
    rec = evidence["redaction"]
    if not isinstance(rec, dict):
        return "evidence.redaction is not an object"
    if rec.get("rule") != "vdr-redaction-v1":
        return f"unknown redaction rule {json.dumps(rec.get('rule'))}"
    target = next((v for v in versions if int(v.get("version", 0)) == int(row["version"]) - 1), None)
    if target is None:
        return "there is no version for this redaction to supersede"
    if rec.get("target_version") != target.get("version"):
        return f"it commits to v{rec.get('target_version')} but supersedes v{target.get('version')}"
    if rec.get("target_hash") != target.get("hash") or row.get("prevHash") != target.get("hash"):
        return f"it commits to hash {rec.get('target_hash')} but the version it supersedes has hash {target.get('hash')}"
    removed = rec.get("removed")
    if not isinstance(removed, list):
        return "removed is not a list"
    seen: set[str] = set()
    for item in removed:
        if not isinstance(item, dict) or item.get("field") not in ("rationale", "contextMd"):
            bad_field = item.get("field") if isinstance(item, dict) else None
            return f"it names a field that cannot be redacted: {json.dumps(bad_field)}"
        fname = str(item["field"])
        if fname in seen:
            return f"it names {fname} twice"
        seen.add(fname)
        sha = str(item.get("sha256") or "")
        salt = str(item.get("salt") or "")
        if not _HEX64_RE.match(sha) or not _HEX32_RE.match(salt):
            return f"its commitment to {fname} is malformed"
        if target.get(fname) is not None:
            return f"it says it removed {fname} from v{target.get('version')}, but that text is still present there"
    return None


def _compact_json_array(items: list[Any]) -> bytes:
    return json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class VDRExportVerification:
    """Result of verifying an exported `vdr.v1` hash-chain bundle offline."""

    valid: bool
    chain_id: str
    org_id: str
    head_version: int | None
    versions_checked: int
    snapshots_checked: int
    disclosed_redactions: tuple[int, ...] = field(default_factory=tuple)
    problems: tuple[str, ...] = field(default_factory=tuple)


def verify_vdr_export(source: str | bytes | Path | dict[str, Any]) -> VDRExportVerification:
    """Verify a VCIY `vdr.v1` decision-record export offline with zero network calls."""
    if isinstance(source, Path):
        doc = json.loads(source.read_text(encoding="utf-8"))
    elif isinstance(source, (bytes, bytearray)):
        doc = json.loads(source.decode("utf-8"))
    elif isinstance(source, str):
        stripped = source.lstrip()
        if not stripped.startswith("{") and Path(source).is_file():
            doc = json.loads(Path(source).read_text(encoding="utf-8"))
        else:
            doc = json.loads(source)
    elif isinstance(source, dict):
        doc = source
    else:
        raise TypeError(f"Unsupported VDR export source type: {type(source).__name__}")

    if not isinstance(doc, dict) or doc.get("format") != "vdr.v1":
        raise ValueError(f"Not a vdr.v1 export: format is {doc.get('format')!r}")

    raw_versions = doc.get("versions")
    if not isinstance(raw_versions, list) or len(raw_versions) == 0:
        raise ValueError("vdr.v1 export carries no versions")

    versions = sorted(raw_versions, key=lambda r: int(r.get("version", 0)))
    problems: list[str] = []
    redactions: list[int] = []
    snapshots_checked = 0

    head_version = doc.get("head_version")
    if isinstance(head_version, int) and not isinstance(head_version, bool):
        highest = int(versions[-1]["version"])
        if highest != head_version:
            missing = max(0, head_version - highest)
            problems.append(
                f"truncated or extended: header states head_version {head_version}, "
                f"highest present is v{highest} ({missing} missing)"
            )
    else:
        head_version = None
        problems.append("export carries no head_version; tip truncation cannot be ruled out")

    for idx, v in enumerate(versions):
        expected_v = idx + 1
        actual_v = int(v.get("version", 0))
        if actual_v != expected_v:
            problems.append(f"v{actual_v}: version_gap, expected version {expected_v} in position {expected_v}")

    v1 = next((v for v in versions if int(v.get("version", 0)) == 1), None)
    if v1 is not None and v1.get("prevHash") != GENESIS_PREV_HASH:
        problems.append(f"v1: bad_genesis_prev_hash, expected 64 zeros, found {v1.get('prevHash')}")

    for idx, v in enumerate(versions):
        vnum = int(v.get("version", 0))
        try:
            recomputed = compute_vdr_row_hash(v)
        except Exception as exc:
            problems.append(f"v{vnum}: hash_mismatch, row is structurally invalid: {exc}")
            continue

        matched = recomputed == v.get("hash")
        excuse = None if matched else _redaction_excuse(versions, v)
        explained = (not matched) and (excuse is None)

        if not matched and not explained:
            problems.append(
                f"v{vnum}: hash_mismatch, stored {v.get('hash')} != recomputed {recomputed} ({excuse})"
            )
        if explained:
            redactions.append(vnum)

        if idx > 0:
            pred = versions[idx - 1]
            if v.get("prevHash") != pred.get("hash"):
                problems.append(
                    f"v{vnum}: broken_link, prev_hash {v.get('prevHash')} != v{pred.get('version')} hash {pred.get('hash')}"
                )

        snap_id = v.get("evidenceSnapshotId")
        if isinstance(snap_id, str) and snap_id.startswith("sha256:"):
            snapshots_checked += 1
        recomputed_snap = _snapshot_id_problem(v)
        if recomputed_snap is not None:
            problems.append(
                f"v{vnum}: evidence_snapshot_mismatch, stored {snap_id} != recomputed {recomputed_snap}"
            )

        if v.get("op") == "redact":
            commit_note = _redaction_commitment_problem(versions, v)
            if commit_note not in (None, "none"):
                problems.append(f"v{vnum}: redaction_commitment, {commit_note}")

    # Access history verification (vdr-access.v1)
    ah = doc.get("access_history")
    access_entries: list[dict[str, Any]] = []
    if ah is not None:
        if not isinstance(ah, dict) or ah.get("format") != "vdr-access.v1" or not isinstance(ah.get("entries"), list):
            problems.append("access_malformed: access_history is not a vdr-access.v1 log")
        else:
            access_entries = ah["entries"]
            prev = GENESIS_PREV_HASH
            for idx, entry in enumerate(access_entries, start=1):
                if entry.get("seq") != idx:
                    problems.append(f"access entry {idx}: access_seq_gap, found {entry.get('seq')}")
                if entry.get("chainId") != doc.get("chain_id"):
                    problems.append(f"access entry {idx}: access_wrong_record, names {entry.get('chainId')}")
                if entry.get("prevHash") != prev:
                    problems.append(f"access entry {idx}: access_broken_link")
                payload = _compact_json_array([
                    "vdr-access.v1",
                    entry.get("chainId"),
                    entry.get("seq"),
                    entry.get("tsServer"),
                    entry.get("actorKind"),
                    entry.get("actorId"),
                    entry.get("actorDisplay"),
                    entry.get("surface"),
                    entry.get("version"),
                    entry.get("prevHash"),
                ])
                digest = hashlib.sha256(payload).hexdigest()
                if digest != entry.get("hash"):
                    problems.append(f"access entry {idx}: access_hash_mismatch")
                prev = str(entry.get("hash") or "")

    # Grant log verification (vdr-grants.v1)
    auditor_reads = [e for e in access_entries if e.get("actorKind") == "auditor"]
    reader_reads = [e for e in access_entries if e.get("actorKind") == "reader"]
    gl = doc.get("grant_log")
    if gl is None:
        for r in auditor_reads:
            problems.append(f"access entry {r.get('seq')}: auditor_read_without_grant")
        for r in reader_reads:
            problems.append(f"access entry {r.get('seq')}: reader_read_without_grant")
    else:
        if not isinstance(gl, dict) or gl.get("format") != "vdr-grants.v1" or not isinstance(gl.get("entries"), list):
            problems.append("grant_malformed: grant_log is not a vdr-grants.v1 log")
        else:
            prev = GENESIS_PREV_HASH
            grants: dict[str, dict[str, Any]] = {}
            for idx, entry in enumerate(gl["entries"], start=1):
                if entry.get("seq") != idx:
                    problems.append(f"grant entry {idx}: grant_seq_gap")
                if entry.get("orgId") != doc.get("org_id"):
                    problems.append(f"grant entry {idx}: grant_wrong_org")
                if entry.get("prevHash") != prev:
                    problems.append(f"grant entry {idx}: grant_broken_link")
                arr: list[Any] = [
                    "vdr-grants.v1",
                    entry.get("orgId"),
                    entry.get("seq"),
                    entry.get("tsServer"),
                    entry.get("kind"),
                    entry.get("grantId"),
                    entry.get("actor"),
                    entry.get("auditorName"),
                    entry.get("auditorEmail"),
                    entry.get("auditorFirm"),
                    entry.get("scope"),
                    entry.get("periodStart"),
                    entry.get("periodEnd"),
                    entry.get("purpose"),
                    entry.get("attestedName"),
                    entry.get("attestation"),
                    entry.get("prevHash"),
                ]
                if entry.get("role"):
                    arr.append(entry["role"])
                digest = hashlib.sha256(_compact_json_array(arr)).hexdigest()
                if digest != entry.get("hash"):
                    problems.append(f"grant entry {idx}: grant_hash_mismatch")
                prev = str(entry.get("hash") or "")
                gid = str(entry.get("grantId") or "")
                kind = entry.get("kind")
                if kind == "grant":
                    grants.setdefault(gid, {"grant": entry, "attest": None, "revoke": None})
                else:
                    g = grants.get(gid)
                    if g is None:
                        problems.append(f"grant entry {idx}: grant_orphan")
                    elif kind == "attest" and g["attest"] is None:
                        g["attest"] = entry
                    elif kind == "revoke" and g["revoke"] is None:
                        g["revoke"] = entry

            for r in auditor_reads:
                gid = str(r.get("actorId") or "")
                g = grants.get(gid)
                if g is None:
                    problems.append(f"access entry {r.get('seq')}: auditor_read_without_grant")
                    continue
                at = _parse_iso_epoch_ms(str(r["tsServer"]))
                if g["attest"] is None or _parse_iso_epoch_ms(str(g["attest"]["tsServer"])) > at:
                    problems.append(f"access entry {r.get('seq')}: auditor_read_before_attestation")
                if g["revoke"] is not None and _parse_iso_epoch_ms(str(g["revoke"]["tsServer"])) <= at:
                    problems.append(f"access entry {r.get('seq')}: auditor_read_after_revoke")
                if at < _parse_iso_epoch_ms(str(g["grant"]["periodStart"])) or at > _parse_iso_epoch_ms(str(g["grant"]["periodEnd"])):
                    problems.append(f"access entry {r.get('seq')}: auditor_read_outside_period")
                scope = g["grant"].get("scope")
                if isinstance(scope, list) and doc.get("chain_id") not in scope:
                    problems.append(f"access entry {r.get('seq')}: auditor_read_out_of_scope")

            for r in reader_reads:
                gid = str(r.get("actorId") or "")
                g = grants.get(gid)
                if g is None or g["grant"].get("role") != "reader":
                    problems.append(f"access entry {r.get('seq')}: reader_read_without_grant")
                    continue
                at = _parse_iso_epoch_ms(str(r["tsServer"]))
                if g["revoke"] is not None and _parse_iso_epoch_ms(str(g["revoke"]["tsServer"])) <= at:
                    problems.append(f"access entry {r.get('seq')}: reader_read_after_revoke")
                if at < _parse_iso_epoch_ms(str(g["grant"]["periodStart"])) or at > _parse_iso_epoch_ms(str(g["grant"]["periodEnd"])):
                    problems.append(f"access entry {r.get('seq')}: reader_read_outside_period")
                scope = g["grant"].get("scope")
                if not isinstance(scope, list) or doc.get("chain_id") not in scope:
                    problems.append(f"access entry {r.get('seq')}: reader_read_out_of_scope")

    return VDRExportVerification(
        valid=len(problems) == 0,
        chain_id=str(doc.get("chain_id") or ""),
        org_id=str(doc.get("org_id") or ""),
        head_version=head_version,
        versions_checked=len(versions),
        snapshots_checked=snapshots_checked,
        disclosed_redactions=tuple(redactions),
        problems=tuple(problems),
    )
