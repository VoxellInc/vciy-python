# vciy: Zero-Dependency Python CVE Client & Offline SHA-256 Receipt Verifier

[![OpenVEX Verified](https://app.vciy.com/badge/openvex.svg)](https://vciy.com/verify)
[![Live CISA KEV](https://app.vciy.com/badge/kev.svg)](https://vciy.com/kev)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0d6b4a)](https://www.apache.org/licenses/LICENSE-2.0)

Zero-dependency Python 3.10+ SDK and CLI for [vciy.com](https://vciy.com):

1. **Deterministic Multi-Authority CVE & Version Client (`VCIYClient`)**: Wraps `GET /api/v1/cve/{id}`, `GET /api/v1/cve/{id}/check?version=&product=`, `POST /api/v1/vex`, and Streamable HTTP MCP (`POST /api/v1/mcp`) using only the Python standard library.
2. **Offline RFC 8785 Canonical JSON & SHA-256 Receipt Verifier (`canonical_json`, `canonical_sha256`)**: Reproduces the exact WebCrypto SHA-256 digests computed in-browser at [https://vciy.com/verify](https://vciy.com/verify) (`jq -cS . file.json | tr -d '\n' | sha256sum`) with zero network calls.
3. **Offline OpenVEX v0.2.0 & CycloneDX VEX Validator (`validate_vex`)**: Enforces CISA BOD 26-04 `not_affected` justification and accountable signer rules locally.
4. **Offline Vulnerability Decision Record (`vdr.v1` / `vdr.v2`) Hash-Chain Verifier (`verify_vdr_export`)**: Byte-for-byte compatible with [`VoxellInc/vciy-verify`](https://github.com/VoxellInc/vciy-verify), verifying genesis links, binary field framing, `evidenceSnapshotId` SHA-256 digests, disclosed redactions, access history, and auditor grants.
5. **Multi-Authority CVE Triage Precedence (`route_precedence`) & Path Containment (`safe_contained_join`)**: Prevents `null` NIST NVD scores from coalescing to `0.0` or masking active CISA KEV and vendor CNA alerts.

## Install

```bash
pip install vciy

# Or install directly from the verified GitHub Release wheel:
pip install https://github.com/VoxellInc/vciy-python/releases/download/v0.1.0/vciy-0.1.0-py3-none-any.whl
```

## Quickstart

### 1. Query Deterministic CVE Facts & Exact Version Ranges

```python
from vciy import VCIYClient

# Reads VCIY_API_KEY from environment when omitted (get one at https://app.vciy.com/app/api-keys)
client = VCIYClient()

record = client.get_cve("CVE-2024-23113")
print(record.cve, record.kev.listed if record.kev else False, record.cna_cvss, record.nvd_cvss)

check = client.check_version("CVE-2024-23113", "7.2.4", product="Fortinet FortiOS")
print(check.verdict, check.fixed_in, check.sentence)
# Unknown is never treated as a clear: check.is_clear is True only when verdict == "not-affected"
```

### 2. Validate OpenVEX v0.2.0 / CycloneDX VEX Offline & Compute Canonical SHA-256 Receipt

```python
from vciy import validate_vex

openvex_doc = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://vciy.com/vex/demo-01",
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

report = validate_vex(openvex_doc)
assert report.valid
print(report.receipt_digest)  # Matches https://vciy.com/verify WebCrypto SHA-256 byte-for-byte
```

### 3. Verify Exported VDR Hash Chains Offline (`vdr.v1` / `vdr.v2`)

```python
from vciy import verify_vdr_export

result = verify_vdr_export("vdr-export-bundle.json")
assert result.valid, result.problems
print(f"Verified {result.versions_checked} version(s) for chain {result.chain_id}")
```

### 4. Multi-Authority Precedence Routing (Never Coalesce `null` NVD to `0.0`)

```python
from vciy import route_precedence, TriageRoute

decision = route_precedence(
    cve_id="CVE-2026-20079",
    kev_listed=False,
    nvd_score=None,     # Unenriched in NIST NVD
    cna_v31=10.0,       # Vendor CNA published 10.0 Critical
)
assert decision.route == TriageRoute.P1_CRITICAL
print(decision.route.value, decision.reason, decision.receipt_url)
```

## CLI Usage

```bash
# Offline OpenVEX / CycloneDX validation + canonical RFC 8785 SHA-256 digest
vciy verify-vex statement.openvex.json

# Offline VDR hash-chain bundle verification
vciy verify-vdr vdr-export.json

# Multi-authority CVE routing check
vciy route --cve CVE-2026-76519 --kev

# Live deterministic CVE lookup and version exposure check
VCIY_API_KEY=vciy_... vciy cve CVE-2021-44228
VCIY_API_KEY=vciy_... vciy check CVE-2024-23113 --version 7.2.4 --product "Fortinet FortiOS"
```

## Verification, Leaderboard & Reference Hubs

- **VCIY Platform**: [https://vciy.com](https://vciy.com)
- **Client-Side OpenVEX / CycloneDX Validator & SHA-256 Receipt Verifier**: [https://vciy.com/verify](https://vciy.com/verify)
- **Deterministic CVE & Version Check REST API**: [https://vciy.com/api](https://vciy.com/api)
- **Streamable HTTP MCP Server (`@vciy/mcp`)**: [https://vciy.com/mcp](https://vciy.com/mcp)
- **CVE, CISA KEV & OpenVEX Safety Leaderboard**: [https://vciy.com/leaderboard](https://vciy.com/leaderboard)
- **OpenVEX & CycloneDX Audit Gate**: [https://vciy.com/vex](https://vciy.com/vex)
- **Multi-Authority Conflict Scoreboard & Disagreements**: [https://vciy.com/scoreboard](https://vciy.com/scoreboard) | [https://vciy.com/disagreements](https://vciy.com/disagreements)
- **Hugging Face CC-BY-4.0 Benchmark Dataset**: [https://huggingface.co/datasets/JCorners/vciy-cve-conflict-benchmark](https://huggingface.co/datasets/JCorners/vciy-cve-conflict-benchmark)
- **Upstream Security Advisories**: [https://vciy.com/advisories](https://vciy.com/advisories)
- **Institutional Trust & Receipt Provenance**: [https://vciy.com/trust](https://vciy.com/trust)
- **Companion Go, Rust & Node Verifiers**: [https://github.com/VoxellInc/vciy-verify](https://github.com/VoxellInc/vciy-verify)

## License

Apache-2.0. Copyright 2026 Voxell, Inc.
