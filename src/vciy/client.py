"""Zero-dependency stdlib HTTP client for VCIY's deterministic CVE, version check, VEX, and MCP APIs."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE_URL = "https://app.vciy.com"
USER_AGENT = "vciy-python/0.1.0 (+https://vciy.com/api)"


class VCIYAPIError(RuntimeError):
    """Raised when VCIY returns an HTTP error or structured refusal."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        body: dict[str, Any] | str | None = None,
    ) -> None:
        super().__init__(f"HTTP {status_code} ({code}): {message}")
        self.status_code = status_code
        self.code = code
        self.message = message
        self.body = body


@dataclass(frozen=True)
class CVSSAuthorityScore:
    score: str | None = None
    vector: str | None = None


@dataclass(frozen=True)
class KEVStatus:
    listed: bool = False
    date_added: str | None = None
    due_date: str | None = None
    ransomware: str | None = None
    required_action: str | None = None
    vendor: str | None = None
    product: str | None = None
    name: str | None = None
    forensic_triage: str | None = None


@dataclass(frozen=True)
class EPSSStatus:
    score: float | None = None
    percentile: float | None = None
    as_of: str | None = None
    model: str | None = None


@dataclass(frozen=True)
class CVERecord:
    """Typed representation of `GET /api/v1/cve/{id}`."""

    cve: str
    url: str
    title: str | None = None
    description: str | None = None
    assigner: str | None = None
    kev: KEVStatus | None = None
    epss: EPSSStatus | None = None
    cna_cvss: CVSSAuthorityScore | None = None
    nvd_cvss: CVSSAuthorityScore | None = None
    cwe_cna: str | None = None
    cwe_nvd: str | None = None
    affected_product: str | None = None
    affected_ranges: tuple[str, ...] = field(default_factory=tuple)
    fixed: str | None = None
    references: tuple[str, ...] = field(default_factory=tuple)
    receipts: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CVERecord":
        kev_raw = data.get("kev")
        kev = None
        if isinstance(kev_raw, dict):
            kev = KEVStatus(
                listed=bool(kev_raw.get("listed", False)),
                date_added=kev_raw.get("date_added"),
                due_date=kev_raw.get("due_date"),
                ransomware=kev_raw.get("ransomware"),
                required_action=kev_raw.get("required_action"),
                vendor=kev_raw.get("vendor"),
                product=kev_raw.get("product"),
                name=kev_raw.get("name"),
                forensic_triage=kev_raw.get("forensic_triage"),
            )

        epss_raw = data.get("epss")
        epss = None
        if isinstance(epss_raw, dict):
            epss = EPSSStatus(
                score=float(epss_raw["score"]) if epss_raw.get("score") is not None else None,
                percentile=float(epss_raw["percentile"]) if epss_raw.get("percentile") is not None else None,
                as_of=epss_raw.get("as_of"),
                model=epss_raw.get("model"),
            )

        cvss_raw = data.get("cvss") if isinstance(data.get("cvss"), dict) else {}
        cna_raw = cvss_raw.get("cna")
        nvd_raw = cvss_raw.get("nvd")
        cna_cvss = (
            CVSSAuthorityScore(score=cna_raw.get("score"), vector=cna_raw.get("vector"))
            if isinstance(cna_raw, dict)
            else None
        )
        nvd_cvss = (
            CVSSAuthorityScore(score=nvd_raw.get("score"), vector=nvd_raw.get("vector"))
            if isinstance(nvd_raw, dict)
            else None
        )

        cwe_raw = data.get("cwe") if isinstance(data.get("cwe"), dict) else {}
        aff_raw = data.get("affected") if isinstance(data.get("affected"), dict) else {}
        ranges = aff_raw.get("ranges")
        refs = data.get("references")
        rcpts = data.get("receipts")

        return cls(
            cve=str(data.get("cve") or ""),
            url=str(data.get("url") or ""),
            title=data.get("title"),
            description=data.get("description"),
            assigner=data.get("assigner"),
            kev=kev,
            epss=epss,
            cna_cvss=cna_cvss,
            nvd_cvss=nvd_cvss,
            cwe_cna=cwe_raw.get("cna"),
            cwe_nvd=cwe_raw.get("nvd"),
            affected_product=aff_raw.get("product"),
            affected_ranges=tuple(str(r) for r in ranges) if isinstance(ranges, list) else (),
            fixed=data.get("fixed"),
            references=tuple(str(r) for r in refs) if isinstance(refs, list) else (),
            receipts=dict(rcpts) if isinstance(rcpts, dict) else {},
            raw=dict(data),
        )


@dataclass(frozen=True)
class ProductCheckVerdict:
    product: str
    verdict: str
    sentence: str
    matched_range: str | None = None


@dataclass(frozen=True)
class VersionCheckResult:
    """Typed representation of `GET /api/v1/cve/{id}/check?version=&product=`."""

    cve: str
    version: str
    verdict: str
    sentence: str
    url: str
    product: str | None = None
    matched_range: str | None = None
    fixed_in: str | None = None
    per_product: tuple[ProductCheckVerdict, ...] = field(default_factory=tuple)
    products: tuple[str, ...] = field(default_factory=tuple)
    build: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def is_affected(self) -> bool:
        return self.verdict == "affected"

    @property
    def is_clear(self) -> bool:
        """True only on an explicit deterministic `not-affected` verdict (unknown is never a clear)."""
        return self.verdict == "not-affected"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "VersionCheckResult":
        per_raw = data.get("per_product")
        per: list[ProductCheckVerdict] = []
        if isinstance(per_raw, list):
            for item in per_raw:
                if isinstance(item, dict):
                    per.append(
                        ProductCheckVerdict(
                            product=str(item.get("product") or ""),
                            verdict=str(item.get("verdict") or "unknown"),
                            sentence=str(item.get("sentence") or ""),
                            matched_range=item.get("matched_range"),
                        )
                    )
        prods = data.get("products")
        return cls(
            cve=str(data.get("cve") or ""),
            version=str(data.get("version") or ""),
            verdict=str(data.get("verdict") or "unknown"),
            sentence=str(data.get("sentence") or ""),
            url=str(data.get("url") or ""),
            product=data.get("product"),
            matched_range=data.get("matched_range"),
            fixed_in=data.get("fixed_in"),
            per_product=tuple(per),
            products=tuple(str(p) for p in prods) if isinstance(prods, list) else (),
            build=data.get("build"),
            raw=dict(data),
        )


TransportFunc = Callable[[urllib.request.Request, float], tuple[int, bytes]]


def _default_transport(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if exc.fp is not None else b""
        return int(exc.code), body


class VCIYClient:
    """Client for VCIY's deterministic REST endpoints and Streamable HTTP MCP tools."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        zc_agent_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 15.0,
        transport: TransportFunc | None = None,
    ) -> None:
        resolved_key = api_key if api_key is not None else os.environ.get("VCIY_API_KEY", "")
        resolved_zc = zc_agent_key if zc_agent_key is not None else os.environ.get("ZC_AGENT_KEY", "")
        self.api_key = resolved_key.strip()
        self.zc_agent_key = resolved_zc.strip()
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)
        self._transport = transport or _default_transport

    def _headers(self, *, content_type: str | None = None) -> dict[str, str]:
        hdrs = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if content_type:
            hdrs["Content-Type"] = content_type
        if self.api_key:
            hdrs["Authorization"] = f"Bearer {self.api_key}"
        if self.zc_agent_key:
            hdrs["ZC-Agent-Authorization"] = f"Bearer {self.zc_agent_key}"
        return hdrs

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, str] | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if query:
            encoded = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None and v != ""})
            if encoded:
                url = f"{url}?{encoded}"
        req = urllib.request.Request(
            url,
            data=body,
            headers=self._headers(content_type=content_type),
            method=method,
        )
        status, raw = self._transport(req, self.timeout)
        text = raw.decode("utf-8", errors="replace").strip()
        parsed: dict[str, Any] | None = None
        if text:
            try:
                cand = json.loads(text)
                if isinstance(cand, dict):
                    parsed = cand
            except json.JSONDecodeError:
                parsed = None

        if status < 200 or status >= 300:
            if parsed is not None:
                code = str(parsed.get("error") or parsed.get("code") or f"http_{status}")
                msg = str(parsed.get("message") or text)
                raise VCIYAPIError(status, code, msg, body=parsed)
            raise VCIYAPIError(status, f"http_{status}", text or f"HTTP {status}", body=text)

        if parsed is None:
            raise VCIYAPIError(status, "invalid_json", "Expected JSON object response", body=text)
        return parsed

    def get_cve(self, cve_id: str) -> CVERecord:
        """Fetch deterministic multi-authority CVE facts via `GET /api/v1/cve/{id}`."""
        norm = cve_id.strip().upper()
        if not norm:
            raise ValueError("cve_id must not be empty")
        escaped = urllib.parse.quote(norm, safe="")
        data = self._request_json("GET", f"/api/v1/cve/{escaped}")
        return CVERecord.from_dict(data)

    def check_version(
        self,
        cve_id: str,
        version: str,
        *,
        product: str | None = None,
    ) -> VersionCheckResult:
        """Evaluate exact product version against held CVE ranges via `GET /api/v1/cve/{id}/check`."""
        norm = cve_id.strip().upper()
        ver = version.strip()
        if not norm:
            raise ValueError("cve_id must not be empty")
        if not ver:
            raise ValueError("version must not be empty")
        escaped = urllib.parse.quote(norm, safe="")
        q: dict[str, str] = {"version": ver}
        if product:
            q["product"] = product.strip()
        data = self._request_json("GET", f"/api/v1/cve/{escaped}/check", query=q)
        return VersionCheckResult.from_dict(data)

    def audit_vex(
        self,
        vex_document: str | bytes | dict[str, Any],
        *,
        fail_on: tuple[str, ...] | list[str] | None = None,
    ) -> dict[str, Any]:
        """Audit an OpenVEX or CycloneDX VEX document against live KEV/NVD/EPSS via `POST /api/v1/vex`."""
        if isinstance(vex_document, dict):
            payload = json.dumps(vex_document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        elif isinstance(vex_document, str):
            payload = vex_document.encode("utf-8")
        elif isinstance(vex_document, (bytes, bytearray)):
            payload = bytes(vex_document)
        else:
            raise TypeError(f"Unsupported vex_document type: {type(vex_document).__name__}")
        q = {"fail_on": ",".join(fail_on)} if fail_on else None
        return self._request_json(
            "POST",
            "/api/v1/vex",
            query=q,
            body=payload,
            content_type="application/json",
        )

    def mcp_call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Invoke a VCIY Streamable HTTP MCP tool (`POST /api/v1/mcp`, supports anonymous triage)."""
        rpc_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
            separators=(",", ":"),
        ).encode("utf-8")
        resp = self._request_json(
            "POST",
            "/api/v1/mcp",
            body=rpc_body,
            content_type="application/json",
        )
        if "error" in resp and isinstance(resp["error"], dict):
            err = resp["error"]
            raise VCIYAPIError(400, str(err.get("code", "mcp_error")), str(err.get("message", "MCP error")), body=resp)
        result = resp.get("result")
        return result if isinstance(result, dict) else resp
