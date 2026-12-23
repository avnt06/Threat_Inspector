import logging
import os
import time
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from threat_inspector.cache import DEFAULT_CACHE_TTL, KEV_CACHE_TTL, ResponseCache
from threat_inspector.models import AdvisoryEntry, CVEEntry, EPSSInfo, KEVInfo
from threat_inspector.utils import parse_cve, parse_ghsa, parse_osv_vuln

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
GHSA_URL = "https://api.github.com/advisories"

NVD_MAX_PAGE = 2000
DEFAULT_TIMEOUT = 15


class APIError(Exception):
    pass


class RateLimitError(APIError):
    pass


def _build_session(retries: int = 3) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        backoff_factor=1.0,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("GET", "POST"),
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def _normalize_nvd_date(value: str, end_of_day: bool = False) -> str:
    if "T" in value:
        return value
    suffix = "T23:59:59.999" if end_of_day else "T00:00:00.000"
    return f"{value}{suffix}"


def _cache_key(prefix: str, params: dict[str, Any] | str) -> str:
    if isinstance(params, str):
        return f"{prefix}:{params}"
    parts = "&".join(f"{k}={params[k]}" for k in sorted(params))
    return f"{prefix}:{parts}"


class ThreatClient:
    def __init__(
        self,
        cache: ResponseCache | None = None,
        use_cache: bool = True,
        cache_ttl: int = DEFAULT_CACHE_TTL,
        timeout: int = DEFAULT_TIMEOUT,
        session: requests.Session | None = None,
        nvd_api_key: str | None = None,
        github_token: str | None = None,
    ):
        self.session = session or _build_session()
        self.use_cache = use_cache
        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self.cache = cache if (cache is not None or not use_cache) else ResponseCache()
        self.nvd_api_key = nvd_api_key if nvd_api_key is not None else os.getenv("NVD_API_KEY")
        self.github_token = github_token if github_token is not None else os.getenv("GITHUB_TOKEN")

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        start = time.time()
        try:
            output = self.session.request(
                method,
                url,
                params=params,
                json=json_body,
                headers=headers,
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout as exc:
            raise APIError(f"Request timed out for {url}") from exc
        except requests.exceptions.ConnectionError as exc:
            raise APIError(f"Connection error while contacting {url}") from exc
        except requests.exceptions.RequestException as exc:
            raise APIError(f"Request failed: {exc}") from exc

        elapsed = round(time.time() - start, 2)
        log.debug("%s %s -> %s (%ss)", method, url, output.status_code, elapsed)

        if output.status_code == 429:
            raise RateLimitError(f"Rate limit exceeded for {url}")
        try:
            output.raise_for_status()
        except requests.exceptions.HTTPError as exc:
            raise APIError(f"HTTP {output.status_code} from {url}") from exc

        try:
            return output.json()
        except requests.exceptions.JSONDecodeError as exc:
            raise APIError(f"Invalid JSON received from {url}") from exc

    def _cached_request(
        self,
        key: str,
        method: str,
        url: str,
        *,
        ttl: int | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        if self.use_cache and self.cache is not None:
            cached = self.cache.get(key)
            if cached is not None:
                log.debug("Cache hit: %s", key)
                return cached
        data = self._request_json(method, url, params=params, json_body=json_body, headers=headers)
        if self.use_cache and self.cache is not None:
            self.cache.set(key, data, ttl=self.cache_ttl if ttl is None else ttl)
        return data

    def _nvd_headers(self) -> dict[str, str]:
        if self.nvd_api_key:
            return {"apiKey": self.nvd_api_key}
        return {}

    def _github_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        return headers

    def fetch_nvd(
        self,
        keyword: str | None = None,
        need: int = 10,
        cve_id: str | None = None,
        severity: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        if cve_id:
            params: dict[str, Any] = {"cveId": cve_id.upper()}
            key = _cache_key("nvd_cve", params)
            data = self._cached_request(
                key, "GET", NVD_URL, params=params, headers=self._nvd_headers()
            )
            return list(data.get("vulnerabilities") or [])

        results: list[dict[str, Any]] = []
        start_index = 0
        sev = severity.upper() if severity else None

        while len(results) < need:
            page_size = min(need - len(results), NVD_MAX_PAGE)
            params = {"resultsPerPage": page_size, "startIndex": start_index}
            if keyword:
                params["keywordSearch"] = keyword
            if sev:
                params["cvssV3Severity"] = sev
            if since:
                params["pubStartDate"] = _normalize_nvd_date(since, end_of_day=False)
            if until:
                params["pubEndDate"] = _normalize_nvd_date(until, end_of_day=True)

            key = _cache_key("nvd_search", params)
            data = self._cached_request(
                key, "GET", NVD_URL, params=params, headers=self._nvd_headers()
            )
            batch = data.get("vulnerabilities") or []
            if not batch:
                break
            results.extend(batch)
            total = int(data.get("totalResults", 0))
            start_index += len(batch)
            if start_index >= total:
                break

        return results[:need]

    def fetch_epss(self, cve_ids: list[str]) -> dict[str, EPSSInfo]:
        ids = sorted({cid.upper() for cid in cve_ids if cid.upper().startswith("CVE-")})
        if not ids:
            return {}

        out: dict[str, EPSSInfo] = {}
        chunk_size = 100
        for i in range(0, len(ids), chunk_size):
            chunk = ids[i : i + chunk_size]
            params = {"cve": ",".join(chunk)}
            key = _cache_key("epss", params)
            data = self._cached_request(key, "GET", EPSS_URL, params=params)
            for item in data.get("data") or []:
                cid = item.get("cve")
                if not cid:
                    continue
                try:
                    out[cid.upper()] = EPSSInfo(
                        score=float(item["epss"]),
                        percentile=float(item.get("percentile", 0.0)),
                        date=str(item.get("date", "N/A")),
                    )
                except (KeyError, ValueError, TypeError):
                    continue
        return out

    def fetch_kev_catalog(self) -> dict[str, KEVInfo]:
        data = self._cached_request("cisa_kev", "GET", KEV_URL, ttl=KEV_CACHE_TTL)
        catalog: dict[str, KEVInfo] = {}
        for item in data.get("vulnerabilities") or []:
            cid = item.get("cveID")
            if not cid:
                continue
            catalog[cid.upper()] = KEVInfo(
                date_added=str(item.get("dateAdded", "N/A")),
                due_date=str(item.get("dueDate", "N/A")),
                vendor=str(item.get("vendorProject", "N/A")),
                product=str(item.get("product", "N/A")),
                ransomware=str(item.get("knownRansomwareCampaignUse", "Unknown")),
            )
        return catalog

    def fetch_osv_package(
        self,
        package: str,
        ecosystem: str,
        version: str | None = None,
    ) -> list[AdvisoryEntry]:
        body: dict[str, Any] = {"package": {"name": package, "ecosystem": ecosystem}}
        if version:
            body["version"] = version
        key = _cache_key("osv_pkg", f"{ecosystem}:{package}:{version or ''}")
        data = self._cached_request(key, "POST", OSV_QUERY_URL, json_body=body)
        return [parse_osv_vuln(v) for v in (data.get("vulns") or [])]

    def fetch_osv_vuln(self, vuln_id: str) -> AdvisoryEntry | None:
        vid = vuln_id.strip()
        key = _cache_key("osv_vuln", vid)
        try:
            data = self._cached_request(key, "GET", f"{OSV_VULN_URL}/{vid}")
        except APIError as exc:
            log.debug("OSV lookup failed for %s: %s", vid, exc)
            return None
        return parse_osv_vuln(data) if isinstance(data, dict) else None

    def fetch_ghsa_list(
        self,
        *,
        cve_id: str | None = None,
        ecosystem: str | None = None,
        package: str | None = None,
        severity: str | None = None,
        need: int = 20,
    ) -> list[AdvisoryEntry]:
        params: dict[str, Any] = {"per_page": min(max(need, 1), 100)}
        if cve_id:
            params["cve_id"] = cve_id.upper()
        if ecosystem:
            params["ecosystem"] = ecosystem.lower()
        if package:
            params["affects"] = package
        if severity:
            params["severity"] = severity.lower()
        key = _cache_key("ghsa_list", params)
        data = self._cached_request(
            key, "GET", GHSA_URL, params=params, headers=self._github_headers()
        )
        if not isinstance(data, list):
            return []
        return [parse_ghsa(item) for item in data[:need]]

    def fetch_ghsa(self, ghsa_id: str) -> AdvisoryEntry | None:
        gid = ghsa_id.upper()
        key = _cache_key("ghsa", gid)
        try:
            data = self._cached_request(
                key, "GET", f"{GHSA_URL}/{gid}", headers=self._github_headers()
            )
        except APIError as exc:
            log.debug("GHSA lookup failed for %s: %s", gid, exc)
            return None
        return parse_ghsa(data) if isinstance(data, dict) else None

    def enrich_entries(
        self,
        entries: list[CVEEntry],
        *,
        with_epss: bool = True,
        with_kev: bool = True,
        with_ghsa: bool = False,
        with_osv: bool = False,
    ) -> list[CVEEntry]:
        cve_ids = [entry.cve_id for entry in entries if entry.cve_id != "N/A"]
        if not cve_ids:
            return entries

        if with_epss:
            try:
                epss_map = self.fetch_epss(cve_ids)
                for entry in entries:
                    entry.epss = epss_map.get(entry.cve_id.upper())
            except APIError as exc:
                log.warning("EPSS enrichment skipped: %s", exc)

        if with_kev:
            try:
                kev_map = self.fetch_kev_catalog()
                for entry in entries:
                    entry.kev = kev_map.get(entry.cve_id.upper())
            except APIError as exc:
                log.warning("CISA KEV enrichment skipped: %s", exc)

        if with_ghsa:
            for entry in entries:
                try:
                    advisories = self.fetch_ghsa_list(cve_id=entry.cve_id, need=5)
                    entry.ghsa_ids = [a.advisory_id for a in advisories if a.advisory_id != "N/A"]
                except APIError as exc:
                    log.warning("GHSA enrichment skipped for %s: %s", entry.cve_id, exc)

        if with_osv:
            for entry in entries:
                vuln = self.fetch_osv_vuln(entry.cve_id)
                if vuln and vuln.advisory_id != "N/A":
                    entry.osv_ids = [vuln.advisory_id]
                    for alias in vuln.aliases:
                        if alias.startswith("GHSA-") and alias not in entry.ghsa_ids:
                            entry.ghsa_ids.append(alias)

        return entries


def fetch(keyword: str, need: int) -> list[CVEEntry]:
    client = ThreatClient()
    raw = client.fetch_nvd(keyword=keyword, need=need)
    entries = [parse_cve(v["cve"]) for v in raw if v.get("cve")]
    return client.enrich_entries(entries)
