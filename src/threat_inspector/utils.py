from typing import Any

from threat_inspector.models import AdvisoryEntry, CVEEntry, CVSSMetric

METRIC_ORDER = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def format_date(raw: str | None) -> str:
    if not raw:
        return "N/A"
    return raw.split("T", 1)[0]


def _get_primary_metric(cve: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    metrics = cve.get("metrics") or {}
    for key in METRIC_ORDER:
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        return key, primary
    return None, None


def get_attack_vector(cve: dict[str, Any]) -> str:
    key, metric = _get_primary_metric(cve)
    if metric is None:
        return "N/A"
    cvss_data = metric.get("cvssData") or {}
    if key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        attvec = cvss_data.get("attackVector", "N/A")
    elif key == "cvssMetricV2":
        attvec = cvss_data.get("accessVector", "N/A")
    else:
        attvec = "N/A"
    return str(attvec)


def get_attack_severity(cve: dict[str, Any]) -> str:
    key, metric = _get_primary_metric(cve)
    if metric is None:
        return "N/A"
    cvss_data = metric.get("cvssData") or {}
    if key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        svrty = cvss_data.get("baseSeverity", "N/A")
    elif key == "cvssMetricV2":
        svrty = metric.get("baseSeverity", "N/A")
    else:
        svrty = "N/A"
    return str(svrty)


def get_exploitability_score(cve: dict[str, Any]) -> float | str:
    _, metric = _get_primary_metric(cve)
    if metric is None:
        return "N/A"
    explscore = metric.get("exploitabilityScore", "N/A")
    return explscore


def get_impact_score(cve: dict[str, Any]) -> float | str:
    _, metric = _get_primary_metric(cve)
    if metric is None:
        return "N/A"
    impactscore = metric.get("impactScore", "N/A")
    return impactscore


def get_cvss_score(cve: dict[str, Any]) -> float | str:
    _, metric = _get_primary_metric(cve)
    if metric is None:
        return "N/A"
    score = (metric.get("cvssData") or {}).get("baseScore", "N/A")
    return score


def get_cvss_metric(cve: dict[str, Any]) -> CVSSMetric:
    key, metric = _get_primary_metric(cve)
    if metric is None or key is None:
        return CVSSMetric()
    cvss_data = metric.get("cvssData") or {}
    return CVSSMetric(
        version=str(cvss_data.get("version", key.replace("cvssMetricV", ""))),
        source=str(metric.get("source", "N/A")),
        metric_type=str(metric.get("type", "N/A")),
        score=cvss_data.get("baseScore", "N/A"),
        attvec=get_attack_vector(cve),
        svrty=get_attack_severity(cve),
        explscore=get_exploitability_score(cve),
        impactscore=get_impact_score(cve),
        vector=str(cvss_data.get("vectorString", "N/A")),
    )


def get_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions") or []
    if not descriptions:
        return "N/A"
    return str(
        next(
            (d.get("value", "N/A") for d in descriptions if d.get("lang") == "en"),
            descriptions[0].get("value", "N/A"),
        )
    )


def get_cwes(cve: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            value = desc.get("value")
            if desc.get("lang") == "en" and value and value not in found:
                found.append(value)
    return found


def get_cpes(cve: dict[str, Any], limit: int = 10) -> list[str]:
    found: list[str] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria")
                if match.get("vulnerable", True) and criteria and criteria not in found:
                    found.append(criteria)
                    if len(found) >= limit:
                        return found
    return found


def parse_cve(cve: dict[str, Any]) -> CVEEntry:
    refs = [ref["url"] for ref in (cve.get("references") or []) if ref.get("url")]
    return CVEEntry(
        cve_id=str(cve.get("id", "N/A")),
        cvss=get_cvss_metric(cve),
        published=format_date(cve.get("published")),
        last_modified=format_date(cve.get("lastModified")),
        status=str(cve.get("vulnStatus", "N/A")),
        source=str(cve.get("sourceIdentifier", "N/A")),
        description=get_description(cve),
        references=refs,
        cwes=get_cwes(cve),
        cpes=get_cpes(cve),
    )


def parse_osv_vuln(vuln: dict[str, Any]) -> AdvisoryEntry:
    packages: list[str] = []
    for item in vuln.get("affected") or []:
        pkg = item.get("package") or {}
        name = pkg.get("name")
        eco = pkg.get("ecosystem")
        if name:
            label = f"{eco}:{name}" if eco else name
            if label not in packages:
                packages.append(label)

    db_specific = vuln.get("database_specific") or {}
    svrty = str(db_specific.get("severity") or "N/A").upper()
    score: float | str = "N/A"
    for sev in vuln.get("severity") or []:
        if sev.get("score"):
            score = sev["score"]
            break

    refs = [ref["url"] for ref in (vuln.get("references") or []) if ref.get("url")]
    vuln_id = str(vuln.get("id", "N/A"))
    cwes = list(db_specific.get("cwe_ids") or [])

    return AdvisoryEntry(
        source="OSV",
        advisory_id=vuln_id,
        aliases=list(vuln.get("aliases") or []),
        summary=str(vuln.get("summary") or vuln.get("details") or "N/A").strip(),
        severity=svrty,
        score=score,
        published=format_date(vuln.get("published")),
        modified=format_date(vuln.get("modified")),
        packages=packages,
        cwes=cwes,
        references=refs,
        url=f"https://osv.dev/vulnerability/{vuln_id}" if vuln_id != "N/A" else "N/A",
    )


def parse_ghsa(item: dict[str, Any]) -> AdvisoryEntry:
    packages: list[str] = []
    for vuln in item.get("vulnerabilities") or []:
        pkg = vuln.get("package") or {}
        name = pkg.get("name")
        eco = pkg.get("ecosystem")
        rng = vuln.get("vulnerable_version_range")
        patched = vuln.get("first_patched_version")
        if name:
            label = f"{eco}:{name}" if eco else name
            if rng:
                label = f"{label} ({rng})"
            if patched:
                label = f"{label} [fix: {patched}]"
            packages.append(label)

    cvss = item.get("cvss") or {}
    raw_score = cvss.get("score")
    if isinstance(raw_score, (float, int)):
        score: float | str = float(raw_score)
    elif isinstance(raw_score, str):
        score = raw_score
    else:
        score = "N/A"
    cwes = [c["cwe_id"] for c in (item.get("cwes") or []) if c.get("cwe_id")]
    refs = [r for r in (item.get("references") or []) if isinstance(r, str)]
    aliases = [item["cve_id"]] if item.get("cve_id") else []

    return AdvisoryEntry(
        source="GHSA",
        advisory_id=str(item.get("ghsa_id", "N/A")),
        aliases=aliases,
        summary=str(item.get("summary") or item.get("description") or "N/A").strip(),
        severity=str(item.get("severity") or "N/A").upper(),
        score=score,
        published=format_date(item.get("published_at")),
        modified=format_date(item.get("updated_at")),
        packages=packages,
        cwes=cwes,
        references=refs,
        url=str(item.get("html_url") or "N/A"),
    )
