
def _get_primary_metric(cve):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            return key, metrics[key][0]
    return None, None


def get_attack_vector(cve):
    key, metric = _get_primary_metric(cve)
    if key in ("cvssMetricV31", "cvssMetricV30"):
        return (metric.get("cvssData") or {}).get("attackVector", "N/A")
    if key == "cvssMetricV2":
        return (metric.get("cvssData") or {}).get("accessVector", "N/A")
    return "N/A"


def get_attack_severity(cve):
    key, metric = _get_primary_metric(cve)
    if key in ("cvssMetricV31", "cvssMetricV30"):
        return (metric.get("cvssData") or {}).get("baseSeverity", "N/A")
    if key == "cvssMetricV2":
        return metric.get("baseSeverity", "N/A")
    return "N/A"


def get_exploitablity_score(cve):
    _, metric = _get_primary_metric(cve)
    if metric is not None:
        return metric.get("exploitabilityScore", "N/A")
    return "N/A"


def get_impact_score(cve):
    _, metric = _get_primary_metric(cve)
    if metric is not None:
        return metric.get("impactScore", "N/A")
    return "N/A"


def get_cvss_score(cve):
    _, metric = _get_primary_metric(cve)
    if metric is not None:
        return (metric.get("cvssData") or {}).get("baseScore", "N/A")
    return "N/A"