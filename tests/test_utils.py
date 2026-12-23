import json
import unittest
from pathlib import Path

from threat_inspector.utils import (
    format_date,
    get_attack_severity,
    get_attack_vector,
    get_cpes,
    get_cvss_score,
    get_cwes,
    get_description,
    get_exploitability_score,
    get_impact_score,
    parse_cve,
    parse_ghsa,
    parse_osv_vuln,
)

FIXTURES = Path(__file__).parent / "fixtures"


class TestUtils(unittest.TestCase):
    def setUp(self) -> None:
        self.nvd = json.loads((FIXTURES / "nvd_sample.json").read_text(encoding="utf-8"))
        self.cves = {v["cve"]["id"]: v["cve"] for v in self.nvd["vulnerabilities"]}

    def test_prefers_primary_metric_over_secondary(self) -> None:
        cve = self.cves["CVE-2024-6387"]
        self.assertEqual(get_cvss_score(cve), 8.1)
        self.assertEqual(get_attack_vector(cve), "NETWORK")
        self.assertEqual(get_attack_severity(cve), "HIGH")
        self.assertEqual(get_exploitability_score(cve), 2.2)
        self.assertEqual(get_impact_score(cve), 5.9)

    def test_cvss_v40(self) -> None:
        cve = self.cves["CVE-2025-0001"]
        entry = parse_cve(cve)
        self.assertEqual(entry.cvss.version, "4.0")
        self.assertEqual(entry.cvss.score, 9.3)
        self.assertEqual(entry.cvss.attvec, "NETWORK")
        self.assertEqual(entry.cvss.svrty, "CRITICAL")
        self.assertEqual(entry.cvss.explscore, "N/A")
        self.assertEqual(entry.cvss.impactscore, "N/A")

    def test_cvss_v30(self) -> None:
        cve = self.cves["CVE-2019-0001"]
        self.assertEqual(get_attack_vector(cve), "ADJACENT_NETWORK")
        self.assertEqual(get_attack_severity(cve), "MEDIUM")
        self.assertEqual(get_cvss_score(cve), 6.5)

    def test_cvss_v2(self) -> None:
        cve = self.cves["CVE-2010-0001"]
        self.assertEqual(get_attack_vector(cve), "NETWORK")
        self.assertEqual(get_attack_severity(cve), "HIGH")
        self.assertEqual(get_cvss_score(cve), 7.5)
        self.assertEqual(get_exploitability_score(cve), 10.0)
        self.assertEqual(get_impact_score(cve), 6.4)

    def test_missing_fields_return_na(self) -> None:
        cve = self.cves["CVE-2026-9999"]
        entry = parse_cve(cve)
        self.assertEqual(entry.cvss.score, "N/A")
        self.assertEqual(entry.cvss.attvec, "N/A")
        self.assertEqual(entry.cvss.svrty, "N/A")
        self.assertEqual(entry.published, "N/A")
        self.assertEqual(entry.description, "N/A")
        self.assertEqual(entry.references, [])

    def test_english_description_preferred(self) -> None:
        cve = self.cves["CVE-2024-6387"]
        self.assertEqual(get_description(cve), "Signal handler race condition in OpenSSH server.")

    def test_cwes_and_cpes(self) -> None:
        cve = self.cves["CVE-2024-6387"]
        self.assertEqual(get_cwes(cve), ["CWE-362"])
        self.assertEqual(get_cpes(cve), ["cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"])

    def test_format_date(self) -> None:
        self.assertEqual(format_date("2024-07-01T14:15:00.000"), "2024-07-01")
        self.assertEqual(format_date(None), "N/A")

    def test_parse_osv_vuln(self) -> None:
        data = json.loads((FIXTURES / "osv_sample.json").read_text(encoding="utf-8"))
        entry = parse_osv_vuln(data["vulns"][0])
        self.assertEqual(entry.source, "OSV")
        self.assertEqual(entry.advisory_id, "GHSA-j8r2-6x86-q33q")
        self.assertIn("CVE-2023-32681", entry.aliases)
        self.assertEqual(entry.severity, "MODERATE")
        self.assertEqual(entry.packages, ["PyPI:requests"])
        self.assertEqual(entry.cwes, ["CWE-200"])

    def test_parse_ghsa(self) -> None:
        data = json.loads((FIXTURES / "ghsa_sample.json").read_text(encoding="utf-8"))
        entry = parse_ghsa(data[0])
        self.assertEqual(entry.source, "GHSA")
        self.assertEqual(entry.advisory_id, "GHSA-j8r2-6x86-q33q")
        self.assertEqual(entry.aliases, ["CVE-2023-32681"])
        self.assertEqual(entry.severity, "MEDIUM")
        self.assertEqual(entry.score, 6.1)
        self.assertEqual(entry.cwes, ["CWE-200"])
        self.assertIn("fix: 2.31.0", entry.packages[0])
