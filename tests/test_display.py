import json
import unittest
from pathlib import Path

from threat_inspector.display import render_advisories, render_cves
from threat_inspector.models import EPSSInfo, KEVInfo
from threat_inspector.utils import parse_cve, parse_ghsa

FIXTURES = Path(__file__).parent / "fixtures"


class TestDisplay(unittest.TestCase):
    def setUp(self) -> None:
        nvd = json.loads((FIXTURES / "nvd_sample.json").read_text(encoding="utf-8"))
        self.entry = parse_cve(nvd["vulnerabilities"][0]["cve"])
        self.entry.epss = EPSSInfo(score=0.9412, percentile=0.9985, date="2026-12-20")
        self.entry.kev = KEVInfo(date_added="2024-07-02", ransomware="Unknown")
        ghsa = json.loads((FIXTURES / "ghsa_sample.json").read_text(encoding="utf-8"))
        self.advisory = parse_ghsa(ghsa[0])

    def test_render_cve_formats(self) -> None:
        card = render_cves([self.entry], fmt="card", use_color=False)
        self.assertIn("CVE-2024-6387", card)
        self.assertIn("CWE-362", card)
        self.assertIn("0.9412", card)
        self.assertIn("YES (added 2024-07-02", card)

        table = render_cves([self.entry], fmt="table", use_color=False)
        self.assertIn("CVE ID", table)
        self.assertIn("CVE-2024-6387", table)

        as_json = json.loads(render_cves([self.entry], fmt="json"))
        self.assertEqual(as_json[0]["cve_id"], "CVE-2024-6387")
        self.assertEqual(as_json[0]["cvss"]["score"], 8.1)

        as_csv = render_cves([self.entry], fmt="csv")
        self.assertTrue(as_csv.startswith("cve_id,cvss_version"))
        self.assertIn("CVE-2024-6387", as_csv)

        as_md = render_cves([self.entry], fmt="markdown")
        self.assertIn("| CVE-2024-6387 | 8.1 | HIGH |", as_md)

    def test_render_advisory_formats(self) -> None:
        card = render_advisories([self.advisory], fmt="card", use_color=False)
        self.assertIn("GHSA-j8r2-6x86-q33q", card)

        table = render_advisories([self.advisory], fmt="table", use_color=False)
        self.assertIn("GHSA-j8r2-6x86-q33q", table)

        as_json = json.loads(render_advisories([self.advisory], fmt="json"))
        self.assertEqual(as_json[0]["source"], "GHSA")

        as_csv = render_advisories([self.advisory], fmt="csv")
        self.assertIn("advisory_id,source", as_csv)

        as_md = render_advisories([self.advisory], fmt="markdown")
        self.assertIn("| GHSA-j8r2-6x86-q33q | GHSA |", as_md)
