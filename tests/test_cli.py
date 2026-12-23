import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock

from threat_inspector.cli import main
from threat_inspector.utils import parse_ghsa, parse_osv_vuln

FIXTURES = Path(__file__).parent / "fixtures"


class TestCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.nvd_data = json.loads((FIXTURES / "nvd_sample.json").read_text(encoding="utf-8"))
        self.osv_data = json.loads((FIXTURES / "osv_sample.json").read_text(encoding="utf-8"))
        self.ghsa_data = json.loads((FIXTURES / "ghsa_sample.json").read_text(encoding="utf-8"))

    def test_search_json_and_output_file(self) -> None:
        client = MagicMock()
        client.fetch_nvd.return_value = [self.nvd_data["vulnerabilities"][0]]
        client.enrich_entries.side_effect = lambda entries, **_: entries

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "report.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(
                    ["search", "openssh", "-n", "1", "-f", "json", "-o", str(out_file)],
                    client=client,
                )
            self.assertEqual(code, 0)
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(payload[0]["cve_id"], "CVE-2024-6387")

    def test_cve_subcommand(self) -> None:
        client = MagicMock()
        client.fetch_nvd.return_value = [self.nvd_data["vulnerabilities"][0]]
        client.enrich_entries.side_effect = lambda entries, **_: entries

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["cve", "CVE-2024-6387", "--no-color", "-f", "table"], client=client)
        self.assertEqual(code, 0)
        self.assertIn("CVE-2024-6387", buf.getvalue())

    def test_package_subcommand_combines_osv_and_ghsa(self) -> None:
        client = MagicMock()
        client.fetch_osv_package.return_value = [parse_osv_vuln(self.osv_data["vulns"][0])]
        client.fetch_ghsa_list.return_value = [parse_ghsa(self.ghsa_data[0])]

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(
                ["package", "requests", "-e", "PyPI", "-f", "json", "-n", "5"],
                client=client,
            )
        self.assertEqual(code, 0)
        items = json.loads(buf.getvalue())
        self.assertEqual({item["source"] for item in items}, {"OSV", "GHSA"})

    def test_ghsa_direct_lookup(self) -> None:
        client = MagicMock()
        client.fetch_ghsa.return_value = parse_ghsa(self.ghsa_data[0])

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["ghsa", "GHSA-j8r2-6x86-q33q", "--no-color"], client=client)
        self.assertEqual(code, 0)
        self.assertIn("GHSA-j8r2-6x86-q33q", buf.getvalue())
