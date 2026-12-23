import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import requests

from threat_inspector.api import APIError, RateLimitError, ThreatClient
from threat_inspector.cache import ResponseCache
from threat_inspector.utils import parse_cve

FIXTURES = Path(__file__).parent / "fixtures"


def _mock_response(payload: object, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    if status_code >= 400:
        resp.raise_for_status.side_effect = requests.exceptions.HTTPError(response=resp)
    return resp


class TestThreatClient(unittest.TestCase):
    def setUp(self) -> None:
        self.nvd_data = json.loads((FIXTURES / "nvd_sample.json").read_text(encoding="utf-8"))
        self.epss_data = json.loads((FIXTURES / "epss_sample.json").read_text(encoding="utf-8"))
        self.kev_data = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
        self.osv_data = json.loads((FIXTURES / "osv_sample.json").read_text(encoding="utf-8"))
        self.ghsa_data = json.loads((FIXTURES / "ghsa_sample.json").read_text(encoding="utf-8"))

    def test_nvd_pagination_and_api_key_header(self) -> None:
        page1 = {
            "totalResults": 2,
            "vulnerabilities": [self.nvd_data["vulnerabilities"][0]],
        }
        page2 = {
            "totalResults": 2,
            "vulnerabilities": [self.nvd_data["vulnerabilities"][1]],
        }
        session = MagicMock()
        session.request.side_effect = [_mock_response(page1), _mock_response(page2)]
        client = ThreatClient(use_cache=False, session=session, nvd_api_key="test-key")

        results = client.fetch_nvd(keyword="openssh", need=2, since="2024-01-01")
        self.assertEqual(len(results), 2)
        first_call = session.request.call_args_list[0].kwargs
        self.assertEqual(first_call["headers"], {"apiKey": "test-key"})
        self.assertEqual(first_call["params"]["pubStartDate"], "2024-01-01T00:00:00.000")
        second_call = session.request.call_args_list[1].kwargs
        self.assertEqual(second_call["params"]["startIndex"], 1)

    def test_cache_prevents_second_http_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = ResponseCache(Path(tmp) / "cache.db")
            session = MagicMock()
            session.request.return_value = _mock_response(self.nvd_data)
            client = ThreatClient(cache=cache, use_cache=True, session=session)

            r1 = client.fetch_nvd(cve_id="CVE-2024-6387")
            r2 = client.fetch_nvd(cve_id="CVE-2024-6387")
            self.assertEqual(len(r1), len(r2))
            self.assertEqual(session.request.call_count, 1)

    def test_rate_limit_and_http_error(self) -> None:
        session = MagicMock()
        session.request.return_value = _mock_response({}, status_code=429)
        client = ThreatClient(use_cache=False, session=session)
        with self.assertRaises(RateLimitError):
            client.fetch_nvd(keyword="test", need=1)

        session.request.return_value = _mock_response({}, status_code=500)
        with self.assertRaises(APIError):
            client.fetch_nvd(keyword="test", need=1)

    def test_timeout_raises_api_error(self) -> None:
        session = MagicMock()
        session.request.side_effect = requests.exceptions.Timeout()
        client = ThreatClient(use_cache=False, session=session)
        with self.assertRaises(APIError):
            client.fetch_nvd(keyword="test", need=1)

    def test_enrichment_epss_kev_osv_ghsa(self) -> None:
        session = MagicMock()
        session.request.side_effect = [
            _mock_response(self.epss_data),
            _mock_response(self.kev_data),
            _mock_response(self.ghsa_data),
            _mock_response(self.osv_data["vulns"][0]),
        ]
        client = ThreatClient(use_cache=False, session=session, github_token="ghp_test")
        entry = parse_cve(self.nvd_data["vulnerabilities"][0]["cve"])
        client.enrich_entries(
            [entry], with_epss=True, with_kev=True, with_ghsa=True, with_osv=True
        )

        self.assertIsNotNone(entry.epss)
        assert entry.epss is not None
        self.assertAlmostEqual(entry.epss.score, 0.9412)
        self.assertIsNotNone(entry.kev)
        self.assertEqual(entry.osv_ids, ["GHSA-j8r2-6x86-q33q"])
        self.assertEqual(entry.ghsa_ids, ["GHSA-j8r2-6x86-q33q"])

        ghsa_headers = session.request.call_args_list[2].kwargs["headers"]
        self.assertEqual(ghsa_headers["Authorization"], "Bearer ghp_test")

    def test_osv_package_query(self) -> None:
        session = MagicMock()
        session.request.return_value = _mock_response(self.osv_data)
        client = ThreatClient(use_cache=False, session=session)
        advisories = client.fetch_osv_package("requests", "PyPI", version="2.30.0")
        self.assertEqual(len(advisories), 1)
        self.assertEqual(advisories[0].source, "OSV")
        body = session.request.call_args.kwargs["json"]
        self.assertEqual(body["package"], {"name": "requests", "ecosystem": "PyPI"})
        self.assertEqual(body["version"], "2.30.0")
