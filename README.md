# Threat Inspector

Threat Inspector is an installable Python CLI tool for searching and triaging vulnerabilities across multiple threat intelligence feeds:

- **NVD API 2.0** (CVSS v4.0 / v3.1 / v3.0 / v2 with `Primary` preference, CWEs, CPEs, pagination)
- **FIRST EPSS** (exploitation probability and percentile)
- **CISA KEV** (actively exploited vulnerabilities catalog)
- **OSV API v1** (package and vulnerability lookups)
- **GitHub Advisory Database** (REST API lookup and filtering)

---

## Screenshot

<p align="center">
  <img src="screenshot.png" alt="Threat Inspector Output" width="900">
</p>

---

## Features

- Scriptable CLI (`search`, `cve`, `package`, `ghsa`, `cache clear`) plus interactive fallback when run with no arguments
- Multi-source enrichment (EPSS, CISA KEV, OSV, GHSA)
- Output formats: `card`, `table`, `json`, `csv`, and `markdown` (stdout or `-o` file)
- Automatic retries with exponential backoff for HTTP `429` and `5xx` responses
- Local SQLite response cache with TTL (default 1h for queries, 24h for CISA KEV)
- Optional API keys via environment variables (`NVD_API_KEY`, `GITHUB_TOKEN`)
- Unit test suite using saved JSON fixtures and mocked HTTP responses
- GitHub Actions CI (`ruff`, `mypy`, `pytest`) and `Dockerfile`

---

## Installation

```bash
git clone https://github.com/avnt06/Threat_Inspector.git
cd Threat_Inspector
pip install -e .
```

For development tools (`pytest`, `ruff`, `mypy`):

```bash
pip install -e ".[dev]"
```

Optional environment variables for higher rate limits:

```bash
export NVD_API_KEY="your-nvd-key"
export GITHUB_TOKEN="your-github-token"
```

---

## Usage

Search NVD by keyword:

```bash
threat-inspector search openssh -n 5 --severity HIGH -f table
threat-inspector search log4j --since 2024-01-01 --kev-only -f json -o report.json
```

Inspect a single CVE with EPSS, CISA KEV, OSV, and GHSA enrichment:

```bash
threat-inspector cve CVE-2024-6387
```

Query OSV and GitHub Advisories for a package:

```bash
threat-inspector package requests -e PyPI --ver 2.30.0
threat-inspector package lodash -e npm --source osv -f markdown
```

Search or fetch GitHub Security Advisories directly:

```bash
threat-inspector ghsa GHSA-j8r2-6x86-q33q
threat-inspector ghsa -e pip --severity critical -n 10 -f table
```

Clear the local SQLite cache:

```bash
threat-inspector cache clear
```

Run interactively (classic prompt):

```bash
threat-inspector
```

### Docker

```bash
docker build -t threat-inspector .
docker run --rm -e NVD_API_KEY="$NVD_API_KEY" threat-inspector cve CVE-2024-6387
```

---

## Project Structure

```text
Threat_Inspector/
├── .github/workflows/ci.yml
├── Dockerfile
├── pyproject.toml
├── requirements.txt
├── src/threat_inspector/
│   ├── __init__.py
│   ├── __main__.py
│   ├── api.py          # NVD, EPSS, KEV, OSV, GHSA clients + retry/backoff
│   ├── banner.py
│   ├── cache.py        # SQLite TTL cache
│   ├── cli.py          # argparse CLI + interactive fallback
│   ├── display.py      # card, table, json, csv, markdown renderers
│   ├── models.py       # CVEEntry, CVSSMetric, EPSSInfo, KEVInfo, AdvisoryEntry
│   └── utils.py        # CVSS/CWE/CPE/OSV/GHSA parsers
└── tests/
    ├── fixtures/
    ├── test_api.py
    ├── test_cache.py
    ├── test_cli.py
    ├── test_display.py
    └── test_utils.py
```

---

## Running Checks

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

With dev dependencies installed:

```bash
ruff check src tests
mypy src
pytest -v
```

---

## Disclaimer

Threat Inspector is intended for educational and authorized security research purposes. Always verify findings against official vendor advisories before making production decisions.

## Author

**Avneet Singh** — [datrax.io](https://github.com/avnt06)

## License

MIT License
