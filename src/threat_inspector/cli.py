import argparse
import logging
import sys
from pathlib import Path
from typing import Sequence

from threat_inspector import __version__
from threat_inspector.api import APIError, ThreatClient
from threat_inspector.banner import banner
from threat_inspector.cache import DEFAULT_CACHE_TTL, ResponseCache
from threat_inspector.display import render_advisories, render_cves, should_use_color
from threat_inspector.utils import parse_cve

FORMAT_CHOICES = ("card", "table", "json", "csv", "markdown")
SEVERITY_CHOICES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

GHSA_ECOSYSTEM_MAP = {
    "pypi": "pip",
    "pip": "pip",
    "npm": "npm",
    "maven": "maven",
    "go": "go",
    "crates.io": "rust",
    "rust": "rust",
    "rubygems": "rubygems",
    "nuget": "nuget",
    "packagist": "composer",
    "composer": "composer",
}

OSV_ECOSYSTEM_MAP = {
    "pip": "PyPI",
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "go": "Go",
    "rust": "crates.io",
    "crates.io": "crates.io",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
    "composer": "Packagist",
    "packagist": "Packagist",
}


def _configure_logging(verbose: bool, quiet: bool) -> None:
    if quiet:
        level = logging.ERROR
    elif verbose:
        level = logging.DEBUG
    else:
        level = logging.WARNING
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def _write_output(rendered: str, output_path: str | None) -> None:
    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered + "\n", encoding="utf-8")
        print(f"[+] Wrote output to {path}")
    else:
        print(rendered)


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return value


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-f",
        "--format",
        dest="fmt",
        choices=FORMAT_CHOICES,
        default="card",
        help="output format (default: card)",
    )
    parser.add_argument("-o", "--output", help="write output to file")
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="disable ANSI colors",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat-inspector",
        description=(
            "Search and triage CVEs across NVD 2.0, EPSS, CISA KEV, "
            "OSV, and GitHub Advisories."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="disable ANSI colors",
    )
    parser.add_argument("--no-cache", action="store_true", help="bypass local SQLite cache")
    parser.add_argument(
        "--cache-ttl",
        type=_positive_int,
        default=DEFAULT_CACHE_TTL,
        help="cache TTL in seconds (default: 3600)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress warnings and banner")

    sub = parser.add_subparsers(dest="command")

    p_search = sub.add_parser("search", help="search CVEs in NVD by keyword")
    p_search.add_argument("keyword", help="keyword to search")
    p_search.add_argument(
        "-n", "--limit", dest="need", type=_positive_int, default=10, help="number of results"
    )
    p_search.add_argument(
        "-s", "--severity", type=str.upper, choices=SEVERITY_CHOICES, help="filter by CVSS severity"
    )
    p_search.add_argument("--since", help="published start date (YYYY-MM-DD)")
    p_search.add_argument("--until", help="published end date (YYYY-MM-DD)")
    p_search.add_argument("--kev-only", action="store_true", help="only show CISA KEV matches")
    p_search.add_argument("--no-epss", action="store_true", help="skip EPSS enrichment")
    p_search.add_argument("--no-kev", action="store_true", help="skip CISA KEV enrichment")
    p_search.add_argument("--with-osv", action="store_true", help="cross-check IDs in OSV")
    p_search.add_argument("--with-ghsa", action="store_true", help="cross-check IDs in GHSA")
    _add_output_args(p_search)

    p_cve = sub.add_parser("cve", help="inspect a single CVE ID with full enrichment")
    p_cve.add_argument("cve_id", help="CVE identifier (e.g. CVE-2024-6387)")
    p_cve.add_argument("--no-epss", action="store_true", help="skip EPSS lookup")
    p_cve.add_argument("--no-kev", action="store_true", help="skip CISA KEV lookup")
    p_cve.add_argument("--no-osv", action="store_true", help="skip OSV lookup")
    p_cve.add_argument("--no-ghsa", action="store_true", help="skip GitHub Advisory lookup")
    _add_output_args(p_cve)

    p_pkg = sub.add_parser("package", help="query OSV and/or GitHub Advisories by package")
    p_pkg.add_argument("package", help="package name (e.g. requests, lodash)")
    p_pkg.add_argument("-e", "--ecosystem", required=True, help="ecosystem (e.g. PyPI, npm, Go)")
    p_pkg.add_argument("--ver", dest="pkg_version", help="specific package version (OSV only)")
    p_pkg.add_argument(
        "--source", choices=("osv", "ghsa", "both"), default="both", help="data source"
    )
    p_pkg.add_argument("-s", "--severity", type=str.upper, choices=SEVERITY_CHOICES)
    p_pkg.add_argument("-n", "--limit", dest="need", type=_positive_int, default=20)
    _add_output_args(p_pkg)

    p_ghsa = sub.add_parser("ghsa", help="lookup or filter GitHub Security Advisories")
    p_ghsa.add_argument("ghsa_id", nargs="?", help="specific GHSA ID (e.g. GHSA-jfh8-c2jp-5v3q)")
    p_ghsa.add_argument("--cve", dest="cve_id", help="filter by CVE ID")
    p_ghsa.add_argument("-e", "--ecosystem", help="ecosystem (pip, npm, go, rust, ...)")
    p_ghsa.add_argument("--package", help="affected package name")
    p_ghsa.add_argument("-s", "--severity", type=str.upper, choices=SEVERITY_CHOICES)
    p_ghsa.add_argument("-n", "--limit", dest="need", type=_positive_int, default=20)
    _add_output_args(p_ghsa)

    p_cache = sub.add_parser("cache", help="manage local SQLite cache")
    cache_sub = p_cache.add_subparsers(dest="cache_action", required=True)
    cache_sub.add_parser("clear", help="clear all cached responses")

    return parser


def _run_interactive(client: ThreatClient, use_color: bool) -> int:
    print(banner)
    while True:
        keyword = input("Enter the keyword for search: ").strip()
        if keyword:
            break
        print("Error: Keyword cannot be empty. Try again.")
    while True:
        try:
            need = int(input("Enter a number greater than zero: "))
            if need <= 0:
                print("Error: The number must be greater than zero. Try again.")
                continue
            break
        except ValueError:
            print("Error: Invalid input. Please enter a valid integer.")

    raw = client.fetch_nvd(keyword=keyword, need=need)
    entries = [parse_cve(v["cve"]) for v in raw if v.get("cve")]
    if not entries:
        print("\n[-] No vulnerabilities found.")
        return 0
    client.enrich_entries(entries, with_epss=True, with_kev=True)
    print(render_cves(entries, fmt="card", use_color=use_color))
    return 0


def main(argv: Sequence[str] | None = None, client: ThreatClient | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose, args.quiet)
    use_color = should_use_color(args.no_color)

    if args.command == "cache":
        if args.cache_action == "clear":
            cache = client.cache if (client and client.cache) else ResponseCache()
            removed = cache.clear()
            print(f"[+] Cleared {removed} cached entries.")
            return 0

    active_client = client or ThreatClient(
        use_cache=not args.no_cache,
        cache_ttl=args.cache_ttl,
    )

    try:
        if args.command is None:
            return _run_interactive(active_client, use_color)

        show_banner = (
            not args.quiet
            and not args.output
            and args.fmt in ("card", "table")
            and sys.stdout.isatty()
        )
        if show_banner:
            print(banner)

        if args.command == "search":
            keyword = args.keyword.strip()
            if not keyword:
                print("[-] Keyword cannot be empty.", file=sys.stderr)
                return 2
            raw = active_client.fetch_nvd(
                keyword=keyword,
                need=args.need,
                severity=args.severity,
                since=args.since,
                until=args.until,
            )
            entries = [parse_cve(v["cve"]) for v in raw if v.get("cve")]
            if args.severity:
                entries = [
                    e for e in entries if e.cvss.svrty.upper() == args.severity.upper()
                ]
            active_client.enrich_entries(
                entries,
                with_epss=not args.no_epss,
                with_kev=not args.no_kev or args.kev_only,
                with_osv=args.with_osv,
                with_ghsa=args.with_ghsa,
            )
            if args.kev_only:
                entries = [e for e in entries if e.kev is not None]
            if not entries:
                print("[-] No vulnerabilities found.")
                return 0
            out_color = use_color and not args.output
            _write_output(render_cves(entries, fmt=args.fmt, use_color=out_color), args.output)
            return 0

        if args.command == "cve":
            raw = active_client.fetch_nvd(cve_id=args.cve_id)
            entries = [parse_cve(v["cve"]) for v in raw if v.get("cve")]
            if not entries:
                print(f"[-] CVE not found: {args.cve_id}")
                return 0
            active_client.enrich_entries(
                entries,
                with_epss=not args.no_epss,
                with_kev=not args.no_kev,
                with_osv=not args.no_osv,
                with_ghsa=not args.no_ghsa,
            )
            out_color = use_color and not args.output
            _write_output(render_cves(entries, fmt=args.fmt, use_color=out_color), args.output)
            return 0

        if args.command == "package":
            advisories = []
            eco_key = args.ecosystem.lower()
            if args.source in ("osv", "both"):
                osv_eco = OSV_ECOSYSTEM_MAP.get(eco_key, args.ecosystem)
                advisories.extend(
                    active_client.fetch_osv_package(
                        args.package, osv_eco, version=args.pkg_version
                    )
                )
            if args.source in ("ghsa", "both"):
                ghsa_eco = GHSA_ECOSYSTEM_MAP.get(eco_key, eco_key)
                advisories.extend(
                    active_client.fetch_ghsa_list(
                        ecosystem=ghsa_eco,
                        package=args.package,
                        severity=args.severity,
                        need=args.need,
                    )
                )
            if args.severity:
                advisories = [
                    a for a in advisories if a.severity.upper() == args.severity.upper()
                ]
            advisories = advisories[: args.need]
            if not advisories:
                print("[-] No advisories found.")
                return 0
            out_color = use_color and not args.output
            _write_output(
                render_advisories(advisories, fmt=args.fmt, use_color=out_color),
                args.output,
            )
            return 0

        if args.command == "ghsa":
            if args.ghsa_id:
                item = active_client.fetch_ghsa(args.ghsa_id)
                advisories = [item] if item else []
            else:
                ghsa_eco = (
                    GHSA_ECOSYSTEM_MAP.get(args.ecosystem.lower(), args.ecosystem.lower())
                    if args.ecosystem
                    else None
                )
                advisories = active_client.fetch_ghsa_list(
                    cve_id=args.cve_id,
                    ecosystem=ghsa_eco,
                    package=args.package,
                    severity=args.severity,
                    need=args.need,
                )
            if not advisories:
                print("[-] No advisories found.")
                return 0
            out_color = use_color and not args.output
            _write_output(
                render_advisories(advisories, fmt=args.fmt, use_color=out_color),
                args.output,
            )
            return 0

    except APIError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[-] Interrupted.", file=sys.stderr)
        return 130

    return 0
