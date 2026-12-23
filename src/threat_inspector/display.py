import csv
import io
import json
import os
import sys
import textwrap
from typing import Sequence

from threat_inspector.models import AdvisoryEntry, CVEEntry

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

SEV_COLORS = {
    "CRITICAL": "\033[1;31m",
    "HIGH": "\033[31m",
    "MEDIUM": "\033[33m",
    "MODERATE": "\033[33m",
    "LOW": "\033[32m",
}


def should_use_color(no_color: bool = False) -> bool:
    if no_color or os.getenv("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _colorize(text: str, code: str, use_color: bool) -> str:
    if not use_color or not code:
        return text
    return f"{code}{text}{RESET}"


def _color_severity(svrty: str, use_color: bool) -> str:
    return _colorize(svrty, SEV_COLORS.get(svrty.upper(), ""), use_color)


def _format_epss(entry: CVEEntry) -> str:
    if entry.epss is None:
        return "N/A"
    return f"{entry.epss.score:.4f} (p{entry.epss.percentile * 100:.1f})"


def _format_kev(entry: CVEEntry, use_color: bool = False) -> str:
    if entry.kev is None:
        return "No"
    label = f"YES (added {entry.kev.date_added}, ransomware: {entry.kev.ransomware})"
    return _colorize(label, "\033[1;31m", use_color)


def format_cve_card(entry: CVEEntry, use_color: bool = False) -> str:
    line = "=" * 60
    svrty = _color_severity(entry.cvss.svrty, use_color)
    title = _colorize(entry.cve_id, BOLD, use_color)
    rows = [
        line,
        f"CVE ID                  : {title}",
        (
            f"CVSS Score              : {entry.cvss.score} "
            f"(v{entry.cvss.version}, {entry.cvss.metric_type})"
        ),
        f"Attack Vector           : {entry.cvss.attvec}",
        f"Severity                : {svrty}",
        f"Exploitability Score    : {entry.cvss.explscore}",
        f"Impact Score            : {entry.cvss.impactscore}",
        f"EPSS                    : {_format_epss(entry)}",
        f"CISA KEV                : {_format_kev(entry, use_color)}",
        f"Published               : {entry.published}",
        f"Last Modified           : {entry.last_modified}",
        f"Status                  : {entry.status}",
        f"Source                  : {entry.source}",
    ]
    if entry.cwes:
        rows.append(f"CWEs                    : {', '.join(entry.cwes)}")
    if entry.osv_ids:
        rows.append(f"OSV IDs                 : {', '.join(entry.osv_ids)}")
    if entry.ghsa_ids:
        rows.append(f"GHSA IDs                : {', '.join(entry.ghsa_ids)}")
    if entry.cpes:
        rows.append(f"Affected CPEs           : {', '.join(entry.cpes[:3])}")
        if len(entry.cpes) > 3:
            rows.append(f"                          (+{len(entry.cpes) - 3} more)")

    rows.append(f"\nDescription:\n{textwrap.fill(entry.description, width=80)}")
    rows.append("\nReferences:")
    if entry.references:
        for ref in entry.references[:5]:
            rows.append(f"- {ref}")
    else:
        rows.append("- N/A")
    rows.append(line)
    return "\n".join(rows)


def display_cve(entry: CVEEntry, use_color: bool = False) -> None:
    print(format_cve_card(entry, use_color=use_color))


def format_cve_table(entries: Sequence[CVEEntry], use_color: bool = False) -> str:
    header = (
        f"{'CVE ID':<16} {'SCORE':<6} {'SEVERITY':<9} {'EPSS':<8} "
        f"{'KEV':<4} {'PUBLISHED':<11} DESCRIPTION"
    )
    lines = [_colorize(header, BOLD, use_color), "-" * 105]
    for e in entries:
        score = str(e.cvss.score)
        svrty_raw = e.cvss.svrty
        svrty_pad = f"{svrty_raw:<9}"
        svrty = _color_severity(svrty_pad, use_color)
        epss = f"{e.epss.score:.3f}" if e.epss else "N/A"
        kev = _colorize("YES", "\033[1;31m", use_color) if e.kev else "no"
        kev_pad = f"{kev}" if e.kev and use_color else f"{kev:<4}"
        if e.kev and use_color:
            kev_pad += " "
        desc = " ".join(e.description.split())
        if len(desc) > 45:
            desc = desc[:42] + "..."
        lines.append(
            f"{e.cve_id:<16} {score:<6} {svrty} {epss:<8} {kev_pad} {e.published:<11} {desc}"
        )
    return "\n".join(lines)


def format_advisory_card(entry: AdvisoryEntry, use_color: bool = False) -> str:
    line = "=" * 60
    title = _colorize(f"{entry.advisory_id} [{entry.source}]", BOLD, use_color)
    svrty = _color_severity(entry.severity, use_color)
    rows = [
        line,
        f"Advisory ID             : {title}",
        f"Aliases                 : {', '.join(entry.aliases) if entry.aliases else 'N/A'}",
        f"Severity                : {svrty}",
        f"Score / Vector          : {entry.score}",
        f"Published               : {entry.published}",
        f"Last Modified           : {entry.modified}",
        f"URL                     : {entry.url}",
    ]
    if entry.cwes:
        rows.append(f"CWEs                    : {', '.join(entry.cwes)}")
    if entry.packages:
        rows.append("Affected Packages:")
        for pkg in entry.packages[:5]:
            rows.append(f"  - {pkg}")
    rows.append(f"\nSummary:\n{textwrap.fill(entry.summary, width=80)}")
    if entry.references:
        rows.append("\nReferences:")
        for ref in entry.references[:5]:
            rows.append(f"- {ref}")
    rows.append(line)
    return "\n".join(rows)


def format_advisory_table(entries: Sequence[AdvisoryEntry], use_color: bool = False) -> str:
    header = f"{'ID':<22} {'SRC':<5} {'SEVERITY':<9} {'PUBLISHED':<11} {'ALIASES':<16} SUMMARY"
    lines = [_colorize(header, BOLD, use_color), "-" * 105]
    for e in entries:
        svrty_pad = f"{e.severity:<9}"
        svrty = _color_severity(svrty_pad, use_color)
        aliases = ",".join(e.aliases[:1]) if e.aliases else "-"
        summary = " ".join(e.summary.split())
        if len(summary) > 38:
            summary = summary[:35] + "..."
        lines.append(
            f"{e.advisory_id:<22} {e.source:<5} {svrty} {e.published:<11} {aliases:<16} {summary}"
        )
    return "\n".join(lines)


def _cves_to_csv(entries: Sequence[CVEEntry]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "cve_id",
            "cvss_version",
            "score",
            "severity",
            "attack_vector",
            "exploitability_score",
            "impact_score",
            "epss_score",
            "epss_percentile",
            "cisa_kev",
            "published",
            "last_modified",
            "status",
            "cwes",
            "osv_ids",
            "ghsa_ids",
            "description",
        ]
    )
    for e in entries:
        writer.writerow(
            [
                e.cve_id,
                e.cvss.version,
                e.cvss.score,
                e.cvss.svrty,
                e.cvss.attvec,
                e.cvss.explscore,
                e.cvss.impactscore,
                e.epss.score if e.epss else "",
                e.epss.percentile if e.epss else "",
                "true" if e.kev else "false",
                e.published,
                e.last_modified,
                e.status,
                ";".join(e.cwes),
                ";".join(e.osv_ids),
                ";".join(e.ghsa_ids),
                e.description,
            ]
        )
    return buf.getvalue().rstrip("\n")


def _advisories_to_csv(entries: Sequence[AdvisoryEntry]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "advisory_id",
            "source",
            "severity",
            "score",
            "aliases",
            "published",
            "modified",
            "packages",
            "cwes",
            "url",
            "summary",
        ]
    )
    for e in entries:
        writer.writerow(
            [
                e.advisory_id,
                e.source,
                e.severity,
                e.score,
                ";".join(e.aliases),
                e.published,
                e.modified,
                ";".join(e.packages),
                ";".join(e.cwes),
                e.url,
                e.summary,
            ]
        )
    return buf.getvalue().rstrip("\n")


def _cves_to_markdown(entries: Sequence[CVEEntry]) -> str:
    lines = [
        "| CVE ID | CVSS | Severity | EPSS | KEV | Published | CWEs |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for e in entries:
        epss = f"{e.epss.score:.4f}" if e.epss else "N/A"
        kev = "YES" if e.kev else "No"
        cwes = ", ".join(e.cwes) if e.cwes else "-"
        lines.append(
            f"| {e.cve_id} | {e.cvss.score} | {e.cvss.svrty} | "
            f"{epss} | {kev} | {e.published} | {cwes} |"
        )
    return "\n".join(lines)


def _advisories_to_markdown(entries: Sequence[AdvisoryEntry]) -> str:
    lines = [
        "| ID | Source | Severity | Published | Aliases | Summary |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for e in entries:
        aliases = ", ".join(e.aliases) if e.aliases else "-"
        summary = " ".join(e.summary.split()).replace("|", "\\|")
        lines.append(
            f"| {e.advisory_id} | {e.source} | {e.severity} | "
            f"{e.published} | {aliases} | {summary} |"
        )
    return "\n".join(lines)


def render_cves(
    entries: Sequence[CVEEntry],
    fmt: str = "card",
    use_color: bool = False,
) -> str:
    if fmt == "json":
        return json.dumps([e.to_dict() for e in entries], indent=2)
    if fmt == "csv":
        return _cves_to_csv(entries)
    if fmt == "markdown":
        return _cves_to_markdown(entries)
    if fmt == "table":
        return format_cve_table(entries, use_color=use_color)
    return "\n".join(format_cve_card(e, use_color=use_color) for e in entries)


def render_advisories(
    entries: Sequence[AdvisoryEntry],
    fmt: str = "card",
    use_color: bool = False,
) -> str:
    if fmt == "json":
        return json.dumps([e.to_dict() for e in entries], indent=2)
    if fmt == "csv":
        return _advisories_to_csv(entries)
    if fmt == "markdown":
        return _advisories_to_markdown(entries)
    if fmt == "table":
        return format_advisory_table(entries, use_color=use_color)
    return "\n".join(format_advisory_card(e, use_color=use_color) for e in entries)
