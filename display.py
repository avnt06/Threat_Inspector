from utils import get_attack_severity, get_attack_vector, get_cvss_score, get_exploitablity_score, get_impact_score
import textwrap


def display_cve(cve):
    print("="*50)
    print(f"CVE ID                  : {cve.get('id', 'N/A')}")
    print(f"CVSS Score              : {get_cvss_score(cve)}")
    print(f"Attack Vector           : {get_attack_vector(cve)}")
    print(f"Severity                : {get_attack_severity(cve)}")
    print(f"Exploitability score    : {get_exploitablity_score(cve)}")
    print(f"Impact Score            : {get_impact_score(cve)}")
    print(f"Published               : {cve.get('published', 'N/A')}")
    print(f"Last Modified           : {cve.get('lastModified', 'N/A')}")
    print(f"Status                  : {cve.get('vulnStatus', 'N/A')}")
    print(f"Source                  : {cve.get('sourceIdentifier', 'N/A')}")
    descriptions = cve.get("descriptions") or []
    description = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value", "N/A") if descriptions else "N/A",
    )
    print(f"\nDescription:\n{textwrap.fill(description, width=80)}")
    print("\nReference:")
    references = (cve.get("references") or [])[:3]
    if references:
        for ref in references:
            print(f"- {ref.get('url', 'N/A')}")
    else:
        print("- N/A")
    print("="*50)