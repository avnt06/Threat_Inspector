from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class CVSSMetric:
    version: str = "N/A"
    source: str = "N/A"
    metric_type: str = "N/A"
    score: float | str = "N/A"
    attvec: str = "N/A"
    svrty: str = "N/A"
    explscore: float | str = "N/A"
    impactscore: float | str = "N/A"
    vector: str = "N/A"


@dataclass
class EPSSInfo:
    score: float
    percentile: float
    date: str = "N/A"


@dataclass
class KEVInfo:
    date_added: str = "N/A"
    due_date: str = "N/A"
    vendor: str = "N/A"
    product: str = "N/A"
    ransomware: str = "Unknown"


@dataclass
class CVEEntry:
    cve_id: str
    cvss: CVSSMetric = field(default_factory=CVSSMetric)
    published: str = "N/A"
    last_modified: str = "N/A"
    status: str = "N/A"
    source: str = "N/A"
    description: str = "N/A"
    references: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)
    epss: EPSSInfo | None = None
    kev: KEVInfo | None = None
    osv_ids: list[str] = field(default_factory=list)
    ghsa_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AdvisoryEntry:
    source: str
    advisory_id: str
    aliases: list[str] = field(default_factory=list)
    summary: str = "N/A"
    severity: str = "N/A"
    score: float | str = "N/A"
    published: str = "N/A"
    modified: str = "N/A"
    packages: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    url: str = "N/A"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
