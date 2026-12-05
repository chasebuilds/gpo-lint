"""Data model shared by the parsers, checks and renderers."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass
class Link:
    som_path: str
    som_name: str = ""
    enabled: bool = True
    enforced: bool = False
    link_order: int | None = None

    @property
    def som_key(self) -> str:
        return som_key(self.som_path)


@dataclass
class Setting:
    """One configured policy value inside a GPO.

    ``key`` is the identity used for precedence and conflicts (for example
    ``reg:hklm\\system\\currentcontrolset\\control\\lsa\\lmcompatibilitylevel``),
    ``name`` is what people read, ``value`` is normalised for comparison.
    """

    section: str  # "computer" or "user"
    category: str  # account, audit, auditsub, secopt, sysaccess, registry, policy, right, group
    key: str
    name: str
    value: object
    source: str = ""
    deleted: bool = False

    @property
    def display_value(self) -> str:
        return format_value(self.value)


@dataclass
class GPO:
    name: str
    guid: str
    domain: str = ""
    links: list[Link] = field(default_factory=list)
    wmi_filter: str = ""
    security_filtering: list[str] = field(default_factory=list)
    computer_enabled: bool = True
    user_enabled: bool = True
    settings: dict[tuple[str, str], Setting] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)
    in_report: bool = True

    def add(self, setting: Setting) -> None:
        self.settings[(setting.section, setting.key)] = setting

    def get(self, key: str, section: str = "computer") -> Setting | None:
        return self.settings.get((section, key))

    def by_category(self, category: str) -> list[Setting]:
        return [s for s in self.sorted_settings() if s.category == category]

    def sorted_settings(self) -> list[Setting]:
        return [self.settings[k] for k in sorted(self.settings)]

    def section_enabled(self, section: str) -> bool:
        return self.computer_enabled if section == "computer" else self.user_enabled


@dataclass
class Finding:
    check_id: str
    severity: str
    title: str
    gpo: str
    setting: str
    evidence: str
    fix: str
    rationale: str
    som: str = ""

    def sort_key(self) -> tuple:
        return (-SEVERITY_RANK[self.severity], self.check_id, self.gpo.casefold(), self.som, self.setting, self.evidence)

    def to_dict(self) -> dict:
        return {
            "id": self.check_id,
            "severity": self.severity,
            "title": self.title,
            "gpo": self.gpo,
            "som": self.som,
            "setting": self.setting,
            "evidence": self.evidence,
            "fix": self.fix,
            "rationale": self.rationale,
        }


def som_key(path: str) -> str:
    return "/".join(p.strip() for p in path.replace("\\", "/").split("/") if p.strip()).casefold()


def format_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) if value else "(empty)"
    return str(value)
