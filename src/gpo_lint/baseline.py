"""Baseline profiles: TOML files shipped in the package, or any path the user passes."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from .model import SEVERITIES


@dataclass
class AuditRule:
    label: str
    legacy: str
    subcategory: str
    success: bool
    failure: bool


@dataclass
class Baseline:
    name: str
    description: str = ""
    min_password_length: int = 14
    lockout_threshold_max: int = 10
    lm_compat_min: int = 5
    broad_groups: list[str] = field(default_factory=list)
    local_admin_max_members: int = 3
    sensitive_rights: list[str] = field(default_factory=list)
    dc_only_rights: list[str] = field(default_factory=list)
    audit: list[AuditRule] = field(default_factory=list)
    disabled: set[str] = field(default_factory=set)
    severity: dict[str, str] = field(default_factory=dict)


def shipped() -> dict[str, str]:
    """name -> description for every profile inside the package."""
    out = {}
    for entry in sorted(resources.files("gpo_lint.baselines").iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".toml"):
            doc = tomllib.loads(entry.read_text(encoding="utf-8"))
            out[entry.name[:-5]] = doc.get("description", "")
    return out


def load_baseline(name_or_path: str) -> Baseline:
    p = Path(name_or_path)
    if p.suffix == ".toml" and p.is_file():
        text = p.read_text(encoding="utf-8")
    else:
        res = resources.files("gpo_lint.baselines") / f"{name_or_path}.toml"
        if not res.is_file():
            raise ValueError(f"unknown baseline {name_or_path!r}; available: {', '.join(shipped())}")
        text = res.read_text(encoding="utf-8")
    return parse_baseline(text)


def parse_baseline(text: str) -> Baseline:
    doc = tomllib.loads(text)
    account, auth, groups, rights = (doc.get(k, {}) for k in ("account", "auth", "groups", "user_rights"))
    sev = {str(k).upper(): str(v).lower() for k, v in doc.get("severity", {}).items()}
    for k, v in sev.items():
        if v not in SEVERITIES:
            raise ValueError(f"baseline severity for {k} must be one of {', '.join(SEVERITIES)}")
    return Baseline(
        name=doc.get("name", "custom"),
        description=doc.get("description", ""),
        min_password_length=int(account.get("min_password_length", 14)),
        lockout_threshold_max=int(account.get("lockout_threshold_max", 10)),
        lm_compat_min=int(auth.get("lm_compat_min", 5)),
        broad_groups=list(groups.get("broad", [])),
        local_admin_max_members=int(groups.get("local_admin_max_members", 3)),
        sensitive_rights=list(rights.get("sensitive", [])),
        dc_only_rights=list(rights.get("dc_only", [])),
        audit=[
            AuditRule(a["label"], a.get("legacy", ""), a.get("subcategory", ""), bool(a.get("success", True)), bool(a.get("failure", False)))
            for a in doc.get("audit", [])
        ],
        disabled={str(x).upper() for x in doc.get("checks", {}).get("disabled", [])},
        severity=sev,
    )
