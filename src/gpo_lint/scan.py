"""Run a full scan and shape the result for the renderers."""

from __future__ import annotations

from dataclasses import dataclass

from . import __version__
from .baseline import Baseline
from .checks import local_admins, run_checks
from .loader import Inventory, load
from .model import SEVERITIES, Finding
from .rsop import Conflict, SomView, build_all, conflicts, why


@dataclass
class ScanResult:
    inventory: Inventory
    views: list[SomView]
    findings: list[Finding]
    conflicts: list[Conflict]
    baseline: Baseline

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in reversed(SEVERITIES)}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def to_dict(self) -> dict:
        inv = self.inventory
        return {
            "tool": "gpo-lint",
            "version": __version__,
            "baseline": {"name": self.baseline.name, "description": self.baseline.description},
            "inputs": inv.inputs,
            "warnings": inv.warnings,
            "summary": {
                "gpos": len(inv.gpos),
                "soms": len(self.views),
                "findings": len(self.findings),
                "conflicts": len(self.conflicts),
                "by_severity": self.counts(),
            },
            "findings": [f.to_dict() for f in self.findings],
            "conflicts": [c.to_dict() for c in self.conflicts],
            "gpos": [_gpo_dict(g) for g in sorted(inv.gpos, key=lambda x: (x.name.casefold(), x.guid))],
            "soms": [_view_dict(v) for v in self.views],
        }


def _gpo_dict(g) -> dict:
    return {
        "name": g.name,
        "guid": g.guid,
        "domain": g.domain,
        "in_report": g.in_report,
        "computer_enabled": g.computer_enabled,
        "user_enabled": g.user_enabled,
        "wmi_filter": g.wmi_filter,
        "security_filtering": g.security_filtering,
        "links": [
            {"som": link.som_path, "enabled": link.enabled, "enforced": link.enforced, "link_order": link.link_order} for link in g.links
        ],
        "setting_count": len(g.settings),
        "settings": [
            {"section": s.section, "category": s.category, "name": s.name, "value": s.display_value, "source": s.source}
            for s in g.sorted_settings()
        ],
        "sources": g.sources,
    }


def _view_dict(v: SomView) -> dict:
    settings = []
    for (section, _key), r in sorted(v.resolved.items(), key=lambda kv: (kv[0][0], kv[1].winner.setting.name.casefold())):
        w = r.winner
        settings.append(
            {
                "section": section,
                "category": w.setting.category,
                "name": w.setting.name,
                "value": w.setting.display_value,
                "winner": w.applied.gpo.name,
                "linked_at": w.applied.where,
                "losers": [
                    {"gpo": c.applied.gpo.name, "value": c.setting.display_value, "linked_at": c.applied.where, "why": why(w.applied, c.applied)}
                    for c in r.losers
                ],
            }
        )
    return {
        "som": v.display,
        "block_inheritance": v.block_inheritance,
        "precedence": [
            {"rank": i, "gpo": a.gpo.name, "linked_at": a.where, "enforced": a.link.enforced, "link_order": a.order} for i, a in enumerate(v.chain, start=1)
        ],
        "skipped": [{"gpo": g.name, "linked_at": link.som_path, "reason": reason} for g, link, reason in v.skipped],
        "local_admins": [{"member": m, "via": src} for m, src in local_admins(v).items()],
        "settings": settings,
    }


def scan(paths: list[str], baseline: Baseline) -> ScanResult:
    inv = load(paths)
    views = build_all(inv.gpos, inv.soms)
    return ScanResult(inv, views, run_checks(inv, views, baseline), conflicts(views), baseline)
