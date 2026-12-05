"""Approximate resultant set of policy per SOM (domain or OU).

Rules modelled (Microsoft Learn, "Group Policy Hierarchy" and "Overriding and Blocking Group Policy"):
domain links apply before OU links and parents before children, so a later (closer) link
overwrites an earlier one; inside one SOM link order 1 has the highest precedence; an enforced
(No Override) link cannot be overridden by lower containers and beats Block Inheritance.
Not modelled: sites, the local GPO, WMI filters, security filtering, loopback, slow links.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import GPO, Link, Setting, som_key


@dataclass
class Applied:
    gpo: GPO
    link: Link
    depth: int  # 0 = domain root
    order: int  # effective link order inside its SOM (1 = highest)

    @property
    def where(self) -> str:
        return self.link.som_path


@dataclass
class Contribution:
    applied: Applied
    setting: Setting


@dataclass
class Resolved:
    key: str
    section: str
    winner: Contribution
    losers: list[Contribution] = field(default_factory=list)

    @property
    def conflicting(self) -> list[Contribution]:
        return [c for c in self.losers if c.setting.display_value != self.winner.setting.display_value]


@dataclass
class SomView:
    path: str
    display: str
    block_inheritance: bool
    chain: list[Applied]
    skipped: list[tuple[GPO, Link, str]]
    resolved: dict[tuple[str, str], Resolved]


def som_display(path: str) -> str:
    return "/".join(p for p in path.replace("\\", "/").split("/") if p)


def ancestors(key: str) -> list[str]:
    parts = key.split("/")
    return ["/".join(parts[: i + 1]) for i in range(len(parts))]


def all_soms(gpos: list[GPO], som_info: dict) -> dict[str, str]:
    """Every linked SOM plus its ancestors: key -> display path."""
    out: dict[str, str] = {}
    for g in gpos:
        for link in g.links:
            if not link.som_path:
                continue
            disp = som_display(link.som_path)
            for anc_disp, anc in zip(ancestors(disp), ancestors(link.som_key), strict=True):
                out.setdefault(anc, anc_disp)
    for key, info in som_info.items():
        disp = som_display(info.path)
        for anc_disp, anc in zip(ancestors(disp), ancestors(key), strict=True):
            out.setdefault(anc, anc_disp)
    return dict(sorted(out.items()))


def _link_orders(gpos: list[GPO]) -> dict[tuple[str, str, int], int]:
    """Explicit LinkOrder wins; otherwise links keep the order they appear in the inputs."""
    per_som: dict[str, list[tuple[int, int, str, int]]] = {}
    seq = 0
    for g in gpos:
        for i, link in enumerate(g.links):
            seq += 1
            explicit = link.link_order if link.link_order is not None else 10_000
            per_som.setdefault(link.som_key, []).append((explicit, seq, g.guid or g.name, i))
    result = {}
    for som, items in per_som.items():
        for rank, (_, _, ident, i) in enumerate(sorted(items), start=1):
            result[(som, ident, i)] = rank
    return result


def build_view(target: str, display: str, gpos: list[GPO], som_info: dict) -> SomView:
    chain_keys = ancestors(target)
    depth_of = {k: d for d, k in enumerate(chain_keys)}
    blocking_depth = max((depth_of[k] for k in chain_keys if k in som_info and som_info[k].block_inheritance), default=0)
    orders = _link_orders(gpos)
    applied: list[Applied] = []
    skipped: list[tuple[GPO, Link, str]] = []
    for g in gpos:
        for i, link in enumerate(g.links):
            d = depth_of.get(link.som_key)
            if d is None:
                continue
            if not link.enabled:
                skipped.append((g, link, "link disabled"))
                continue
            if d < blocking_depth and not link.enforced:
                skipped.append((g, link, f"blocked by Block Inheritance at {som_display(chain_keys[blocking_depth])}"))
                continue
            applied.append(Applied(g, link, d, orders[(link.som_key, g.guid or g.name, i)]))
    applied.sort(key=precedence_key)
    resolved: dict[tuple[str, str], Resolved] = {}
    for a in applied:
        for (section, key), s in sorted(a.gpo.settings.items()):
            if not a.gpo.section_enabled(section):
                continue
            c = Contribution(a, s)
            if (section, key) in resolved:
                resolved[(section, key)].losers.append(c)
            else:
                resolved[(section, key)] = Resolved(key, section, c)
    info = som_info.get(target)
    return SomView(target, display, bool(info and info.block_inheritance), applied, skipped, resolved)


def precedence_key(a: Applied) -> tuple:
    """Sort so index 0 is the highest precedence (the winner).

    Enforced links come first, and among them the one nearest the domain wins. Then the
    non-enforced links, nearest the target first. Inside one SOM, link order 1 first.
    """
    if a.link.enforced:
        return (0, a.depth, a.order)
    return (1, -a.depth, a.order)


def why(winner: Applied, loser: Applied) -> str:
    w, lo = winner, loser
    if w.link.enforced and not lo.link.enforced:
        return f"'{w.gpo.name}' is linked Enforced at {w.where}, so it cannot be overridden by '{lo.gpo.name}'"
    if w.link.enforced and lo.link.enforced and w.depth != lo.depth:
        return f"both are Enforced; the higher container wins, so {w.where} beats {lo.where}"
    if w.depth != lo.depth:
        return f"'{w.gpo.name}' is linked closer to the target ({w.where}) and is applied after '{lo.gpo.name}' at {lo.where}"
    return f"both are linked at {w.where}; link order {w.order} beats link order {lo.order}"


def build_all(gpos: list[GPO], som_info: dict) -> list[SomView]:
    return [build_view(key, disp, gpos, som_info) for key, disp in all_soms(gpos, som_info).items()]


@dataclass
class Conflict:
    section: str
    key: str
    name: str
    winner_gpo: str
    winner_value: str
    winner_link: str
    losers: list[tuple[str, str, str, str]]  # gpo, value, link SOM, why it lost
    soms: list[str]

    def to_dict(self) -> dict:
        return {
            "section": self.section,
            "setting": self.name,
            "winner": {"gpo": self.winner_gpo, "value": self.winner_value, "linked_at": self.winner_link},
            "losers": [{"gpo": g, "value": v, "linked_at": s, "why": w} for g, v, s, w in self.losers],
            "soms": self.soms,
        }


def conflicts(views: list[SomView]) -> list[Conflict]:
    merged: dict[tuple, Conflict] = {}
    for view in views:
        for r in view.resolved.values():
            bad = r.conflicting
            if not bad:
                continue
            losers = tuple(
                (c.applied.gpo.name, c.setting.display_value, c.applied.where, why(r.winner.applied, c.applied)) for c in bad
            )
            ident = (r.section, r.key, r.winner.applied.gpo.name, r.winner.applied.where, losers)
            if ident in merged:
                merged[ident].soms.append(view.display)
                continue
            merged[ident] = Conflict(
                r.section,
                r.key,
                r.winner.setting.name,
                r.winner.applied.gpo.name,
                r.winner.setting.display_value,
                r.winner.applied.where,
                list(losers),
                [view.display],
            )
    return sorted(merged.values(), key=lambda c: (c.name.casefold(), c.section, c.winner_gpo.casefold(), c.soms))


def effective_value(view: SomView, key: str, section: str = "computer") -> Setting | None:
    r = view.resolved.get((section, key))
    return r.winner.setting if r else None


def is_dc_som(path: str) -> bool:
    return som_key(path).rsplit("/", 1)[-1] == "domain controllers"
