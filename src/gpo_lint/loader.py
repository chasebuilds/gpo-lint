"""Collect GPOs from report XML, SYSVOL-style GptTmpl.inf / Registry.pol files and an optional SOM sidecar."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .inf import inf_to_settings, parse_inf
from .model import GPO, Setting, som_key
from .names import GUID_RE, friendly_reg, normalize_guid, reg_display, reg_key
from .preg import parse_pol
from .xmlreport import parse_report


@dataclass
class SomInfo:
    path: str
    block_inheritance: bool = False
    link_order: list[str] = field(default_factory=list)  # GPO names or GUIDs, first = link order 1


@dataclass
class Inventory:
    gpos: list[GPO] = field(default_factory=list)
    soms: dict[str, SomInfo] = field(default_factory=dict)
    inputs: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def by_guid(self, guid: str) -> GPO | None:
        for g in self.gpos:
            if guid and g.guid == guid:
                return g
        return None


def _label(path: Path, root: Path | None) -> str:
    """A display name with no drive letter or user folder: relative to the scanned directory, else the basename."""
    if root is not None:
        try:
            return (Path(root.name) / path.relative_to(root)).as_posix()
        except ValueError:
            pass
    return path.name


def expand(paths: list[str]) -> list[tuple[Path, Path | None]]:
    out = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            for f in sorted(p.rglob("*"), key=lambda x: x.as_posix().casefold()):
                if f.is_file() and f.suffix.casefold() in (".xml", ".inf", ".pol", ".toml"):
                    out.append((f, p))
        elif p.is_file():
            out.append((p, None))
        else:
            raise FileNotFoundError(f"no such file or directory: {p.name}")
    return out


def _section_from_path(path: Path) -> str:
    parts = [x.casefold() for x in path.parts]
    return "user" if "user" in parts else "computer"


def _guid_from_path(path: Path) -> str:
    for part in reversed(path.parts):
        m = GUID_RE.fullmatch(part)
        if m:
            return normalize_guid(part)
    return ""


def pol_settings(data: bytes, section: str, source: str) -> list[Setting]:
    hive = "HKLM" if section == "computer" else "HKCU"
    out = []
    for e in parse_pol(data):
        action = e.action
        if action in ("set", "soft-set"):
            out.append(Setting(section, "registry", reg_key(hive, e.key, e.target_value), friendly_reg(reg_display(hive, e.key, e.target_value)), e.value, source))
        elif action == "delete":
            out.append(Setting(section, "registry", reg_key(hive, e.key, e.target_value), friendly_reg(reg_display(hive, e.key, e.target_value)), "(deleted)", source, deleted=True))
    return out


def load_soms(data: bytes, source: str) -> list[SomInfo]:
    doc = tomllib.loads(data.decode("utf-8"))
    out = []
    for item in doc.get("som", []):
        if not isinstance(item, dict) or "path" not in item:
            raise ValueError(f"{source}: every [[som]] needs a path")
        out.append(SomInfo(str(item["path"]), bool(item.get("block_inheritance", False)), [str(x) for x in item.get("links", [])]))
    return out


def load(paths: list[str]) -> Inventory:
    inv = Inventory()
    sysvol: list[tuple[Path, str, str]] = []
    for path, root in expand(paths):
        label = _label(path, root)
        suffix = path.suffix.casefold()
        data = path.read_bytes()
        if suffix == ".xml":
            for gpo in parse_report(data, label):
                existing = inv.by_guid(gpo.guid)
                if existing:
                    inv.warnings.append(f"{label}: GPO {gpo.guid} also appears in {existing.sources[0]}; keeping the first copy")
                    continue
                inv.gpos.append(gpo)
            inv.inputs.append(label)
        elif suffix == ".toml":
            if b"[[som]]" not in data:
                continue
            for som in load_soms(data, label):
                inv.soms[som_key(som.path)] = som
            inv.inputs.append(label)
        else:
            sysvol.append((path, label, suffix))
    for path, label, suffix in sysvol:
        data = path.read_bytes()
        guid = _guid_from_path(path)
        gpo = inv.by_guid(guid)
        if gpo is None:
            gpo = GPO(name=f"SYSVOL {guid}" if guid else label, guid=guid, in_report=False)
            inv.gpos.append(gpo)
        settings = inf_to_settings(parse_inf(data), label) if suffix == ".inf" else pol_settings(data, _section_from_path(path), label)
        for s in settings:
            if (s.section, s.key) not in gpo.settings:
                gpo.add(s)
        gpo.sources.append(label)
        inv.inputs.append(label)
    _apply_som_info(inv)
    return inv


def _apply_som_info(inv: Inventory) -> None:
    for som in inv.soms.values():
        for order, ref in enumerate(som.link_order, start=1):
            for g in inv.gpos:
                if ref.casefold() in (g.name.casefold(), g.guid.casefold(), normalize_guid(ref).casefold()):
                    for link in g.links:
                        if link.som_key == som_key(som.path):
                            link.link_order = order
