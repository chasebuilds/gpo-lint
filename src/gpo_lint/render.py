"""Text, JSON and CSV output."""

from __future__ import annotations

import csv
import io
import json

from .scan import ScanResult

CSV_FIELDS = ["id", "severity", "title", "gpo", "som", "setting", "evidence", "fix", "rationale"]


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for f in result.findings:
        row = f.to_dict()
        w.writerow({k: _cell(row[k]) for k in CSV_FIELDS})
    return buf.getvalue()


def _cell(text: str) -> str:
    """Stop spreadsheet apps from treating a cell as a formula."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_text(result: ScanResult) -> str:
    d = result.to_dict()
    s = d["summary"]
    sev = ", ".join(f"{k} {v}" for k, v in s["by_severity"].items() if v)
    lines = [
        f"gpo-lint {d['version']}  baseline: {d['baseline']['name']} (illustrative thresholds)",
        f"Inputs: {', '.join(d['inputs']) or '(none)'}",
        f"GPOs: {s['gpos']}  Containers: {s['soms']}  Findings: {s['findings']}{f' ({sev})' if sev else ''}  Conflicts: {s['conflicts']}",
    ]
    lines += [f"Warning: {w}" for w in d["warnings"]]
    lines.append("")
    for f in result.findings:
        where = f"  at {f.som}" if f.som else ""
        lines.append(f"{f.severity.upper():<8} {f.check_id}  {f.title}")
        lines.append(f"         GPO: {f.gpo}  Setting: {f.setting}{where}")
        lines.append(f"         Evidence: {f.evidence}")
        lines.append(f"         Fix: {f.fix}")
        lines.append("")
    if result.conflicts:
        lines.append("Conflicts (approximate precedence):")
        for k in result.conflicts:
            lines.append(f"  {k.name} [{k.section}] in {', '.join(k.soms)}")
            lines.append(f"    winner: {k.winner_gpo} = {k.winner_value} (linked at {k.winner_link})")
            for g, val, som, why in k.losers:
                lines.append(f"    loses:  {g} = {val} (linked at {som}); {why}")
        lines.append("")
    if not result.findings:
        lines.append("No findings.")
    return "\n".join(lines).rstrip() + "\n"


def to_html(result: ScanResult) -> str:
    from .html_template import TEMPLATE

    # ensure_ascii covers U+2028/U+2029; escaping < > & keeps "</script>" and "<!--" out of the inline JSON.
    data = json.dumps(result.to_dict(), sort_keys=True, ensure_ascii=True)
    data = data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    return TEMPLATE.replace("/*DATA*/", data, 1)


RENDERERS = {"text": to_text, "json": to_json, "csv": to_csv, "html": to_html}
