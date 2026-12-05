"""Command line: ``gpo-lint scan``, ``gpo-lint baselines``, ``gpo-lint checks``, ``gpo-lint pol-dump``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .baseline import load_baseline, shipped
from .checks import CHECKS
from .model import SEVERITIES, SEVERITY_RANK
from .preg import PolError, dump, parse_pol
from .render import RENDERERS
from .safexml import UnsafeXMLError
from .scan import scan


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gpo-lint", description="Offline Group Policy auditor for Get-GPOReport XML, GptTmpl.inf and Registry.pol files.")
    p.add_argument("--version", action="version", version=f"gpo-lint {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="audit GPO report XML, GptTmpl.inf and Registry.pol files or directories")
    s.add_argument("paths", nargs="+", help="files or directories (searched for .xml, .inf, .pol and a [[som]] .toml sidecar)")
    s.add_argument("--baseline", default="example-hardening", help="shipped profile name or a path to a .toml profile")
    s.add_argument("--format", choices=sorted(RENDERERS), default="text")
    s.add_argument("-o", "--output", help="write to this file instead of stdout")
    s.add_argument("--fail-on", choices=[*SEVERITIES, "none"], default="none", help="exit 1 when a finding at or above this severity exists")
    sub.add_parser("baselines", help="list shipped baseline profiles")
    sub.add_parser("checks", help="list checks")
    d = sub.add_parser("pol-dump", help="decode a Registry.pol file")
    d.add_argument("file")
    return p


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {Path(output).name}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "baselines":
            for name, desc in shipped().items():
                print(f"{name}: {desc}")
            return 0
        if args.cmd == "checks":
            for c in CHECKS.values():
                print(f"{c.id}  {c.severity:<6}  {c.title}")
            return 0
        if args.cmd == "pol-dump":
            entries = parse_pol(Path(args.file).read_bytes())
            print(f"{Path(args.file).name}: {len(entries)} entries")
            if entries:
                print(dump(entries))
            return 0
        baseline = load_baseline(args.baseline)
        result = scan(args.paths, baseline)
        _write(RENDERERS[args.format](result), args.output)
        if args.fail_on != "none" and any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in result.findings):
            return 1
        return 0
    except (UnsafeXMLError, PolError, ValueError, FileNotFoundError, OSError) as exc:
        print(f"gpo-lint: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
