import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"
sys.path.insert(0, str(DEMO))

import make_demo  # noqa: E402

from gpo_lint.baseline import load_baseline  # noqa: E402
from gpo_lint.scan import scan  # noqa: E402

NS = 'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://www.microsoft.com/GroupPolicy/Settings"'


def report_xml(*gpos: dict) -> str:
    """A combined -All report built from make_demo-style GPO dicts."""
    body = "".join(make_demo.gpo_xml({"links": [], **g}) for g in gpos)
    return f'<?xml version="1.0" encoding="utf-8"?><GPOS {NS}>{body}</GPOS>'


def run(tmp_path, *gpos: dict, baseline: str = "example-hardening", soms: str = "", files: dict | None = None):
    (tmp_path / "in").mkdir(parents=True, exist_ok=True)
    (tmp_path / "in" / "report.xml").write_text(report_xml(*gpos), encoding="utf-8")
    if soms:
        (tmp_path / "in" / "soms.toml").write_text(soms, encoding="utf-8")
    for rel, data in (files or {}).items():
        p = tmp_path / "in" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return scan([str(tmp_path / "in")], load_baseline(baseline))


def ids(result, check_id: str | None = None):
    return [f for f in result.findings if check_id is None or f.check_id == check_id]


DOMAIN = "corp.example"


def ou(*parts):
    return "/".join([DOMAIN, *parts])


LSA = make_demo.LSA
SRV = make_demo.SRV
WKS = make_demo.WKS
NTDS = make_demo.NTDS


@pytest.fixture(scope="session")
def demo_result():
    return scan([str(DEMO)], load_baseline("example-hardening"))
