import csv
import io
import json
import re
import subprocess
import sys

import pytest
from conftest import DEMO, ROOT

from gpo_lint import __version__
from gpo_lint.baseline import load_baseline, parse_baseline, shipped
from gpo_lint.cli import main
from gpo_lint.render import CSV_FIELDS, to_csv
from gpo_lint.scan import scan

DRIVE = re.compile(r"\b[A-Za-z]:[\\/]")


def demo_out(fmt, capsys):
    assert main(["scan", str(DEMO), "--format", fmt]) == 0
    return capsys.readouterr().out


@pytest.mark.parametrize("fmt", ["text", "json", "csv", "html"])
def test_each_format_runs(fmt, capsys):
    assert demo_out(fmt, capsys)


@pytest.mark.parametrize("fmt", ["text", "json", "csv", "html"])
def test_output_is_deterministic(fmt, capsys):
    assert demo_out(fmt, capsys) == demo_out(fmt, capsys)


@pytest.mark.parametrize("fmt", ["text", "json", "csv", "html"])
def test_no_drive_letters_or_user_paths(fmt, capsys):
    out = demo_out(fmt, capsys)
    assert not DRIVE.search(out)
    assert "Users" + "\\" not in out and "/home/" not in out and "/Users/" not in out


def test_text_summary(capsys):
    out = demo_out("text", capsys)
    assert out.startswith(f"gpo-lint {__version__}")
    assert "GPOs: 12" in out and "Conflicts (approximate precedence)" in out


def test_json_structure(capsys):
    d = json.loads(demo_out("json", capsys))
    assert d["summary"]["gpos"] == 12
    assert set(d) >= {"findings", "conflicts", "gpos", "soms", "baseline", "inputs"}
    assert d["summary"]["findings"] == len(d["findings"])


def test_json_inputs_are_relative(capsys):
    d = json.loads(demo_out("json", capsys))
    assert all(i.startswith("demo/") for i in d["inputs"])


def test_csv_header_and_rows(capsys):
    rows = list(csv.DictReader(io.StringIO(demo_out("csv", capsys))))
    assert rows and list(rows[0]) == CSV_FIELDS


def test_csv_formula_injection_guarded(tmp_path):
    from conftest import run

    r = run(tmp_path, {"name": "=HYPERLINK(1)", "links": []})
    text = to_csv(r)
    assert ",'=HYPERLINK(1)," in text


def test_html_self_contained(capsys):
    html = demo_out("html", capsys)
    assert "<title>GPO Lint Report</title>" in html
    assert not re.search(r"(src|href)\s*=\s*[\"']https?:", html)
    assert "fonts.googleapis" not in html and "@import" not in html
    assert "prefers-reduced-motion" in html and 'data-theme="dark"' in html


def test_html_data_cannot_break_out_of_script(tmp_path):
    from conftest import run

    from gpo_lint.render import to_html

    html = to_html(run(tmp_path, {"name": "</script><img src=x>", "links": []}))
    assert "</script><img" not in html
    assert html.count("</script>") == 2


def test_output_file(tmp_path, capsys):
    out = tmp_path / "r.json"
    assert main(["scan", str(DEMO), "--format", "json", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["tool"] == "gpo-lint"
    assert "wrote r.json" in capsys.readouterr().err


@pytest.mark.parametrize(("level", "code"), [("high", 1), ("critical", 0), ("none", 0), ("info", 1)])
def test_fail_on(level, code, capsys):
    assert main(["scan", str(DEMO), "--fail-on", level]) == code


def test_missing_path_exit_2(capsys):
    assert main(["scan", "does-not-exist.xml"]) == 2
    assert "no such file" in capsys.readouterr().err


def test_unknown_baseline_exit_2(capsys):
    assert main(["scan", str(DEMO), "--baseline", "nope"]) == 2
    assert "example-hardening" in capsys.readouterr().err


def test_xxe_input_exit_2(tmp_path, capsys):
    p = tmp_path / "evil.xml"
    p.write_bytes(b'<!DOCTYPE GPO [<!ENTITY x SYSTEM "file:///etc/hostname">]><GPO><Name>&x;</Name></GPO>')
    assert main(["scan", str(p)]) == 2
    assert "DOCTYPE" in capsys.readouterr().err


def test_bad_pol_exit_2(tmp_path, capsys):
    p = tmp_path / "Registry.pol"
    p.write_bytes(b"nope")
    assert main(["pol-dump", str(p)]) == 2


def test_baselines_command(capsys):
    assert main(["baselines"]) == 0
    assert capsys.readouterr().out.startswith("example-hardening:")


def test_checks_command(capsys):
    assert main(["checks"]) == 0
    out = capsys.readouterr().out
    assert "GPL001" in out and "GPL075" in out


def test_pol_dump_demo(capsys):
    (pol,) = list(DEMO.glob("sysvol/*/Machine/Registry.pol"))
    assert main(["pol-dump", str(pol)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Registry.pol: 7 entries") and "REG_QWORD" in out and "delete" in out


def test_single_file_input(capsys):
    assert main(["scan", str(DEMO / "corp-example-gpos.xml"), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["inputs"] == ["corp-example-gpos.xml"]


def test_custom_baseline_path(tmp_path, capsys):
    p = tmp_path / "mine.toml"
    p.write_text('name = "mine"\n[account]\nmin_password_length = 6\n', encoding="utf-8")
    assert main(["scan", str(DEMO), "--baseline", str(p), "--format", "json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["baseline"]["name"] == "mine"
    assert not [f for f in d["findings"] if f["id"] == "GPL001"]


def test_module_entry_point():
    r = subprocess.run([sys.executable, "-m", "gpo_lint", "--version"], capture_output=True, text=True, cwd=ROOT, env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")})
    assert r.returncode == 0 and __version__ in r.stdout


def test_shipped_baselines():
    assert list(shipped()) == ["example-hardening"]


def test_example_baseline_values():
    b = load_baseline("example-hardening")
    assert b.min_password_length == 14 and b.lm_compat_min == 5 and b.lockout_threshold_max == 10
    assert [a.label for a in b.audit] == ["Logon", "Account logon", "Privilege use", "Process creation", "Policy change"]
    assert "Domain Users" in b.broad_groups and "SeDebugPrivilege" in b.sensitive_rights


def test_baseline_bad_severity():
    with pytest.raises(ValueError):
        parse_baseline('name = "x"\n[severity]\nGPL001 = "urgent"\n')


def test_baseline_defaults():
    b = parse_baseline('name = "bare"\n')
    assert b.min_password_length == 14 and b.audit == []


def test_demo_counts_stable(demo_result):
    c = demo_result.counts()
    assert c["high"] >= 10 and len(demo_result.conflicts) >= 10


def test_scan_twice_same_json(demo_result):
    from gpo_lint.render import to_json

    again = scan([str(DEMO)], load_baseline("example-hardening"))
    assert to_json(again) == to_json(demo_result)
