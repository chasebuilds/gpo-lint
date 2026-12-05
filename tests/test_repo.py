import os
import re

from conftest import DEMO, ROOT

EM_DASH = chr(0x2014)
SKIP_DIRS = {"venv", ".venv", "env", "node_modules", "__pycache__", "build", "dist"}
TEXT_EXT = {".py", ".md", ".toml", ".yml", ".yaml", ".txt", ".html", ".json", ".csv", ".xml", ".cfg", ".ini", ""}


def repo_files():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info") and (not d.startswith(".") or d == ".github")]
        for name in filenames:
            yield os.path.join(dirpath, name)


def text_files():
    for path in repo_files():
        if os.path.splitext(path)[1].lower() in TEXT_EXT:
            yield path


def test_no_em_dash_anywhere():
    bad = []
    for path in text_files():
        with open(path, encoding="utf-8", errors="replace") as fh:
            if EM_DASH in fh.read():
                bad.append(os.path.relpath(path, ROOT))
    assert not bad, bad


def test_no_em_dash_in_utf16_samples():
    for path in DEMO.rglob("*.inf"):
        assert EM_DASH not in path.read_bytes().decode("utf-16")


def test_walk_covers_github_workflow():
    assert any(p.endswith("ci.yml") for p in repo_files())


def test_no_drive_letters_or_user_paths_in_docs_and_demo():
    drive = re.compile(r"\b[A-Za-z]:[\\/]")
    bad = []
    for path in text_files():
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        if rel.startswith(("tests/", "src/")) or rel == "docs/screenshots.py":
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if drive.search(text) or re.search(r"[\\/](Users|home)[\\/]", text):
            bad.append(rel)
    assert not bad, bad


def test_demo_uses_example_domain_only():
    text = (DEMO / "corp-example-gpos.xml").read_text(encoding="utf-8")
    domains = set(re.findall(r"<SOMPath>([^/<]+)", text)) | set(re.findall(r"<Domain[^>]*>([^<]+)<", text))
    assert domains == {"corp.example"}
    assert text.count("S-1-5-21-") == text.count("S-1-5-21-1111111111-2222222222-3333333333-")


def test_demo_has_twelve_gpos_and_five_ous():
    text = (DEMO / "corp-example-gpos.xml").read_text(encoding="utf-8")
    assert text.count("<GPO>") == 12
    ous = {p for p in re.findall(r"<SOMPath>([^<]+)</SOMPath>", text) if "/" in p}
    assert len(ous) == 5


def test_ci_matrix():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for needle in ("ubuntu-latest", "windows-latest", '"3.11"', '"3.14"', "actions/checkout@v7", "actions/setup-python@v7", "contents: read", "ruff check", "pytest"):
        assert needle in text


def test_license_holder():
    assert "Copyright (c) 2026 chasebuilds" in (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_readme_cites_only_checked_urls():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    urls = {u for u in re.findall(r"https?://[^\s)>\]]+", text) if not u.startswith("https://github.com/chasebuilds/")}
    allowed = {
        "https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/registry-policy-file-format",
        "https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport",
        "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level",
        "https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/group-policy-hierarchy",
        "https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/overriding-and-blocking-group-policy",
    }
    assert urls <= allowed, urls - allowed


def test_readme_says_thresholds_illustrative():
    text = (ROOT / "README.md").read_text(encoding="utf-8").casefold()
    assert "illustrative" in text and "benchmark" in text


def test_docs_report_present():
    assert (ROOT / "docs" / "report.html").is_file()
    for png in ("overview-light.png", "findings-dark.png"):
        assert (ROOT / "docs" / png).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
