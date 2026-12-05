import pytest
from conftest import ou, run

from gpo_lint.model import GPO, Link, Setting, som_key
from gpo_lint.rsop import ancestors, build_all, build_view, conflicts, is_dc_som, precedence_key, som_display, why


def mk(name, *links, value=None, key="account:minimumpasswordlength", section="computer", computer=True, user=True):
    g = GPO(name=name, guid="{" + name + "}", computer_enabled=computer, user_enabled=user)
    for link in links:
        g.links.append(link)
    if value is not None:
        g.add(Setting(section, "account", key, "MinimumPasswordLength", value, "t"))
    return g


def L(path, enabled=True, enforced=False, order=None):
    return Link(path, enabled=enabled, enforced=enforced, link_order=order)


class Info:
    def __init__(self, path, block=False):
        self.path, self.block_inheritance, self.link_order = path, block, []


def view(target, gpos, soms=None):
    return build_view(som_key(target), target, gpos, soms or {})


def winner(v, key="account:minimumpasswordlength", section="computer"):
    r = v.resolved[(section, key)]
    return r.winner.applied.gpo.name, r.winner.setting.value


def test_closer_link_wins():
    gpos = [mk("Dom", L(ou()), value=8), mk("OU", L(ou("A")), value=12)]
    assert winner(view(ou("A"), gpos)) == ("OU", 12)


def test_domain_view_ignores_ou_links():
    gpos = [mk("Dom", L(ou()), value=8), mk("OU", L(ou("A")), value=12)]
    assert winner(view(ou(), gpos)) == ("Dom", 8)


def test_enforced_beats_closer_link():
    gpos = [mk("Dom", L(ou(), enforced=True), value=8), mk("OU", L(ou("A")), value=12)]
    assert winner(view(ou("A"), gpos)) == ("Dom", 8)


def test_higher_enforced_beats_lower_enforced():
    gpos = [mk("Dom", L(ou(), enforced=True), value=8), mk("OU", L(ou("A"), enforced=True), value=12)]
    assert winner(view(ou("A", "B"), gpos)) == ("Dom", 8)


def test_link_order_one_wins_in_same_som():
    gpos = [mk("Second", L(ou(), order=2), value=8), mk("First", L(ou(), order=1), value=12)]
    assert winner(view(ou(), gpos)) == ("First", 12)


def test_document_order_used_without_link_order():
    gpos = [mk("Listed1", L(ou()), value=8), mk("Listed2", L(ou()), value=12)]
    assert winner(view(ou(), gpos)) == ("Listed1", 8)


def test_block_inheritance_drops_parent_links():
    gpos = [mk("Dom", L(ou()), value=8), mk("Mid", L(ou("A")), value=10)]
    v = view(ou("A", "B"), gpos, {som_key(ou("A", "B")): Info(ou("A", "B"), block=True)})
    assert ("computer", "account:minimumpasswordlength") not in v.resolved
    assert {s[0].name for s in v.skipped} == {"Dom", "Mid"}
    assert all("Block Inheritance" in s[2] for s in v.skipped)


def test_enforced_survives_block_inheritance():
    gpos = [mk("Dom", L(ou(), enforced=True), value=8), mk("Kid", L(ou("A")), value=12)]
    v = view(ou("A"), gpos, {som_key(ou("A")): Info(ou("A"), block=True)})
    assert winner(v) == ("Dom", 8)


def test_block_at_middle_keeps_links_below():
    gpos = [mk("Dom", L(ou()), value=8), mk("Mid", L(ou("A")), value=10), mk("Leaf", L(ou("A", "B")), key="x", value=1)]
    v = view(ou("A", "B"), gpos, {som_key(ou("A")): Info(ou("A"), block=True)})
    assert winner(v) == ("Mid", 10)
    assert [s[0].name for s in v.skipped] == ["Dom"]


def test_disabled_link_skipped():
    gpos = [mk("Dom", L(ou(), enabled=False), value=8)]
    v = view(ou(), gpos)
    assert not v.resolved and v.skipped[0][2] == "link disabled"


def test_disabled_section_contributes_nothing():
    gpos = [mk("Off", L(ou()), value=8, computer=False), mk("On", L(ou()), value=12)]
    assert winner(view(ou(), gpos)) == ("On", 12)


def test_user_section_independent():
    gpos = [mk("U", L(ou()), value=1, section="user", key="reg:hkcu\\x", user=True, computer=False)]
    assert winner(view(ou(), gpos), "reg:hkcu\\x", "user") == ("U", 1)


def test_unrelated_branch_not_applied():
    gpos = [mk("Other", L(ou("B")), value=8)]
    assert not view(ou("A"), gpos).resolved


def test_som_matching_case_insensitive():
    gpos = [mk("Dom", L("CORP.EXAMPLE/Servers"), value=8)]
    assert winner(view("corp.example/servers", gpos)) == ("Dom", 8)


def test_precedence_order_full():
    gpos = [
        mk("DomEnf", L(ou(), enforced=True)),
        mk("Dom", L(ou())),
        mk("OUEnf", L(ou("A"), enforced=True)),
        mk("OU1", L(ou("A"), order=1)),
        mk("OU2", L(ou("A"), order=2)),
    ]
    v = view(ou("A"), gpos)
    assert [a.gpo.name for a in v.chain] == ["DomEnf", "OUEnf", "OU1", "OU2", "Dom"]


def test_precedence_key_enforced_first():
    gpos = [mk("A", L(ou())), mk("B", L(ou(), enforced=True))]
    v = view(ou(), gpos)
    assert precedence_key(v.chain[0]) < precedence_key(v.chain[1])
    assert v.chain[0].gpo.name == "B"


@pytest.mark.parametrize(
    ("gpos", "fragment"),
    [
        ([mk("E", L(ou(), enforced=True), value=1), mk("N", L(ou("A")), value=2)], "Enforced"),
        ([mk("E1", L(ou(), enforced=True), value=1), mk("E2", L(ou("A"), enforced=True), value=2)], "higher container"),
        ([mk("P", L(ou()), value=1), mk("C", L(ou("A")), value=2)], "closer"),
        ([mk("F", L(ou("A"), order=1), value=1), mk("S", L(ou("A"), order=2), value=2)], "link order 1 beats link order 2"),
    ],
)
def test_why_explanations(gpos, fragment):
    v = view(ou("A"), gpos)
    r = v.resolved[("computer", "account:minimumpasswordlength")]
    assert fragment in why(r.winner.applied, r.losers[0].applied)


def test_conflicts_merge_across_soms():
    gpos = [mk("E", L(ou(), enforced=True), value=1), mk("N", L(ou()), value=2), mk("X", L(ou("A")), key="other", value=1)]
    (c,) = conflicts(build_all(gpos, {}))
    assert c.winner_gpo == "E" and c.soms == [ou(), ou("A")]


def test_conflict_dict_shape():
    gpos = [mk("A", L(ou(), order=1), value=1), mk("B", L(ou(), order=2), value=2)]
    (c,) = conflicts(build_all(gpos, {}))
    d = c.to_dict()
    assert d["winner"]["gpo"] == "A" and d["losers"][0]["gpo"] == "B" and "why" in d["losers"][0]


def test_no_conflict_for_equal_values():
    gpos = [mk("A", L(ou()), value=1), mk("B", L(ou()), value=1)]
    assert conflicts(build_all(gpos, {})) == []


def test_all_soms_includes_ancestors():
    gpos = [mk("Deep", L(ou("A", "B", "C")))]
    assert [v.display for v in build_all(gpos, {})] == [ou(), ou("A"), ou("A", "B"), ou("A", "B", "C")]


def test_ancestors():
    assert ancestors("a/b/c") == ["a", "a/b", "a/b/c"]


def test_som_display_normalises_slashes():
    assert som_display("corp.example\\Servers/") == "corp.example/Servers"


@pytest.mark.parametrize(("path", "dc"), [(ou("Domain Controllers"), True), (ou("domain controllers"), True), (ou("Servers"), False), (ou(), False)])
def test_is_dc_som(path, dc):
    assert is_dc_som(path) is dc


def test_sidecar_link_order_and_block(tmp_path):
    soms = f'[[som]]\npath = "{ou()}"\nlinks = ["Second", "First"]\n\n[[som]]\npath = "{ou("K")}"\nblock_inheritance = true\n'
    a = {"name": "First", "links": [(ou(), True, False)], "account": {"MinimumPasswordLength": 10}}
    b = {"name": "Second", "links": [(ou(), True, False)], "account": {"MinimumPasswordLength": 12}}
    k = {"name": "Kiosk", "links": [(ou("K"), True, False)], "account": {"PasswordComplexity": True}}
    r = run(tmp_path, a, b, k, soms=soms).to_dict()
    dom = next(v for v in r["soms"] if v["som"] == ou())
    assert dom["precedence"][0]["gpo"] == "Second"
    kiosk = next(v for v in r["soms"] if v["som"] == ou("K"))
    assert kiosk["block_inheritance"] and [p["gpo"] for p in kiosk["precedence"]] == ["Kiosk"]


def test_demo_kiosk_scenario(demo_result):
    kiosk = next(v for v in demo_result.to_dict()["soms"] if v["som"].endswith("Kiosks"))
    names = [p["gpo"] for p in kiosk["precedence"]]
    assert names == ["CORP Security Baseline", "Kiosk Lockdown"]
    lm = next(s for s in kiosk["settings"] if s["name"] == "Network security: LAN Manager authentication level")
    assert lm["winner"] == "CORP Security Baseline" and lm["value"] == "5"
    assert any("Block Inheritance" in s["reason"] for s in kiosk["skipped"])


def test_demo_dc_link_order_conflict(demo_result):
    c = next(c for c in demo_result.conflicts if c.name.startswith("Domain controller: LDAP server signing"))
    assert c.winner_gpo == "Default Domain Controllers Policy" and c.winner_value == "1"
    assert "link order 1 beats link order 2" in c.losers[0][3]
