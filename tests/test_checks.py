import pytest
from conftest import LSA, NTDS, SRV, WKS, ids, ou, run

from gpo_lint.baseline import parse_baseline
from gpo_lint.checks import CHECKS, FIX, as_int
from gpo_lint.loader import load
from gpo_lint.rsop import build_all

DOM = [(ou(), True, False)]
DC = [(ou("Domain Controllers"), True, False)]
WDIGEST = (r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
PPL = (r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")


def g(name="Test GPO", links=None, **kw):
    return {"name": name, "links": DOM if links is None else links, **kw}


# (check id, GPO that should trigger it, GPO that should not)
CASES = [
    ("GPL001", g(account={"MinimumPasswordLength": 10}), g(account={"MinimumPasswordLength": 14})),
    ("GPL002", g(account={"PasswordComplexity": False}), g(account={"PasswordComplexity": True})),
    ("GPL003", g(account={"MaximumPasswordAge": 0}), g(account={"MaximumPasswordAge": 365})),
    ("GPL004", g(account={"LockoutBadCount": 0}), g(account={"LockoutBadCount": 5})),
    ("GPL005", g(account={"ClearTextPassword": True}), g(account={"ClearTextPassword": False})),
    ("GPL010", g(secopt={LSA + r"\LmCompatibilityLevel": 2}), g(secopt={LSA + r"\LmCompatibilityLevel": 5})),
    ("GPL011", g(secopt={LSA + r"\NoLMHash": 0}), g(secopt={LSA + r"\NoLMHash": 1})),
    ("GPL012", g(secopt={SRV + r"\RequireSecuritySignature": 0}), g(secopt={SRV + r"\RequireSecuritySignature": 1})),
    ("GPL013", g(secopt={WKS + r"\RequireSecuritySignature": 0}), g(secopt={WKS + r"\RequireSecuritySignature": 1})),
    ("GPL014", g(secopt={SRV + r"\SMB1": 1}), g(secopt={SRV + r"\SMB1": 0})),
    ("GPL015", g(secopt={NTDS + r"\LDAPServerIntegrity": 1}, links=DC), g(secopt={NTDS + r"\LDAPServerIntegrity": 2}, links=DC)),
    ("GPL016", g(secopt={NTDS + r"\LdapEnforceChannelBinding": 1}), g(secopt={NTDS + r"\LdapEnforceChannelBinding": 2})),
    ("GPL020", g(secopt={LSA + r"\RestrictAnonymousSAM": 0}), g(secopt={LSA + r"\RestrictAnonymousSAM": 1})),
    ("GPL021", g(secopt={LSA + r"\RestrictAnonymous": 0}), g(secopt={LSA + r"\RestrictAnonymous": 1})),
    ("GPL022", g(secopt={LSA + r"\EveryoneIncludesAnonymous": 1}), g(secopt={LSA + r"\EveryoneIncludesAnonymous": 0})),
    ("GPL023", g(sysaccess={"LSAAnonymousNameLookup": 1}), g(sysaccess={"LSAAnonymousNameLookup": 0})),
    ("GPL024", g(secopt={SRV + r"\RestrictNullSessAccess": 0}), g(secopt={SRV + r"\RestrictNullSessAccess": 1})),
    ("GPL030", g(registry={WDIGEST: 1}), g(registry={WDIGEST: 0})),
    ("GPL031", g(registry={PPL: 0}), g(registry={PPL: 1})),
    ("GPL050", g(rights={"SeDebugPrivilege": ["BUILTIN\\Administrators", "Everyone"]}), g(rights={"SeDebugPrivilege": ["BUILTIN\\Administrators"]})),
    ("GPL051", g(rights={"SeInteractiveLogonRight": ["CORP\\Domain Users"]}, links=DC), g(rights={"SeInteractiveLogonRight": ["BUILTIN\\Administrators"]}, links=DC)),
    ("GPL060", g(restricted={"BUILTIN\\Administrators": ["NT AUTHORITY\\Authenticated Users"]}), g(restricted={"BUILTIN\\Administrators": ["CORP\\Domain Admins"]})),
    ("GPL070", g(links=[], account={"PasswordComplexity": True}), g(account={"PasswordComplexity": True})),
    ("GPL071", g(links=[(ou(), False, False)], account={"PasswordComplexity": True}), g(account={"PasswordComplexity": True})),
    ("GPL072", g(), g(account={"PasswordComplexity": True})),
    ("GPL073", g(computer_enabled=False, user_enabled=False, account={"PasswordComplexity": True}), g(account={"PasswordComplexity": True})),
    ("GPL074", g(user_enabled=False, user_policy=[("Cat", "Thing", "Enabled")]), g(user_policy=[("Cat", "Thing", "Enabled")])),
]


@pytest.mark.parametrize(("cid", "bad", "good"), CASES, ids=[c[0] for c in CASES])
def test_check_positive(tmp_path, cid, bad, good):
    found = ids(run(tmp_path, bad), cid)
    assert found, cid
    f = found[0]
    assert f.gpo == "Test GPO" and f.fix and f.rationale and f.evidence


@pytest.mark.parametrize(("cid", "bad", "good"), CASES, ids=[c[0] for c in CASES])
def test_check_negative(tmp_path, cid, bad, good):
    assert not ids(run(tmp_path, good), cid)


def test_every_check_has_fix_and_rationale():
    assert set(CHECKS) == set(FIX)
    assert all(c.rationale and c.title for c in CHECKS.values())


def test_password_length_very_short_is_high(tmp_path):
    (f,) = ids(run(tmp_path, g(account={"MinimumPasswordLength": 6})), "GPL001")
    assert f.severity == "high"


def test_lockout_too_high_is_low(tmp_path):
    (f,) = ids(run(tmp_path, g(account={"LockoutBadCount": 50})), "GPL004")
    assert f.severity == "low" and "50" in f.evidence


def test_lockout_at_limit_ok(tmp_path):
    assert not ids(run(tmp_path, g(account={"LockoutBadCount": 10})), "GPL004")


@pytest.mark.parametrize(("level", "sev"), [(0, "high"), (1, "high"), (2, "high"), (3, "medium"), (4, "medium")])
def test_lm_level_severity(tmp_path, level, sev):
    (f,) = ids(run(tmp_path, g(secopt={LSA + r"\LmCompatibilityLevel": level})), "GPL010")
    assert f.severity == sev


def test_smb1_client_driver(tmp_path):
    key = r"MACHINE\System\CurrentControlSet\Services\mrxsmb10\Start"
    assert ids(run(tmp_path, g(secopt={key: 3})), "GPL014")
    assert not ids(run(tmp_path / "b", g(secopt={key: 4})), "GPL014")


def test_ldap_signing_outside_dc_is_medium(tmp_path):
    (f,) = ids(run(tmp_path, g(secopt={NTDS + r"\LDAPServerIntegrity": 0})), "GPL015")
    assert f.severity == "medium"


def test_ldap_signing_on_dc_is_high(tmp_path):
    (f,) = ids(run(tmp_path, g(secopt={NTDS + r"\LDAPServerIntegrity": 0}, links=DC)), "GPL015")
    assert f.severity == "high"


def test_dc_not_configured_ldap(tmp_path):
    r = run(tmp_path, g(links=DC, account={"PasswordComplexity": True}))
    assert len(ids(r, "GPL017")) == 2


def test_dc_configured_ldap_no_gpl017(tmp_path):
    r = run(tmp_path, g(links=DC, secopt={NTDS + r"\LDAPServerIntegrity": 2, NTDS + r"\LdapEnforceChannelBinding": 2}))
    assert not ids(r, "GPL017")


def test_dc_only_right_not_flagged_off_dc(tmp_path):
    assert not ids(run(tmp_path, g(rights={"SeInteractiveLogonRight": ["CORP\\Domain Users"]})), "GPL051")


@pytest.mark.parametrize("right", ["SeDebugPrivilege", "SeBackupPrivilege", "SeTcbPrivilege", "SeImpersonatePrivilege"])
@pytest.mark.parametrize("who", ["Everyone", "NT AUTHORITY\\Authenticated Users", "CORP\\Domain Users", "BUILTIN\\Users"])
def test_sensitive_rights_broad_groups(tmp_path, right, who):
    (f,) = ids(run(tmp_path, g(rights={right: [who]})), "GPL050")
    assert right in f.setting


def test_broad_group_by_sid(tmp_path):
    xml_gpo = g(rights={"SeTcbPrivilege": ["*S-1-1-0"]})
    assert ids(run(tmp_path, xml_gpo), "GPL050")


def test_gpp_add_broad_group_to_admins(tmp_path):
    (f,) = ids(run(tmp_path, g(lugs={"Administrators": ["CORP\\Domain Users"]})), "GPL060")
    assert "Preference group" in f.setting


def test_gpp_add_named_group_ok(tmp_path):
    assert not ids(run(tmp_path, g(lugs={"Administrators": ["CORP\\Helpdesk"]})), "GPL060")


def test_local_admin_sprawl(tmp_path):
    r = run(tmp_path, g(lugs={"Administrators": ["CORP\\A", "CORP\\B", "CORP\\C", "CORP\\D"]}))
    (f,) = ids(r, "GPL061")
    assert "4 principals" in f.evidence


def test_local_admin_under_limit(tmp_path):
    assert not ids(run(tmp_path, g(lugs={"Administrators": ["CORP\\A", "CORP\\B"]})), "GPL061")


def test_restricted_groups_only_winner_counts_for_sprawl(tmp_path):
    a = g("A", restricted={"BUILTIN\\Administrators": ["CORP\\X1", "CORP\\X2"]})
    b = g("B", links=[(ou("OU1"), True, False)], restricted={"BUILTIN\\Administrators": ["CORP\\Y1"]})
    r = run(tmp_path, a, b)
    view = next(v for v in r.to_dict()["soms"] if v["som"] == ou("OU1"))
    assert [m["member"] for m in view["local_admins"]] == ["CORP\\Y1"]


AUDIT_OK = {"AuditLogonEvents": (True, True), "AuditAccountLogon": (True, True), "AuditPrivilegeUse": (True, True), "AuditProcessTracking": (True, False), "AuditPolicyChange": (True, False)}
CMD = (r"Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled")


def test_audit_full_baseline_no_gaps(tmp_path):
    r = run(tmp_path, g(audit=AUDIT_OK, registry={CMD: 1}))
    assert not ids(r, "GPL040") and not ids(r, "GPL041")


def test_audit_missing_failure(tmp_path):
    r = run(tmp_path, g(audit={**AUDIT_OK, "AuditLogonEvents": (True, False)}, registry={CMD: 1}))
    (f,) = ids(r, "GPL040")
    assert f.severity == "medium" and "Success and Failure" in f.evidence


def test_audit_not_configured_is_low(tmp_path):
    r = run(tmp_path, g(audit={k: v for k, v in AUDIT_OK.items() if k != "AuditPolicyChange"}, registry={CMD: 1}))
    (f,) = ids(r, "GPL040")
    assert f.severity == "low" and f.gpo == "(not configured)"


def test_advanced_audit_satisfies_baseline(tmp_path):
    basic = {k: v for k, v in AUDIT_OK.items() if k != "AuditProcessTracking"}
    r = run(tmp_path, g(audit=basic, advaudit={"Audit Process Creation": 1}, registry={CMD: 1}))
    assert not ids(r, "GPL040")


def test_cmdline_missing(tmp_path):
    (f,) = ids(run(tmp_path, g(audit=AUDIT_OK)), "GPL041")
    assert f.gpo == "(not configured)"


def test_cmdline_explicitly_off(tmp_path):
    (f,) = ids(run(tmp_path, g(audit=AUDIT_OK, registry={CMD: 0})), "GPL041")
    assert f.gpo == "Test GPO"


def test_cmdline_not_needed_without_process_audit(tmp_path):
    audit = {k: v for k, v in AUDIT_OK.items() if k != "AuditProcessTracking"}
    assert not ids(run(tmp_path, g(audit=audit)), "GPL041")


def test_audit_gap_merged_across_ous(tmp_path):
    a = g("Dom", audit={"AuditLogonEvents": (True, False)})
    b = g("OU", links=[(ou("A"), True, False)], account={"PasswordComplexity": True})
    c = g("OU2", links=[(ou("B"), True, False)], account={"PasswordComplexity": True})
    found = [f for f in ids(run(tmp_path, a, b, c), "GPL040") if f.setting == "AuditLogonEvents"]
    assert len(found) == 1 and found[0].som.count(";") == 2


def test_conflict_finding(tmp_path):
    a = g("A", account={"MinimumPasswordLength": 14})
    b = g("B", account={"MinimumPasswordLength": 15})
    (f,) = ids(run(tmp_path, a, b), "GPL075")
    assert "wins" in f.evidence


def test_same_value_no_conflict(tmp_path):
    a = g("A", account={"MinimumPasswordLength": 14})
    b = g("B", account={"MinimumPasswordLength": 14})
    assert not ids(run(tmp_path, a, b), "GPL075")


def test_disabled_check(tmp_path):
    from gpo_lint.scan import scan

    path = tmp_path / "b.toml"
    path.write_text('name = "x"\n[checks]\ndisabled = ["GPL001"]\n', encoding="utf-8")
    run(tmp_path, g(account={"MinimumPasswordLength": 4}))
    from gpo_lint.baseline import load_baseline

    r = scan([str(tmp_path / "in")], load_baseline(str(path)))
    assert not ids(r, "GPL001")


def test_severity_override(tmp_path):
    from gpo_lint.baseline import load_baseline
    from gpo_lint.scan import scan

    path = tmp_path / "b.toml"
    path.write_text('name = "x"\n[severity]\nGPL070 = "info"\n', encoding="utf-8")
    run(tmp_path, g(links=[], account={"PasswordComplexity": True}))
    (f,) = ids(scan([str(tmp_path / "in")], load_baseline(str(path))), "GPL070")
    assert f.severity == "info"


def test_custom_threshold(tmp_path):
    b = parse_baseline('name = "x"\n[account]\nmin_password_length = 8\n')
    inv_dir = tmp_path / "in"
    run(tmp_path, g(account={"MinimumPasswordLength": 10}))
    inv = load([str(inv_dir)])
    from gpo_lint.checks import run_checks

    assert not [f for f in run_checks(inv, build_all(inv.gpos, inv.soms), b) if f.check_id == "GPL001"]


def test_deleted_registry_value_not_flagged(tmp_path):
    from gpo_lint.preg import REG_SZ, build_pol

    pol = build_pol([(r"System\CurrentControlSet\Control\SecurityProviders\WDigest", "**del.UseLogonCredential", REG_SZ, " ")])
    guid = "{11111111-2222-3333-4444-555555555555}"
    r = run(tmp_path, g(account={"PasswordComplexity": True}), files={f"sysvol/{guid}/Machine/Registry.pol": pol})
    assert not ids(r, "GPL030")


def test_sysvol_pol_attaches_to_report_gpo(tmp_path):
    import make_demo

    from gpo_lint.preg import REG_DWORD, build_pol

    pol = build_pol([(r"System\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", REG_DWORD, 1)])
    guid = make_demo.guid("Test GPO")
    r = run(tmp_path, g(account={"PasswordComplexity": True}), files={f"sysvol/{guid}/Machine/Registry.pol": pol})
    (f,) = ids(r, "GPL030")
    assert f.gpo == "Test GPO" and "Registry.pol" in f.evidence


def test_loose_inf_is_checked_but_not_hygiene(tmp_path):
    import make_demo

    r = run(tmp_path, g(account={"PasswordComplexity": True}), files={"loose/GptTmpl.inf": make_demo.build_inf()})
    assert ids(r, "GPL004") and ids(r, "GPL050")
    assert not [f for f in ids(r, "GPL070") if "GptTmpl" in f.gpo]


@pytest.mark.parametrize(("text", "value"), [(5, 5), ("7", 7), ("0x10", 16), (True, 1), ("abc", None)])
def test_as_int(text, value):
    assert as_int(text) == value


def test_findings_sorted_by_severity(tmp_path):
    r = run(tmp_path, g(account={"ClearTextPassword": True, "MaximumPasswordAge": 0, "MinimumPasswordLength": 10}))
    ranks = [f.severity for f in r.findings]
    order = ["critical", "high", "medium", "low", "info"]
    assert ranks == sorted(ranks, key=order.index)
