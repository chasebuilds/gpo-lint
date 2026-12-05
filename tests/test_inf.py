import make_demo
import pytest
from conftest import DEMO

from gpo_lint.inf import audit_label, decode_text, inf_to_settings, parse_inf, registry_value_from_inf, section

SAMPLE = """[Unicode]
Unicode=yes
; a comment
[System Access]
MinimumPasswordLength = 10
PasswordComplexity = 0
LSAAnonymousNameLookup = 1
[Event Audit]
AuditLogonEvents = 3
AuditPrivilegeUse = 2
AuditPolicyChange = 0
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,5
MACHINE\\Software\\Example\\Names=7,alpha,beta
MACHINE\\Software\\Example\\Banner=1,"Hello"
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544,*S-1-1-0
[Group Membership]
*S-1-5-32-544__Memberof =
*S-1-5-32-544__Members = *S-1-5-21-1-2-3-512,CORP\\Ops
"""


def settings():
    return {s.key: s for s in inf_to_settings(parse_inf(SAMPLE), "GptTmpl.inf")}


def test_sections_parsed():
    sec = parse_inf(SAMPLE)
    assert list(sec) == ["Unicode", "System Access", "Event Audit", "Registry Values", "Privilege Rights", "Group Membership"]


def test_section_lookup_case_insensitive():
    assert section(parse_inf(SAMPLE), "system access")[0] == ("MinimumPasswordLength", "10")


def test_comments_and_blank_lines_skipped():
    assert all(not k.startswith(";") for k, _ in section(parse_inf(SAMPLE), "Unicode"))


def test_lines_before_any_section_ignored():
    assert parse_inf("orphan=1\n[A]\nx=1") == {"A": [("x", "1")]}


def test_account_settings():
    s = settings()
    assert s["account:minimumpasswordlength"].value == 10
    assert s["account:passwordcomplexity"].value == 0
    assert s["account:minimumpasswordlength"].category == "account"


def test_sysaccess_setting():
    assert settings()["sysaccess:lsaanonymousnamelookup"].value == 1


@pytest.mark.parametrize(("key", "label"), [("audit:auditlogonevents", "Success and Failure"), ("audit:auditprivilegeuse", "Failure"), ("audit:auditpolicychange", "No auditing")])
def test_event_audit_bitmask(key, label):
    assert settings()[key].value == label


def test_registry_value_dword():
    s = settings()["reg:hklm\\system\\currentcontrolset\\control\\lsa\\lmcompatibilitylevel"]
    assert s.value == 5
    assert s.name == "Network security: LAN Manager authentication level"


@pytest.mark.parametrize(("text", "value"), [("4,1", 1), ('1,"x y"', "x y"), ("7,a,b", ["a", "b"]), ("4,0x10", 16), ("3,00ff", "00ff"), ("2,%windir%", "%windir%")])
def test_registry_value_from_inf(text, value):
    assert registry_value_from_inf(text) == value


def test_privilege_rights_resolve_sids():
    assert settings()["right:sedebugprivilege"].value == ["Administrators", "Everyone"]


def test_group_membership_members_only():
    s = settings()["rgroup:administrators"]
    assert s.value == ["CORP\\Ops", "Domain Admins"]
    assert len([k for k in settings() if k.startswith("rgroup:")]) == 1


def test_utf16_bom_decoding():
    data = "﻿[System Access]\r\nMinimumPasswordLength = 7\r\n".encode("utf-16-le")
    assert section(parse_inf(data), "System Access") == [("MinimumPasswordLength", "7")]


def test_utf16_without_bom():
    data = "[A]\r\nx=1\r\n".encode("utf-16-le")
    assert decode_text(data).startswith("[A]")


def test_utf8_bom():
    assert decode_text(b"\xef\xbb\xbf[A]") == "[A]"


def test_cp1252_fallback():
    assert decode_text(b"[A]\nx=caf\xe9") .endswith("café")


@pytest.mark.parametrize(("s", "f", "label"), [(True, True, "Success and Failure"), (True, False, "Success"), (False, True, "Failure"), (False, False, "No auditing")])
def test_audit_label(s, f, label):
    assert audit_label(s, f) == label


def test_demo_inf_is_utf16_bom_crlf():
    (inf,) = list(DEMO.glob("sysvol/*/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf"))
    raw = inf.read_bytes()
    assert raw[:2] == b"\xff\xfe"
    assert b"\r\x00\n\x00" in raw
    assert b"\n\x00" not in raw.replace(b"\r\x00\n\x00", b"")


def test_demo_inf_bytes_match_generator():
    """Guards against eol normalisation on checkout: the committed file must equal the generator output byte for byte."""
    (inf,) = list(DEMO.glob("sysvol/*/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf"))
    assert inf.read_bytes() == make_demo.build_inf()


def test_demo_pol_bytes_match_generator():
    (pol,) = list(DEMO.glob("sysvol/*/Machine/Registry.pol"))
    assert pol.read_bytes() == make_demo.build_registry_pol()


def test_gitattributes_protects_binary_samples():
    from conftest import ROOT

    text = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.inf -text" in text and "*.pol binary" in text and "* text=auto eol=lf" in text
