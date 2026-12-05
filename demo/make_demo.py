"""Write the synthetic corp.example demo set into demo/.

    python demo/make_demo.py

Everything here is invented: the domain is corp.example, GPO names, OUs, GUIDs and the domain
SID are made up. GUIDs are uuid5 values of the GPO names so the output is stable.

Output:
  demo/corp-example-gpos.xml   combined report in the Get-GPOReport -All -ReportType Xml shape
  demo/soms.toml               link order and Block Inheritance sidecar (not part of Get-GPOReport)
  demo/sysvol/{GUID}/Machine/Registry.pol
  demo/sysvol/{GUID}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf   (UTF-16LE, CRLF)
"""

from __future__ import annotations

import sys
import uuid
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from gpo_lint.preg import REG_DWORD, REG_MULTI_SZ, REG_QWORD, REG_SZ, build_pol  # noqa: E402

DOMAIN = "corp.example"
DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"
TYPES = "http://www.microsoft.com/GroupPolicy/Types"
SEC_NS = "http://www.microsoft.com/GroupPolicy/Settings/Security"
REG_NS = "http://www.microsoft.com/GroupPolicy/Settings/Registry"
AUD_NS = "http://www.microsoft.com/GroupPolicy/Settings/Auditing"
LUG_NS = "http://www.microsoft.com/GroupPolicy/Settings/Lugs"


def guid(name: str) -> str:
    return "{" + str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{name}.gpo.{DOMAIN}")).upper() + "}"


def ou(*parts: str) -> str:
    return "/".join([DOMAIN, *parts])


LSA = r"MACHINE\System\CurrentControlSet\Control\Lsa"
SRV = r"MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters"
WKS = r"MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"
NTDS = r"MACHINE\System\CurrentControlSet\Services\NTDS\Parameters"

# Each GPO: computer/user enabled, links (som, enabled, enforced), and settings by kind.
GPOS = [
    {
        "name": "Default Domain Policy",
        "links": [(ou(), True, False)],
        "account": {"MinimumPasswordLength": 8, "PasswordComplexity": True, "MaximumPasswordAge": 0, "LockoutBadCount": 0, "ClearTextPassword": False},
        "audit": {"AuditLogonEvents": (True, True), "AuditAccountLogon": (True, False), "AuditPolicyChange": (True, False)},
    },
    {
        "name": "CORP Security Baseline",
        "links": [(ou(), True, True)],
        "account": {"MinimumPasswordLength": 14},
        "secopt": {
            LSA + r"\LmCompatibilityLevel": 5,
            LSA + r"\NoLMHash": 1,
            LSA + r"\RestrictAnonymousSAM": 1,
            LSA + r"\EveryoneIncludesAnonymous": 0,
            SRV + r"\RequireSecuritySignature": 1,
            WKS + r"\RequireSecuritySignature": 1,
        },
        "registry": {
            (r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"): 0,
            (r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"): 1,
        },
        "advaudit": {"Audit Process Creation": 1},
    },
    {
        "name": "Default Domain Controllers Policy",
        "links": [(ou("Domain Controllers"), True, False)],
        "rights": {
            "SeInteractiveLogonRight": ["BUILTIN\\Administrators", "BUILTIN\\Backup Operators", "CORP\\Domain Users"],
            "SeBackupPrivilege": ["BUILTIN\\Administrators", "BUILTIN\\Backup Operators"],
        },
        "secopt": {NTDS + r"\LDAPServerIntegrity": 1},
    },
    {
        "name": "DC Hardening",
        "links": [(ou("Domain Controllers"), True, False)],
        "secopt": {NTDS + r"\LDAPServerIntegrity": 2},
        "audit": {"AuditPrivilegeUse": (True, True)},
    },
    {
        "name": "Workstation Baseline",
        "links": [(ou("Workstations"), True, False)],
        "secopt": {LSA + r"\LmCompatibilityLevel": 3, SRV + r"\SMB1": 0},
        "restricted": {"BUILTIN\\Administrators": ["CORP\\Domain Admins", "CORP\\Workstation Admins"]},
        "policy": [("Windows Components/BitLocker Drive Encryption", "Require additional authentication at startup", "Enabled")],
    },
    {
        "name": "Helpdesk Local Admin",
        "links": [(ou("Workstations"), True, False)],
        "filtering": ["CORP\\Helpdesk Managed PCs"],
        "lugs": {"Administrators": ["CORP\\Helpdesk", "CORP\\Desktop Support", "CORP\\Domain Users", "CORP\\Field Techs"]},
    },
    {
        "name": "Kiosk Lockdown",
        "links": [(ou("Workstations", "Kiosks"), True, False)],
        "user_enabled": False,
        "wmi": "Kiosk hardware models",
        "secopt": {LSA + r"\LmCompatibilityLevel": 2},
        "user_policy": [("Control Panel", "Prohibit access to Control Panel and PC settings", "Enabled")],
    },
    {
        "name": "Server Baseline",
        "links": [(ou("Servers"), True, False)],
        "rights": {"SeDebugPrivilege": ["BUILTIN\\Administrators", "CORP\\Domain Users"], "SeBackupPrivilege": ["BUILTIN\\Backup Operators"]},
        "registry": {(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"): 1},
        "advaudit": {"Audit Process Creation": 0},
    },
    {
        "name": "Legacy App Compat",
        "links": [(ou("Servers", "Legacy"), True, False)],
        "secopt": {
            LSA + r"\LmCompatibilityLevel": 1,
            LSA + r"\NoLMHash": 0,
            LSA + r"\RestrictAnonymous": 0,
            SRV + r"\SMB1": 1,
            SRV + r"\RequireSecuritySignature": 0,
        },
        "sysaccess": {"LSAAnonymousNameLookup": 1},
        "registry": {(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"): 0},
    },
    {
        "name": "Old Printer Mapping",
        "links": [],
        "user_policy": [("Printers", "Point and Print Restrictions", "Disabled")],
    },
    {
        "name": "Empty Test GPO",
        "links": [(ou("Workstations"), False, False)],
    },
    {
        "name": "Retired Pilot",
        "links": [(ou("Servers"), True, False)],
        "computer_enabled": False,
        "user_enabled": False,
        "policy": [("System/Logon", "Always wait for the network at computer startup and logon", "Enabled")],
    },
]

SOMS_TOML = f"""# Link order and Block Inheritance are not part of Get-GPOReport output.
# gpo-lint reads them from a sidecar like this one (export them with Get-GPInheritance).
# links: GPO names (or GUIDs) in link order, first = link order 1.

[[som]]
path = "{ou()}"
links = ["CORP Security Baseline", "Default Domain Policy"]

[[som]]
path = "{ou("Domain Controllers")}"
links = ["Default Domain Controllers Policy", "DC Hardening"]

[[som]]
path = "{ou("Workstations")}"
links = ["Helpdesk Local Admin", "Workstation Baseline", "Empty Test GPO"]

[[som]]
path = "{ou("Workstations", "Kiosks")}"
block_inheritance = true
"""


def _types(tag: str, text: str) -> str:
    return f'<{tag} xmlns="{TYPES}">{escape(text)}</{tag}>'


def _member(name: str) -> str:
    return f"<q1:Member>{_types('Name', name)}</q1:Member>"


def _security(g: dict) -> str:
    items = []
    for name, value in g.get("account", {}).items():
        kind = "Lockout" if name.startswith("Lockout") else "Password"
        tag = "SettingBoolean" if isinstance(value, bool) else "SettingNumber"
        val = str(value).lower() if isinstance(value, bool) else str(value)
        items.append(f"<q1:Account><q1:Name>{name}</q1:Name><q1:{tag}>{val}</q1:{tag}><q1:Type>{kind}</q1:Type></q1:Account>")
    for name, (s, f) in g.get("audit", {}).items():
        items.append(f"<q1:Audit><q1:Name>{name}</q1:Name><q1:SuccessAttempts>{str(s).lower()}</q1:SuccessAttempts><q1:FailureAttempts>{str(f).lower()}</q1:FailureAttempts></q1:Audit>")
    for right, members in g.get("rights", {}).items():
        items.append(f"<q1:UserRightsAssignment><q1:Name>{right}</q1:Name>{''.join(_member(m) for m in members)}</q1:UserRightsAssignment>")
    for key, num in g.get("secopt", {}).items():
        items.append(f"<q1:SecurityOptions><q1:KeyName>{escape(key)}</q1:KeyName><q1:SettingNumber>{num}</q1:SettingNumber></q1:SecurityOptions>")
    for name, num in g.get("sysaccess", {}).items():
        items.append(f"<q1:SecurityOptions><q1:SystemAccessPolicyName>{name}</q1:SystemAccessPolicyName><q1:SettingNumber>{num}</q1:SettingNumber></q1:SecurityOptions>")
    for group, members in g.get("restricted", {}).items():
        items.append(f"<q1:RestrictedGroups><q1:GroupName>{_types('Name', group)}</q1:GroupName>{''.join(_member(m) for m in members)}</q1:RestrictedGroups>")
    if not items:
        return ""
    return f'<ExtensionData><Extension xmlns:q1="{SEC_NS}" xsi:type="q1:SecuritySettings">{"".join(items)}</Extension><Name>Security</Name></ExtensionData>'


def _registry(regs: dict, policies: list) -> str:
    items = []
    for (path, name), num in regs.items():
        items.append(f"<q2:RegistrySetting><q2:KeyPath>{escape(path)}</q2:KeyPath><q2:AdmSetting>false</q2:AdmSetting><q2:Value><q2:Name>{name}</q2:Name><q2:Number>{num}</q2:Number></q2:Value></q2:RegistrySetting>")
    for category, name, state in policies:
        items.append(f"<q2:Policy><q2:Name>{escape(name)}</q2:Name><q2:State>{state}</q2:State><q2:Category>{escape(category)}</q2:Category></q2:Policy>")
    if not items:
        return ""
    return f'<ExtensionData><Extension xmlns:q2="{REG_NS}" xsi:type="q2:RegistrySettings">{"".join(items)}</Extension><Name>Registry</Name></ExtensionData>'


def _advaudit(g: dict) -> str:
    items = [
        f"<q3:AuditSetting><q3:PolicyTarget>System</q3:PolicyTarget><q3:SubcategoryName>{escape(n)}</q3:SubcategoryName><q3:SettingValue>{v}</q3:SettingValue></q3:AuditSetting>"
        for n, v in g.get("advaudit", {}).items()
    ]
    if not items:
        return ""
    return f'<ExtensionData><Extension xmlns:q3="{AUD_NS}" xsi:type="q3:AuditSettings">{"".join(items)}</Extension><Name>Advanced Audit Configuration</Name></ExtensionData>'


def _lugs(g: dict) -> str:
    groups = []
    for group, members in g.get("lugs", {}).items():
        mem = "".join(f'<q4:Member name="{escape(m)}" action="ADD" sid="" />' for m in members)
        groups.append(
            f'<q4:Group name="{group} (built-in)"><q4:Properties action="U" groupSid="S-1-5-32-544" groupName="{group} (built-in)">'
            f"<q4:Members>{mem}</q4:Members></q4:Properties></q4:Group>"
        )
    if not groups:
        return ""
    return f'<ExtensionData><Extension xmlns:q4="{LUG_NS}" xsi:type="q4:LugsSettings"><q4:LocalUsersAndGroups>{"".join(groups)}</q4:LocalUsersAndGroups></Extension><Name>Local Users and Groups</Name></ExtensionData>'


def _trustee(name: str, sid: str) -> str:
    return (
        f"<TrusteePermissions><Trustee>{_types('SID', sid)}{_types('Name', name)}</Trustee>"
        '<Type xsi:type="PermissionType"><PermissionType>Allow</PermissionType></Type><Inherited>false</Inherited>'
        "<Applicability><ToSelf>true</ToSelf><ToDescendantObjects>false</ToDescendantObjects><ToDescendantContainers>false</ToDescendantContainers></Applicability>"
        "<Standard><GPOGroupedAccessEnum>Apply Group Policy</GPOGroupedAccessEnum></Standard><AccessMask>0</AccessMask></TrusteePermissions>"
    )


def gpo_xml(g: dict) -> str:
    filtering = g.get("filtering")
    trustees = (
        "".join(_trustee(n, f"{DOMAIN_SID}-{2100 + i}") for i, n in enumerate(filtering)) if filtering else _trustee("NT AUTHORITY\\Authenticated Users", "S-1-5-11")
    )
    comp = _security(g) + _registry(g.get("registry", {}), g.get("policy", [])) + _advaudit(g) + _lugs(g)
    user = _registry({}, g.get("user_policy", []))
    links = "".join(
        f"<LinksTo><SOMName>{escape(som.rsplit('/', 1)[-1])}</SOMName><SOMPath>{escape(som)}</SOMPath><Enabled>{str(en).lower()}</Enabled><NoOverride>{str(enf).lower()}</NoOverride></LinksTo>"
        for som, en, enf in g["links"]
    )
    wmi = f"<FilterName>{escape(g['wmi'])}</FilterName>" if g.get("wmi") else ""
    parts = [
        "<GPO>",
        f"<Identifier>{_types('Identifier', guid(g['name']))}{_types('Domain', DOMAIN)}</Identifier>",
        f"<Name>{escape(g['name'])}</Name>",
        "<IncludeComments>true</IncludeComments>",
        "<CreatedTime>2026-01-05T09:00:00</CreatedTime><ModifiedTime>2026-11-20T14:30:00</ModifiedTime><ReadTime>2026-12-01T08:00:00Z</ReadTime>",
        f'<SecurityDescriptor><Permissions xmlns="http://www.microsoft.com/GroupPolicy/Types/Security"><InheritsFromParent>false</InheritsFromParent>{trustees}</Permissions></SecurityDescriptor>',
        f"<FilterDataAvailable>true</FilterDataAvailable>{wmi}",
        f"<Computer><VersionDirectory>4</VersionDirectory><VersionSysvol>4</VersionSysvol><Enabled>{str(g.get('computer_enabled', True)).lower()}</Enabled>{comp}</Computer>",
        f"<User><VersionDirectory>1</VersionDirectory><VersionSysvol>1</VersionSysvol><Enabled>{str(g.get('user_enabled', True)).lower()}</Enabled>{user}</User>",
        links,
        "</GPO>",
    ]
    return "".join(parts)


def build_report() -> str:
    ns = 'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://www.microsoft.com/GroupPolicy/Settings"'
    body = "\n".join("  " + gpo_xml(g) for g in GPOS)
    return f'<?xml version="1.0" encoding="utf-8"?>\n<GPOS {ns}>\n{body}\n</GPOS>\n'


POL_ENTRIES = [
    (r"Software\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", REG_DWORD, 0),
    (r"System\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", REG_DWORD, 1),
    (r"Software\Policies\Microsoft\Windows\EventLog\Security", "MaxSize", REG_DWORD, 196608),
    (r"Software\Policies\CorpExample\AppGateway", "AllowedHosts", REG_MULTI_SZ, ["app01.corp.example", "app02.corp.example"]),
    (r"Software\Policies\CorpExample\AppGateway", "BannerText", REG_SZ, "Authorized use only"),
    (r"Software\Policies\CorpExample\AppGateway", "QuotaBytes", REG_QWORD, 10737418240),
    (r"Software\Policies\Microsoft\Windows\Explorer", "**del.NoAutoplayfornonVolume", REG_SZ, " "),
]

INF_LINES = [
    "[Unicode]",
    "Unicode=yes",
    "[Version]",
    'signature="$CHICAGO$"',
    "Revision=1",
    "[System Access]",
    "LockoutBadCount = 50",
    "[Privilege Rights]",
    "SeImpersonatePrivilege = *S-1-5-19,*S-1-5-20,*S-1-5-6,*S-1-1-0",
    "[Registry Values]",
    r"MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM=4,0",
    "[Group Membership]",
    "*S-1-5-32-544__Memberof =",
    f"*S-1-5-32-544__Members = *{DOMAIN_SID}-512,*S-1-5-11",
]


def build_inf() -> bytes:
    """UTF-16LE with BOM and CRLF line ends, like the files the security editor writes."""
    return "﻿".encode("utf-16-le") + ("\r\n".join(INF_LINES) + "\r\n").encode("utf-16-le")


def build_registry_pol() -> bytes:
    return build_pol(POL_ENTRIES)


def write_all(out: Path) -> list[Path]:
    written = []
    report = out / "corp-example-gpos.xml"
    report.write_text(build_report(), encoding="utf-8", newline="\n")
    soms = out / "soms.toml"
    soms.write_text(SOMS_TOML, encoding="utf-8", newline="\n")
    pol = out / "sysvol" / guid("Server Baseline") / "Machine" / "Registry.pol"
    inf = out / "sysvol" / guid("Legacy App Compat") / "Machine" / "Microsoft" / "Windows NT" / "SecEdit" / "GptTmpl.inf"
    for p, data in ((pol, build_registry_pol()), (inf, build_inf())):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    written += [report, soms, pol, inf]
    return written


if __name__ == "__main__":
    for p in write_all(HERE):
        print(f"wrote {p.relative_to(HERE.parent).as_posix()}")
