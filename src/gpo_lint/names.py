"""Name normalisation: registry paths, security principals and well-known registry keys."""

from __future__ import annotations

import re

HIVES = {
    "machine": "HKLM",
    "hklm": "HKLM",
    "hkey_local_machine": "HKLM",
    "user": "HKCU",
    "hkcu": "HKCU",
    "hkey_current_user": "HKCU",
}

WELL_KNOWN_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-4": "Interactive",
    "S-1-5-18": "Local System",
    "S-1-5-19": "Local Service",
    "S-1-5-20": "Network Service",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-6": "Service",
}
DOMAIN_RIDS = {"512": "Domain Admins", "513": "Domain Users", "514": "Domain Guests", "515": "Domain Computers", "519": "Enterprise Admins"}
_DOMAIN_SID = re.compile(r"^S-1-5-21-\d+-\d+-\d+-(\d+)$", re.IGNORECASE)

# Friendly labels for the registry values the checks read.
LSA = r"HKLM\System\CurrentControlSet\Control\Lsa"
SVC = r"HKLM\System\CurrentControlSet\Services"
KNOWN_KEYS = {
    "lm_compat": (LSA + r"\LmCompatibilityLevel", "Network security: LAN Manager authentication level"),
    "no_lm_hash": (LSA + r"\NoLMHash", "Network security: Do not store LAN Manager hash value on next password change"),
    "restrict_anon_sam": (LSA + r"\RestrictAnonymousSAM", "Network access: Do not allow anonymous enumeration of SAM accounts"),
    "restrict_anon": (LSA + r"\RestrictAnonymous", "Network access: Do not allow anonymous enumeration of SAM accounts and shares"),
    "everyone_anon": (LSA + r"\EveryoneIncludesAnonymous", "Network access: Let Everyone permissions apply to anonymous users"),
    "run_as_ppl": (LSA + r"\RunAsPPL", "LSA protection (RunAsPPL)"),
    "smb_server_sign": (SVC + r"\LanManServer\Parameters\RequireSecuritySignature", "Microsoft network server: Digitally sign communications (always)"),
    "smb_client_sign": (SVC + r"\LanmanWorkstation\Parameters\RequireSecuritySignature", "Microsoft network client: Digitally sign communications (always)"),
    "smb1_server": (SVC + r"\LanmanServer\Parameters\SMB1", "SMBv1 server (LanmanServer SMB1)"),
    "smb1_client": (SVC + r"\mrxsmb10\Start", "SMBv1 client driver (mrxsmb10 Start)"),
    "null_sess": (SVC + r"\LanManServer\Parameters\RestrictNullSessAccess", "Network access: Restrict anonymous access to Named Pipes and Shares"),
    "ldap_server_sign": (SVC + r"\NTDS\Parameters\LDAPServerIntegrity", "Domain controller: LDAP server signing requirements"),
    "ldap_cbt": (SVC + r"\NTDS\Parameters\LdapEnforceChannelBinding", "Domain controller: LDAP server channel binding token requirements"),
    "wdigest": (r"HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential", "WDigest authentication (UseLogonCredential)"),
    "cmdline": (
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled",
        "Include command line in process creation events",
    ),
}


def split_hive(path: str, default_hive: str = "HKLM") -> tuple[str, str]:
    parts = path.replace("/", "\\").strip("\\").split("\\", 1)
    hive = HIVES.get(parts[0].casefold())
    if hive:
        return hive, parts[1] if len(parts) > 1 else ""
    return default_hive, path.replace("/", "\\").strip("\\")


def reg_display(hive: str, key_path: str, value_name: str) -> str:
    return f"{hive}\\{key_path.strip(chr(92))}\\{value_name}"


def reg_key(hive: str, key_path: str, value_name: str) -> str:
    return "reg:" + reg_display(hive, key_path, value_name).casefold()


def known_reg_key(name: str) -> str:
    full = KNOWN_KEYS[name][0]
    hive, rest = split_hive(full)
    key_path, _, value = rest.rpartition("\\")
    return reg_key(hive, key_path, value)


def known_label(name: str) -> str:
    return KNOWN_KEYS[name][1]


def friendly_reg(display: str) -> str:
    folded = "reg:" + display.casefold()
    for name in KNOWN_KEYS:
        if known_reg_key(name) == folded:
            return known_label(name)
    return display


def principal_label(raw: str) -> str:
    """Turn ``*S-1-5-11``, ``S-1-5-11`` or ``NT AUTHORITY\\Authenticated Users`` into a readable name."""
    text = raw.strip()
    sid = text.lstrip("*")
    if sid.upper().startswith("S-1-"):
        known = WELL_KNOWN_SIDS.get(sid.upper())
        if known:
            return known
        m = _DOMAIN_SID.match(sid)
        if m and m.group(1) in DOMAIN_RIDS:
            return DOMAIN_RIDS[m.group(1)]
        return sid.upper()
    return text


def principal_short(raw: str) -> str:
    label = principal_label(raw)
    return label.rsplit("\\", 1)[-1].strip()


def is_broad(raw: str, broad_names: list[str]) -> bool:
    short = principal_short(raw).casefold()
    return short in {b.casefold() for b in broad_names}


def normalize_guid(text: str) -> str:
    g = text.strip().strip("{}").upper()
    return "{" + g + "}" if g else ""


GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
