"""The checks. Each finding carries the GPO, the setting, the evidence, a defensive fix and a short reason."""

from __future__ import annotations

from dataclasses import dataclass

from .baseline import Baseline
from .loader import Inventory
from .model import GPO, Finding, Setting, format_value
from .names import is_broad, known_label, known_reg_key
from .rsop import SomView, conflicts, effective_value, is_dc_som


@dataclass(frozen=True)
class CheckInfo:
    id: str
    severity: str
    title: str
    rationale: str


_C = [
    CheckInfo("GPL001", "medium", "Minimum password length below baseline", "Short passwords fall quickly to guessing and offline cracking."),
    CheckInfo("GPL002", "medium", "Password complexity disabled", "Without complexity or a banned-password list, common passwords are accepted."),
    CheckInfo("GPL003", "info", "Passwords never expire", "Fine with compensating controls (MFA, banned-password list, long passphrases); note which one applies."),
    CheckInfo("GPL004", "medium", "Account lockout threshold off or very high", "Threshold 0 disables lockout; a very high value gives online guessing many tries."),
    CheckInfo("GPL005", "high", "Passwords stored with reversible encryption", "Reversible storage is equivalent to keeping the plaintext password."),
    CheckInfo("GPL010", "high", "LAN Manager authentication level allows LM or NTLMv1", "LM and NTLMv1 responses can be cracked or relayed far more easily than NTLMv2."),
    CheckInfo("GPL011", "high", "LM hash storage allowed", "LM hashes are weak and crack quickly if the SAM or NTDS database is read."),
    CheckInfo("GPL012", "medium", "SMB server signing not required", "Unsigned SMB sessions can be tampered with or relayed."),
    CheckInfo("GPL013", "medium", "SMB client signing not required", "Unsigned SMB sessions can be tampered with or relayed."),
    CheckInfo("GPL014", "high", "SMBv1 enabled", "SMBv1 is deprecated and has a history of critical remote vulnerabilities."),
    CheckInfo("GPL015", "high", "LDAP server signing not required", "Unsigned LDAP binds can be relayed or modified in transit."),
    CheckInfo("GPL016", "medium", "LDAP channel binding not required", "Channel binding ties LDAPS authentication to the TLS session and blocks relay."),
    CheckInfo("GPL017", "low", "LDAP signing or channel binding not configured for domain controllers", "No GPO applied to the Domain Controllers OU sets this, so the OS default decides."),
    CheckInfo("GPL020", "medium", "Anonymous enumeration of SAM accounts allowed", "Anonymous users can list account names to target."),
    CheckInfo("GPL021", "low", "Anonymous enumeration of SAM accounts and shares allowed", "Anonymous users can list accounts and shares."),
    CheckInfo("GPL022", "high", "Everyone includes anonymous users", "Anything granted to Everyone becomes reachable without credentials."),
    CheckInfo("GPL023", "medium", "Anonymous SID/name translation allowed", "Anonymous users can resolve SIDs to account names."),
    CheckInfo("GPL024", "medium", "Null session access to pipes and shares not restricted", "Null sessions expose named pipes and shares without credentials."),
    CheckInfo("GPL030", "high", "WDigest stores logon credentials", "With UseLogonCredential=1, cleartext passwords are kept in LSASS memory."),
    CheckInfo("GPL031", "medium", "LSA protection (RunAsPPL) turned off", "Running LSASS as a protected process makes credential theft from memory harder."),
    CheckInfo("GPL040", "medium", "Audit policy below baseline", "Missing audit events leave gaps in investigations."),
    CheckInfo("GPL041", "low", "Process creation events lack the command line", "Without the command line, process creation events say little about what ran."),
    CheckInfo("GPL050", "high", "Sensitive user right granted to a broad group", "These rights let a holder read memory, bypass file ACLs or act as the OS."),
    CheckInfo("GPL051", "high", "Domain controller logon right granted to a broad group", "Ordinary users should not be able to log on to domain controllers."),
    CheckInfo("GPL060", "high", "Broad group added to local Administrators", "Every member of the broad group becomes a local administrator."),
    CheckInfo("GPL061", "low", "Local Administrators membership sprawl", "Each extra local admin group widens lateral movement paths."),
    CheckInfo("GPL070", "low", "GPO is not linked anywhere", "Unlinked GPOs do nothing and confuse reviews."),
    CheckInfo("GPL071", "info", "GPO link is disabled", "Disabled links are often forgotten leftovers."),
    CheckInfo("GPL072", "low", "GPO has no settings", "Empty GPOs still cost processing time and add noise."),
    CheckInfo("GPL073", "low", "Both GPO sections are disabled", "A GPO with computer and user settings disabled does nothing."),
    CheckInfo("GPL074", "info", "Settings in a disabled section are ignored", "Settings in a disabled section never apply."),
    CheckInfo("GPL075", "low", "Conflicting values for the same setting", "Two GPOs that reach the same OU disagree; only one value wins."),
]
CHECKS = {c.id: c for c in _C}

FIX = {
    "GPL001": "Raise Minimum password length to at least {n} (or the value your benchmark sets) in the domain password policy.",
    "GPL002": "Enable 'Password must meet complexity requirements' or deploy a banned-password list.",
    "GPL003": "Document the compensating control (MFA, banned passwords, passphrases) or set a maximum age.",
    "GPL004": "Set Account lockout threshold to a value between 1 and {n} with a reset window.",
    "GPL005": "Disable 'Store passwords using reversible encryption' and reset affected passwords.",
    "GPL010": "Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM' (5) after testing legacy clients.",
    "GPL011": "Enable 'Do not store LAN Manager hash value on next password change' (NoLMHash=1).",
    "GPL012": "Enable 'Microsoft network server: Digitally sign communications (always)'.",
    "GPL013": "Enable 'Microsoft network client: Digitally sign communications (always)'.",
    "GPL014": "Disable SMBv1 (server SMB1=0, client mrxsmb10 Start=4) after confirming no legacy dependency.",
    "GPL015": "Set 'Domain controller: LDAP server signing requirements' to 'Require signing' (2).",
    "GPL016": "Set LDAP server channel binding token requirements to 'Always' (2) after auditing clients.",
    "GPL017": "Configure LDAP signing and channel binding in a GPO linked to the Domain Controllers OU.",
    "GPL020": "Enable 'Do not allow anonymous enumeration of SAM accounts' (RestrictAnonymousSAM=1).",
    "GPL021": "Enable 'Do not allow anonymous enumeration of SAM accounts and shares' (RestrictAnonymous=1).",
    "GPL022": "Disable 'Let Everyone permissions apply to anonymous users' (EveryoneIncludesAnonymous=0).",
    "GPL023": "Disable 'Allow anonymous SID/Name translation'.",
    "GPL024": "Enable 'Restrict anonymous access to Named Pipes and Shares' (RestrictNullSessAccess=1).",
    "GPL030": "Set UseLogonCredential to 0 (or remove it) so WDigest does not cache cleartext credentials.",
    "GPL031": "Set RunAsPPL to 1 after testing LSA plug-ins and drivers for compatibility.",
    "GPL040": "Configure {label} auditing for {need} in a GPO that reaches this container.",
    "GPL041": "Enable 'Include command line in process creation events' (ProcessCreationIncludeCmdLine_Enabled=1).",
    "GPL050": "Remove {who} from {right}; grant it to a dedicated admin group only.",
    "GPL051": "Remove {who} from {right} on domain controllers; keep it to administrators.",
    "GPL060": "Remove {who} from the local Administrators group; use a dedicated, tiered admin group.",
    "GPL061": "Consolidate local admin rights into one managed group per tier (or a LAPS-managed account).",
    "GPL070": "Link the GPO where it is needed, or back it up and delete it.",
    "GPL071": "Re-enable the link if it is still needed, otherwise remove it.",
    "GPL072": "Delete the GPO or add the intended settings.",
    "GPL073": "Delete the GPO or re-enable the section that holds its settings.",
    "GPL074": "Re-enable the section or move the settings to an active GPO.",
    "GPL075": "Pick one owner for this setting and remove it from the other GPO(s).",
}


def as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except ValueError:
        return None


class Collector:
    def __init__(self, baseline: Baseline):
        self.baseline = baseline
        self.findings: list[Finding] = []

    def emit(self, check_id: str, gpo: str, setting: str, evidence: str, som: str = "", severity: str | None = None, **fmt) -> None:
        if check_id in self.baseline.disabled:
            return
        info = CHECKS[check_id]
        sev = self.baseline.severity.get(check_id, severity or info.severity)
        fix = FIX[check_id].format(**fmt) if fmt else FIX[check_id]
        self.findings.append(Finding(check_id, sev, info.title, gpo, setting, evidence, fix, info.rationale, som))


def _val(gpo: GPO, key: str, section: str = "computer") -> Setting | None:
    s = gpo.get(key, section)
    return None if s is None or s.deleted else s


def _num(gpo: GPO, key: str) -> tuple[int | None, Setting | None]:
    s = _val(gpo, key)
    return (as_int(s.value), s) if s else (None, None)


def _reg(gpo: GPO, name: str) -> tuple[int | None, Setting | None]:
    return _num(gpo, known_reg_key(name))


def dc_linked(gpo: GPO) -> bool:
    return any(is_dc_som(link.som_path) for link in gpo.links)


def check_gpo(c: Collector, g: GPO) -> None:
    b = c.baseline
    n, s = _num(g, "account:minimumpasswordlength")
    if s and n is not None and n < b.min_password_length:
        c.emit("GPL001", g.name, "MinimumPasswordLength", f"MinimumPasswordLength = {n} (baseline {b.min_password_length})", severity="high" if n < 8 else None, n=b.min_password_length)
    n, s = _num(g, "account:passwordcomplexity")
    if s and n == 0:
        c.emit("GPL002", g.name, "PasswordComplexity", "PasswordComplexity = 0 (disabled)")
    n, s = _num(g, "account:maximumpasswordage")
    if s and n == 0:
        c.emit("GPL003", g.name, "MaximumPasswordAge", "MaximumPasswordAge = 0 (never expires); no compensating control is recorded in the GPO")
    n, s = _num(g, "account:lockoutbadcount")
    if s and n == 0:
        c.emit("GPL004", g.name, "LockoutBadCount", "LockoutBadCount = 0 (lockout disabled)", n=b.lockout_threshold_max)
    elif s and n is not None and n > b.lockout_threshold_max:
        c.emit("GPL004", g.name, "LockoutBadCount", f"LockoutBadCount = {n} (baseline at most {b.lockout_threshold_max})", severity="low", n=b.lockout_threshold_max)
    n, s = _num(g, "account:cleartextpassword")
    if s and n == 1:
        c.emit("GPL005", g.name, "ClearTextPassword", "ClearTextPassword = 1 (reversible encryption on)")

    n, s = _reg(g, "lm_compat")
    if s and n is not None and n < b.lm_compat_min:
        sev = "high" if n < 3 else "medium"
        detail = {3: "domain controllers still accept LM and NTLMv1", 4: "domain controllers still accept NTLMv1"}.get(n, "clients may send LM or NTLMv1 responses")
        c.emit("GPL010", g.name, known_label("lm_compat"), f"LmCompatibilityLevel = {n} (baseline {b.lm_compat_min}); {detail}", severity=sev)
    simple = [
        ("no_lm_hash", 0, "GPL011", "NoLMHash"),
        ("smb_server_sign", 0, "GPL012", "RequireSecuritySignature (server)"),
        ("smb_client_sign", 0, "GPL013", "RequireSecuritySignature (client)"),
        ("smb1_server", 1, "GPL014", "SMB1"),
        ("restrict_anon_sam", 0, "GPL020", "RestrictAnonymousSAM"),
        ("restrict_anon", 0, "GPL021", "RestrictAnonymous"),
        ("everyone_anon", 1, "GPL022", "EveryoneIncludesAnonymous"),
        ("null_sess", 0, "GPL024", "RestrictNullSessAccess"),
        ("wdigest", 1, "GPL030", "UseLogonCredential"),
        ("run_as_ppl", 0, "GPL031", "RunAsPPL"),
    ]
    for name, bad, cid, short in simple:
        n, s = _reg(g, name)
        if s and n == bad:
            c.emit(cid, g.name, known_label(name), f"{short} = {n} (from {s.source})")
    n, s = _reg(g, "smb1_client")
    if s and n is not None and n != 4:
        c.emit("GPL014", g.name, known_label("smb1_client"), f"mrxsmb10 Start = {n} (4 disables the SMBv1 client)")
    n, s = _reg(g, "ldap_server_sign")
    if s and n is not None and n < 2:
        c.emit("GPL015", g.name, known_label("ldap_server_sign"), f"LDAPServerIntegrity = {n} (2 = require signing)", severity=None if dc_linked(g) else "medium")
    n, s = _reg(g, "ldap_cbt")
    if s and n is not None and n < 2:
        c.emit("GPL016", g.name, known_label("ldap_cbt"), f"LdapEnforceChannelBinding = {n} (2 = always)")
    n, s = _num(g, "sysaccess:lsaanonymousnamelookup")
    if s and n == 1:
        c.emit("GPL023", g.name, "LSAAnonymousNameLookup", "LSAAnonymousNameLookup = 1")

    broad = b.broad_groups
    for s in g.by_category("right"):
        if s.deleted or not isinstance(s.value, list):
            continue
        hits = [m for m in s.value if is_broad(m, broad)]
        right = s.name
        if not hits:
            continue
        if right.casefold() in {r.casefold() for r in b.sensitive_rights}:
            c.emit("GPL050", g.name, right, f"{right} includes {', '.join(hits)}", who=", ".join(hits), right=right)
        elif right.casefold() in {r.casefold() for r in b.dc_only_rights} and dc_linked(g):
            c.emit("GPL051", g.name, right, f"{right} includes {', '.join(hits)} in a GPO linked to Domain Controllers", who=", ".join(hits), right=right)
    for s in g.by_category("group"):
        if s.key.endswith(":administrators") and isinstance(s.value, list):
            hits = [m for m in s.value if is_broad(m, broad)]
            if hits:
                c.emit("GPL060", g.name, s.name, f"Administrators gets {', '.join(hits)}", who=", ".join(hits))


def check_hygiene(c: Collector, g: GPO) -> None:
    if not g.in_report:
        return
    if not g.links:
        c.emit("GPL070", g.name, "(links)", "No LinksTo entries in the report")
    for link in g.links:
        if not link.enabled:
            c.emit("GPL071", g.name, "(link)", f"Link to {link.som_path} is disabled", som=link.som_path)
    if not g.settings:
        c.emit("GPL072", g.name, "(settings)", "No computer or user settings")
    if not g.computer_enabled and not g.user_enabled:
        c.emit("GPL073", g.name, "(status)", "Computer and user configuration are both disabled")
    else:
        for section in ("computer", "user"):
            if not g.section_enabled(section):
                count = sum(1 for (sec, _) in g.settings if sec == section)
                if count:
                    c.emit("GPL074", g.name, f"({section} section)", f"{count} {section} setting(s) in a disabled section")


def _covers(value: str, need_s: bool, need_f: bool) -> bool:
    v = value.casefold()
    return (not need_s or "success" in v) and (not need_f or "failure" in v)


def _need(rule) -> str:
    return " and ".join(x for x, on in (("Success", rule.success), ("Failure", rule.failure)) if on)


def check_views(c: Collector, views: list[SomView]) -> None:
    b = c.baseline
    for v in views:
        if not v.chain:
            continue
        for rule in b.audit:
            legacy = v.resolved.get(("computer", f"audit:{rule.legacy.casefold()}")) if rule.legacy else None
            sub = v.resolved.get(("computer", f"auditsub:{rule.subcategory.casefold()}")) if rule.subcategory else None
            found = [r for r in (legacy, sub) if r]
            if any(_covers(r.winner.setting.display_value, rule.success, rule.failure) for r in found):
                continue
            need = _need(rule)
            if not found:
                c.emit("GPL040", "(not configured)", rule.label, f"No GPO in scope sets {rule.legacy or rule.subcategory}; baseline wants {need}", som=v.display, severity="low", label=rule.label, need=need)
            else:
                for r in found:
                    c.emit("GPL040", r.winner.applied.gpo.name, r.winner.setting.name, f"Effective value '{r.winner.setting.display_value}'; baseline wants {need}", som=v.display, label=rule.label, need=need)
        proc = [v.resolved.get(("computer", "audit:auditprocesstracking")), v.resolved.get(("computer", "auditsub:audit process creation"))]
        proc_on = any(r and "success" in r.winner.setting.display_value.casefold() for r in proc)
        cmd = effective_value(v, known_reg_key("cmdline"))
        if proc_on and (cmd is None or as_int(cmd.value) != 1):
            gpo = v.resolved[("computer", known_reg_key("cmdline"))].winner.applied.gpo.name if cmd else "(not configured)"
            ev = f"ProcessCreationIncludeCmdLine_Enabled = {cmd.display_value}" if cmd else "Process creation is audited but ProcessCreationIncludeCmdLine_Enabled is not set"
            c.emit("GPL041", gpo, known_label("cmdline"), ev, som=v.display)
        if is_dc_som(v.path):
            for name in ("ldap_server_sign", "ldap_cbt"):
                if effective_value(v, known_reg_key(name)) is None:
                    c.emit("GPL017", "(not configured)", known_label(name), "No applied GPO sets this value", som=v.display)
        members = local_admins(v)
        if len(members) > b.local_admin_max_members:
            shown = "; ".join(f"{m} (via {', '.join(src)})" for m, src in members.items())
            c.emit("GPL061", "(effective)", "Local Administrators", f"{len(members)} principals added (limit {b.local_admin_max_members}): {shown}", som=v.display)


def local_admins(view: SomView) -> dict[str, list[str]]:
    """Members that GPOs put into the local Administrators group for this container.

    Restricted Groups replace membership, so only the winning GPO counts; Group Policy
    Preferences add members, so every applied GPO counts.
    """
    out: dict[str, list[str]] = {}
    r = view.resolved.get(("computer", "rgroup:administrators"))
    if r and isinstance(r.winner.setting.value, list):
        for m in r.winner.setting.value:
            out.setdefault(m, []).append(r.winner.applied.gpo.name)
    p = view.resolved.get(("computer", "gppgroup:administrators"))
    if p:
        for contrib in [p.winner, *p.losers]:
            if isinstance(contrib.setting.value, list):
                for m in contrib.setting.value:
                    if contrib.applied.gpo.name not in out.setdefault(m, []):
                        out[m].append(contrib.applied.gpo.name)
    return dict(sorted(out.items(), key=lambda kv: kv[0].casefold()))


def merge_som_findings(findings: list[Finding]) -> list[Finding]:
    """Collapse the same container-level finding repeated across many OUs into one row."""
    merged: dict[tuple, Finding] = {}
    out = []
    for f in findings:
        if f.check_id not in ("GPL040", "GPL041", "GPL017", "GPL075"):
            out.append(f)
            continue
        key = (f.check_id, f.severity, f.gpo, f.setting, f.evidence)
        if key in merged:
            merged[key].som = merged[key].som + "; " + f.som
        else:
            merged[key] = f
            out.append(f)
    return out


def run_checks(inv: Inventory, views: list[SomView], baseline: Baseline) -> list[Finding]:
    c = Collector(baseline)
    for g in sorted(inv.gpos, key=lambda x: (x.name.casefold(), x.guid)):
        check_gpo(c, g)
        check_hygiene(c, g)
    check_views(c, views)
    for k in conflicts(views):
        losers = "; ".join(f"'{g}' sets {val} at {som} ({why})" for g, val, som, why in k.losers)
        c.emit("GPL075", k.winner_gpo, k.name, f"'{k.winner_gpo}' wins with {k.winner_value}; {losers}", som=", ".join(k.soms))
    return sorted(merge_som_findings(c.findings), key=Finding.sort_key)


__all__ = ["CHECKS", "format_value", "local_admins", "run_checks"]
