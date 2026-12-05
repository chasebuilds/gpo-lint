"""Reader for ``Get-GPOReport -ReportType Xml`` output (one ``<GPO>`` or an ``-All`` report of many).

Matching is by local element name, so the Settings, Types, Security, Registry, Auditing and
Lugs namespaces (and whatever prefixes the exporter picked) do not matter.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .inf import ACCOUNT_NAMES, AUDIT_LABELS, audit_label
from .model import GPO, Link, Setting
from .names import friendly_reg, normalize_guid, principal_label, reg_display, reg_key, split_hive
from .safexml import parse_xml_bytes

XSI_TYPE = "{http://www.w3.org/2001/XMLSchema-instance}type"


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def kids(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in el if local(c.tag) == name]


def kid(el: ET.Element | None, name: str) -> ET.Element | None:
    if el is None:
        return None
    for c in el:
        if local(c.tag) == name:
            return c
    return None


def txt(el: ET.Element | None, name: str | None = None, default: str = "") -> str:
    node = kid(el, name) if name else el
    return (node.text or "").strip() if node is not None and node.text else default


def boolean(text: str, default: bool = True) -> bool:
    t = text.strip().casefold()
    if t in ("true", "1", "yes"):
        return True
    if t in ("false", "0", "no"):
        return False
    return default


def _number(text: str) -> int | str:
    try:
        return int(text)
    except ValueError:
        return text


def _principal(el: ET.Element) -> str:
    """A <Member>/<Trustee>/<GroupName> holds <Name> and/or <SID> in the Types namespace."""
    name, sid = txt(el, "Name"), txt(el, "SID")
    return principal_label(name or sid) if (name or sid) else principal_label(txt(el))


def iter_gpo_elements(root: ET.Element) -> list[ET.Element]:
    if local(root.tag) == "GPO":
        return [root]
    return [el for el in root.iter() if local(el.tag) == "GPO"]


def parse_report(data: bytes, source: str) -> list[GPO]:
    root = parse_xml_bytes(data)
    elements = iter_gpo_elements(root)
    if not elements:
        raise ValueError(f"{source}: no <GPO> elements found (expected Get-GPOReport -ReportType Xml output)")
    return [parse_gpo(el, source) for el in elements]


def parse_gpo(el: ET.Element, source: str) -> GPO:
    ident = kid(el, "Identifier")
    guid = normalize_guid(txt(ident, "Identifier")) if ident is not None else ""
    gpo = GPO(name=txt(el, "Name") or guid or "(unnamed GPO)", guid=guid, domain=txt(ident, "Domain") if ident is not None else "")
    gpo.sources.append(source)
    gpo.wmi_filter = txt(el, "FilterName")
    gpo.security_filtering = _security_filtering(el)
    for link_el in kids(el, "LinksTo"):
        lo = txt(link_el, "LinkOrder")  # not emitted by Get-GPOReport; accepted for hand-made or enriched reports
        gpo.links.append(
            Link(
                som_path=txt(link_el, "SOMPath"),
                som_name=txt(link_el, "SOMName"),
                enabled=boolean(txt(link_el, "Enabled"), True),
                enforced=boolean(txt(link_el, "NoOverride"), False),
                link_order=int(lo) if lo.isdigit() else None,
            )
        )
    for section_name, section in (("computer", kid(el, "Computer")), ("user", kid(el, "User"))):
        if section is None:
            continue
        enabled = boolean(txt(section, "Enabled"), True)
        if section_name == "computer":
            gpo.computer_enabled = enabled
        else:
            gpo.user_enabled = enabled
        for ext_data in kids(section, "ExtensionData"):
            for ext in kids(ext_data, "Extension"):
                for setting in parse_extension(ext, section_name, source):
                    gpo.add(setting)
    return gpo


def _security_filtering(el: ET.Element) -> list[str]:
    out = []
    sd = kid(el, "SecurityDescriptor")
    perms = kid(sd, "Permissions")
    if perms is None:
        return out
    for tp in kids(perms, "TrusteePermissions"):
        std = kid(tp, "Standard")
        access = txt(std, "GPOGroupedAccessEnum")
        kind = txt(kid(tp, "Type"), "PermissionType") or "Allow"
        trustee = kid(tp, "Trustee")
        if trustee is not None and access.casefold() == "apply group policy" and kind.casefold() == "allow":
            out.append(_principal(trustee))
    return sorted(set(out), key=str.casefold)


def parse_extension(ext: ET.Element, section: str, source: str) -> list[Setting]:
    out: list[Setting] = []
    for item in ext:
        kind = local(item.tag)
        handler = _HANDLERS.get(kind)
        if handler:
            out.extend(handler(item, section, source))
    return out


def _account(item, section, source):
    name = txt(item, "Name")
    canonical = ACCOUNT_NAMES.get(name.casefold(), name)
    if kid(item, "SettingBoolean") is not None:
        value: object = 1 if boolean(txt(item, "SettingBoolean"), False) else 0
    elif kid(item, "SettingNumber") is not None:
        value = _number(txt(item, "SettingNumber"))
    else:
        value = txt(item, "SettingString")
    yield Setting(section, "account", f"account:{canonical.casefold()}", canonical, value, source)


def _audit(item, section, source):
    name = txt(item, "Name")
    label = audit_label(boolean(txt(item, "SuccessAttempts"), False), boolean(txt(item, "FailureAttempts"), False))
    yield Setting(section, "audit", f"audit:{name.casefold()}", name, label, source)


def _advanced_audit(item, section, source):
    name = txt(item, "SubcategoryName")
    value = _number(txt(item, "SettingValue", "0"))
    label = AUDIT_LABELS.get(value, str(value)) if isinstance(value, int) else value
    yield Setting(section, "auditsub", f"auditsub:{name.casefold()}", name, label, source)


def _rights(item, section, source):
    name = txt(item, "Name")
    members = sorted({_principal(m) for m in kids(item, "Member")}, key=str.casefold)
    yield Setting(section, "right", f"right:{name.casefold()}", name, members, source)


def _secopt(item, section, source):
    if kid(item, "SettingNumber") is not None:
        value: object = _number(txt(item, "SettingNumber"))
    elif kid(item, "SettingStrings") is not None:
        value = [txt(v) for v in kids(kid(item, "SettingStrings"), "Value")]
    else:
        value = txt(item, "SettingString")
    sys_name = txt(item, "SystemAccessPolicyName")
    if sys_name:
        canonical = ACCOUNT_NAMES.get(sys_name.casefold())
        if canonical:
            yield Setting(section, "account", f"account:{canonical.casefold()}", canonical, value, source)
        else:
            yield Setting(section, "sysaccess", f"sysaccess:{sys_name.casefold()}", sys_name, value, source)
        return
    key_name = txt(item, "KeyName")
    if not key_name:
        return
    hive, rest = split_hive(key_name)
    key_path, _, value_name = rest.rpartition("\\")
    yield Setting(section, "secopt", reg_key(hive, key_path, value_name), friendly_reg(reg_display(hive, key_path, value_name)), value, source)


def _restricted(item, section, source):
    group = _principal(kid(item, "GroupName")) if kid(item, "GroupName") is not None else "(unknown group)"
    members = sorted({_principal(m) for m in kids(item, "Member")}, key=str.casefold)
    short = group.rsplit("\\", 1)[-1]
    yield Setting(section, "group", f"rgroup:{short.casefold()}", f"Restricted group: {group}", members, source)


def _registry(item, section, source):
    default_hive = "HKLM" if section == "computer" else "HKCU"
    hive, key_path = split_hive(txt(item, "KeyPath"), default_hive)
    val = kid(item, "Value")
    if val is None:
        return
    name = txt(val, "Name")
    if kid(val, "Number") is not None:
        value: object = _number(txt(val, "Number"))
    elif kid(val, "String") is not None:
        value = txt(val, "String")
    elif kid(val, "MultiString") is not None:
        value = [txt(v) for v in kid(val, "MultiString")]
    else:
        value = "".join(t.strip() for t in val.itertext())[len(name) :]
    yield Setting(section, "registry", reg_key(hive, key_path, name), friendly_reg(reg_display(hive, key_path, name)), value, source)


def _policy(item, section, source):
    name, category, state = txt(item, "Name"), txt(item, "Category"), txt(item, "State")
    full = f"{category}/{name}" if category else name
    yield Setting(section, "policy", f"policy:{full.casefold()}", full, state, source)


def _lugs(item, section, source):
    for group in item.iter():
        if local(group.tag) != "Group":
            continue
        props = kid(group, "Properties")
        if props is None:
            continue
        gname = props.get("groupName") or group.get("name") or props.get("groupSid", "")
        gname = gname.replace("(built-in)", "").strip()
        members_el = kid(props, "Members")
        added = []
        if members_el is not None:
            for m in kids(members_el, "Member"):
                if (m.get("action") or "ADD").upper() == "ADD":
                    added.append(principal_label(m.get("name") or m.get("sid") or ""))
        short = principal_label(gname).rsplit("\\", 1)[-1]
        yield Setting(section, "group", f"gppgroup:{short.casefold()}", f"Preference group: {short} (add members)", sorted(set(added), key=str.casefold), source)


_HANDLERS = {
    "Account": _account,
    "Audit": _audit,
    "AuditSetting": _advanced_audit,
    "UserRightsAssignment": _rights,
    "SecurityOptions": _secopt,
    "RestrictedGroups": _restricted,
    "RegistrySetting": _registry,
    "Policy": _policy,
    "LocalUsersAndGroups": _lugs,
}
