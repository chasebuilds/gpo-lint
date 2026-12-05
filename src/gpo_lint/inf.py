"""GptTmpl.inf (security template) reader. The files are INI-like and usually UTF-16LE with a BOM."""

from __future__ import annotations

from .model import Setting
from .names import friendly_reg, principal_label, reg_display, reg_key, split_hive

ACCOUNT_NAMES = {
    "minimumpasswordage": "MinimumPasswordAge",
    "maximumpasswordage": "MaximumPasswordAge",
    "minimumpasswordlength": "MinimumPasswordLength",
    "passwordcomplexity": "PasswordComplexity",
    "passwordhistorysize": "PasswordHistorySize",
    "lockoutbadcount": "LockoutBadCount",
    "resetlockoutcount": "ResetLockoutCount",
    "lockoutduration": "LockoutDuration",
    "cleartextpassword": "ClearTextPassword",
}
AUDIT_LABELS = {0: "No auditing", 1: "Success", 2: "Failure", 3: "Success and Failure"}


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8")
    if len(data) > 1 and data[1] == 0 and data[0] != 0:
        return data.decode("utf-16-le")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def parse_inf(data: bytes | str) -> dict[str, list[tuple[str, str]]]:
    """Return ``{section: [(key, value), ...]}`` keeping order and duplicates. Section names keep their case."""
    text = data if isinstance(data, str) else decode_text(data)
    sections: dict[str, list[tuple[str, str]]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip().lstrip("﻿")
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, [])
            continue
        if current is None:
            continue
        key, sep, value = line.partition("=")
        sections[current].append((key.strip(), value.strip() if sep else ""))
    return sections


def section(sections: dict, name: str) -> list[tuple[str, str]]:
    for k, v in sections.items():
        if k.casefold() == name.casefold():
            return v
    return []


def audit_label(success: bool, failure: bool) -> str:
    return AUDIT_LABELS[(1 if success else 0) | (2 if failure else 0)]


def _int(text: str) -> int | str:
    try:
        return int(text.strip().strip('"'), 0)
    except ValueError:
        return text.strip().strip('"')


def _split_list(text: str) -> list[str]:
    return [p.strip() for p in text.split(",") if p.strip()]


def registry_value_from_inf(text: str) -> object:
    """``4,1`` -> 1 ; ``1,"x"`` -> "x" ; ``7,a,b`` -> [a, b]."""
    type_text, _, rest = text.partition(",")
    reg_type = _int(type_text)
    if reg_type == 7:
        return [s.strip('"') for s in _split_list(rest)]
    if reg_type in (1, 2):
        return rest.strip().strip('"')
    if reg_type in (4, 11):
        return _int(rest)
    return rest.strip()


def inf_to_settings(sections: dict, source: str) -> list[Setting]:
    out: list[Setting] = []
    for key, value in section(sections, "System Access"):
        canonical = ACCOUNT_NAMES.get(key.casefold())
        if canonical:
            out.append(Setting("computer", "account", f"account:{canonical.casefold()}", canonical, _int(value), source))
        else:
            out.append(Setting("computer", "sysaccess", f"sysaccess:{key.casefold()}", key, _int(value), source))
    for key, value in section(sections, "Event Audit"):
        flags = _int(value)
        flags = flags if isinstance(flags, int) else 0
        out.append(Setting("computer", "audit", f"audit:{key.casefold()}", key, audit_label(bool(flags & 1), bool(flags & 2)), source))
    for key, value in section(sections, "Registry Values"):
        hive, rest = split_hive(key)
        key_path, _, value_name = rest.rpartition("\\")
        disp = friendly_reg(reg_display(hive, key_path, value_name))
        out.append(Setting("computer", "secopt", reg_key(hive, key_path, value_name), disp, registry_value_from_inf(value), source))
    for key, value in section(sections, "Privilege Rights"):
        members = sorted({principal_label(m) for m in _split_list(value)}, key=str.casefold)
        out.append(Setting("computer", "right", f"right:{key.casefold()}", key, members, source))
    for key, value in section(sections, "Group Membership"):
        group, _, kind = key.rpartition("__")
        if kind.casefold() != "members":
            continue  # __Memberof only affects other groups' membership; reported members stay with the target group
        label = principal_label(group)
        members = sorted({principal_label(m) for m in _split_list(value)}, key=str.casefold)
        out.append(Setting("computer", "group", f"rgroup:{label.rsplit(chr(92), 1)[-1].casefold()}", f"Restricted group: {label}", members, source))
    return out
