# gpo-lint

Offline Group Policy auditor: reads `Get-GPOReport` XML, SYSVOL `GptTmpl.inf` security templates and `Registry.pol` files, then reports risky settings, audit gaps, broad admin rights, hygiene problems and conflicting GPOs, with the evidence and a defensive fix for each.

![Overview of the HTML report, light theme](docs/overview-light.png)

- **No live domain access.** It never talks to a domain controller, never runs `Get-GPOReport` or `gpresult`, and never reads the local registry. You give it files.
- **Stdlib only.** No runtime dependencies. The `Registry.pol` (PReg) reader is written from scratch against the published format, and XML is loaded with DTDs and entity declarations rejected before parsing.
- **Explains precedence.** For every domain and OU it builds an approximate resultant set of policy and says which GPO wins each setting and why (Enforced, closer link, link order, Block Inheritance).
- **Deterministic and path-safe.** Same input, same bytes out. Inputs are named relative to the scanned folder or by basename, so reports carry no drive letters or user folders.

## Quickstart

```bash
python -m pip install .
python demo/make_demo.py      # writes the synthetic corp.example demo set into demo/

gpo-lint scan demo                                            # text report
gpo-lint scan demo --format html -o report.html               # single-file HTML report
gpo-lint scan gpos.xml sysvol/ --format json -o findings.json --fail-on high   # exit 1 in CI
gpo-lint baselines                                            # list shipped profiles
gpo-lint checks                                               # list checks
gpo-lint pol-dump "sysvol/{GUID}/Machine/Registry.pol"        # decode a Registry.pol
```

On a management workstation you would produce the inputs with `Get-GPOReport -All -ReportType Xml -Path gpos.xml` ([Get-GPOReport docs](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)) and copy the `Policies` folder from SYSVOL. gpo-lint itself only reads the copies.

`scan` options: `--baseline NAME|path.toml` (default `example-hardening`), `--format text|json|csv|html`, `-o FILE`, `--fail-on info|low|medium|high|critical|none`. Exit codes: 0 ok, 1 `--fail-on` threshold reached, 2 bad input (missing file, malformed XML, DOCTYPE, broken PReg).

### What it reads

| Input | How it is matched |
| --- | --- |
| `*.xml` | `Get-GPOReport -ReportType Xml` output: one `<GPO>` or an `-All` report with many. UTF-16 (with or without BOM) and UTF-8. Elements are matched by local name, so namespace prefixes do not matter. |
| `GptTmpl.inf` | `[System Access]`, `[Event Audit]`, `[Registry Values]`, `[Privilege Rights]`, `[Group Membership]`. UTF-16LE with BOM is the usual encoding. |
| `Registry.pol` | PReg body entries, including `**del.` delete markers. `Machine` folders map to HKLM, `User` folders to HKCU. |
| `*.toml` with `[[som]]` | Optional sidecar for link order and Block Inheritance, which `Get-GPOReport` does not include (see below). |

SYSVOL files are attached to the GPO whose `{GUID}` appears in their path. Files without a GUID in the path are scanned as standalone GPOs and skipped by the hygiene checks.

## Checks

| Id | Default | What it flags |
| --- | --- | --- |
| GPL001 | medium (high under 8) | Minimum password length below the baseline |
| GPL002 | medium | Password complexity disabled |
| GPL003 | info | Maximum password age 0; asks you to record the compensating control |
| GPL004 | medium / low | Lockout threshold 0 (medium) or above the baseline maximum (low) |
| GPL005 | high | Reversible password encryption on |
| GPL010 | high (0-2) / medium (3-4) | LAN Manager authentication level below the baseline (default 5) |
| GPL011 | high | `NoLMHash` = 0 |
| GPL012, GPL013 | medium | SMB server / client signing not required |
| GPL014 | high | SMBv1 server enabled, or SMBv1 client driver not disabled |
| GPL015 | high on DC-linked GPOs, else medium | LDAP server signing not required (`LDAPServerIntegrity` < 2) |
| GPL016 | medium | LDAP channel binding not required (`LdapEnforceChannelBinding` < 2) |
| GPL017 | low | Neither value configured by any GPO reaching the Domain Controllers OU |
| GPL020-GPL024 | low to high | Anonymous SAM / share enumeration, Everyone includes anonymous, anonymous SID/name translation, null session access |
| GPL030 | high | WDigest `UseLogonCredential` = 1 |
| GPL031 | medium | LSA protection `RunAsPPL` = 0 where set |
| GPL040 | medium (weaker) / low (not configured) | Effective audit policy per container below the baseline (logon, account logon, privilege use, process creation, policy change); basic or advanced audit both count |
| GPL041 | low | Process creation audited without the command line |
| GPL050 | high | `SeDebugPrivilege`, `SeBackupPrivilege`, `SeTcbPrivilege`, `SeImpersonatePrivilege` and similar granted to Everyone, Authenticated Users, Domain Users, Users and other broad groups |
| GPL051 | high | Log on locally / through RDP to domain controllers granted to a broad group |
| GPL060 | high | Restricted Groups or Group Policy Preferences adding a broad group to local Administrators |
| GPL061 | low | Local Administrators sprawl per container (more principals than the baseline allows), listed with the GPO that added each |
| GPL070-GPL074 | info / low | Unlinked GPO, disabled link, empty GPO, both sections disabled, settings in a disabled section |
| GPL075 | low | Two GPOs reaching the same container set different values; says which wins and why |

## Baselines

Profiles are TOML files. One ships with the package, `example-hardening`. **Its thresholds are illustrative.** They are not a CIS Benchmark or a Microsoft security baseline, and gpo-lint does not claim to implement either. Copy the profile, set the values your organization's chosen benchmark uses, and pass it with `--baseline my-profile.toml`.

```toml
name = "example-hardening"

[account]
min_password_length = 14
lockout_threshold_max = 10

[auth]
lm_compat_min = 5

[groups]
broad = ["Everyone", "Authenticated Users", "Domain Users", "Users", "Anonymous Logon", "Guests", "Domain Computers", "Interactive"]
local_admin_max_members = 3

[user_rights]
sensitive = ["SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTcbPrivilege", "SeImpersonatePrivilege", "SeLoadDriverPrivilege", "SeTakeOwnershipPrivilege"]
dc_only = ["SeInteractiveLogonRight", "SeRemoteInteractiveLogonRight"]

[[audit]]
label = "Logon"
legacy = "AuditLogonEvents"
subcategory = "Audit Logon"
success = true
failure = true

[checks]
disabled = []        # e.g. ["GPL003"]

[severity]
# GPL070 = "info"
```

## Precedence model

Microsoft documents the order as local, site, domain, then OUs from parent to child, with later policy overwriting earlier ([Group Policy Hierarchy](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/group-policy-hierarchy)). An Enforced (No Override) link cannot be overridden by lower containers and takes precedence over Block Inheritance ([Overriding and Blocking Group Policy](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/overriding-and-blocking-group-policy)). gpo-lint ranks the links that reach a container like this:

1. Enforced links first, the one nearest the domain winning.
2. Then non-enforced links, nearest the container first.
3. Inside one container, link order 1 first.
4. Block Inheritance on the container or any parent between it and a link drops that non-enforced link.
5. Disabled links and disabled computer/user sections contribute nothing.

`Get-GPOReport` XML has `SOMPath`, `Enabled` and `NoOverride` for each link but no link order or Block Inheritance flag. Supply them in a sidecar (any `.toml` with `[[som]]` tables); without one, links keep the order they appear in the input and nothing blocks inheritance. A non-standard `<LinkOrder>` child inside `<LinksTo>` is also accepted.

```toml
[[som]]
path = "corp.example/Domain Controllers"
links = ["Default Domain Controllers Policy", "DC Hardening"]   # link order 1, 2

[[som]]
path = "corp.example/Workstations/Kiosks"
block_inheritance = true
```

## Sample output

From `gpo-lint scan demo` (full file: [docs/sample-output.txt](docs/sample-output.txt), JSON: [docs/report.json](docs/report.json), HTML: [docs/report.html](docs/report.html)):

```text
gpo-lint 0.1.0  baseline: example-hardening (illustrative thresholds)
GPOs: 12  Containers: 6  Findings: 46 (high 11, medium 8, low 24, info 3)  Conflicts: 12

HIGH     GPL015  LDAP server signing not required
         GPO: Default Domain Controllers Policy  Setting: Domain controller: LDAP server signing requirements
         Evidence: LDAPServerIntegrity = 1 (2 = require signing)
         Fix: Set 'Domain controller: LDAP server signing requirements' to 'Require signing' (2).

Conflicts (approximate precedence):
  Domain controller: LDAP server signing requirements [computer] in corp.example/Domain Controllers
    winner: Default Domain Controllers Policy = 1 (linked at corp.example/Domain Controllers)
    loses:  DC Hardening = 2 (linked at corp.example/Domain Controllers); both are linked at corp.example/Domain Controllers; link order 1 beats link order 2
```

The HTML report has five views: overview, findings (severity filter and search), per-OU effective settings with winners and losers, conflicts, and GPO inventory. It is one file with no external fonts, scripts or requests, has a light/dark toggle and respects reduced motion.

![Findings view, dark theme](docs/findings-dark.png)

## Hand-checked examples

**A PReg entry, byte by byte.** The format is a `PReg` signature (DWORD 0x67655250) and version 1, then entries `[key;value;type;size;data]` where the brackets and semicolons are UTF-16LE characters ([Registry Policy File Format](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/registry-policy-file-format)). The smallest useful file, also a unit test (`tests/test_preg.py`):

```text
50 52 65 67             "PReg" (0x67655250 little-endian)
01 00 00 00             version 1
5b 00                   [
41 00 5c 00 42 00 00 00 key "A\B" + NUL (UTF-16LE)
3b 00                   ;
56 00 00 00             value "V" + NUL
3b 00 04 00 00 00       ; type 4 = REG_DWORD
3b 00 04 00 00 00       ; size 4
3b 00 2a 00 00 00       ; data 0x2a = 42
5d 00                   ]
```

The first entry of the demo `Registry.pol` starts at byte 8 and the next at byte 0xa2, so it is 154 bytes: `[` 2 + key `Software\Policies\Microsoft\Windows NT\DNSClient` (48 characters, 96 bytes + 2 NUL) + `;` 2 + `EnableMulticast` (30 + 2) + `;` 2 + type 4 + `;` 2 + size 4 + `;` 2 + data 4 + `]` 2. `gpo-lint pol-dump` agrees:

```text
@0x0008  set               Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast  REG_DWORD  size=4  value=0
@0x00a2  set               System\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential  REG_DWORD  size=4  value=1
```

**LAN Manager level.** `HKLM\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel` runs from 0 (send LM and NTLM) to 5 (send NTLMv2 only, refuse LM and NTLM); at 3 and 4 domain controllers still accept older responses ([LAN Manager authentication level](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level)). The demo `Kiosk Lockdown` GPO sets 2, so GPL010 fires as high; `Workstation Baseline` sets 3, so it fires as medium.

**Enforced beats Block Inheritance.** In the demo, `corp.example/Workstations/Kiosks` blocks inheritance. `Default Domain Policy` and `Workstation Baseline` are dropped there, but `CORP Security Baseline` is linked Enforced at the domain and still applies, so its `LmCompatibilityLevel = 5` beats `Kiosk Lockdown`'s 2 even though Kiosk Lockdown is linked closer. Because the domain audit policy is blocked, the Kiosks OU also gets "not configured" audit findings that no other OU has.

**Link order.** At `corp.example/Domain Controllers` the sidecar gives `Default Domain Controllers Policy` link order 1 and `DC Hardening` link order 2. Both set `LDAPServerIntegrity`; order 1 wins, so the weaker value 1 is effective and the stricter 2 in DC Hardening does nothing. That is reported as both a GPL015 finding and a GPL075 conflict.

## Honest limits

- **Never queries a domain.** It only reads exported files you give it; it never runs `Get-GPOReport`, `gpresult` or LDAP queries itself.
- **Not affiliated with Microsoft.** Group Policy is a Microsoft feature; this is an independent tool, and Microsoft Learn pages are cited only as references.
- **Approximate RSoP only.** No site links, no local GPO, no slow-link detection, no loopback processing, no per-extension quirks (for example, Group Policy Preferences items that merge rather than replace).
- **WMI filters and security filtering are reported, not evaluated.** A GPO filtered to one group is treated as applying to the whole container.
- **Account policies.** Password and lockout settings only govern domain accounts when linked at the domain; on OU-linked GPOs they affect local accounts. gpo-lint reports them wherever they appear.
- **No ADMX resolution.** Administrative template policies are shown by the name and category in the report XML; raw `Registry.pol` values are shown by registry path. Only the registry values the checks use have friendly names.
- **Link order and Block Inheritance need the sidecar.** Without it, input order is used.
- **Thresholds are illustrative.** Compare against your organization's chosen benchmark.
- **Synthetic demo.** Everything in `demo/` is invented: the `corp.example` domain, GPO names, OUs, GUIDs (uuid5 of the names) and the domain SID.

## Development

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
python demo/make_demo.py
gpo-lint scan demo --format html -o docs/report.html
python docs/screenshots.py        # headless Edge or Chromium
```

The demo `GptTmpl.inf` is UTF-16LE with CRLF line ends, and `.gitattributes` marks `*.inf` as `-text` and `*.pol` as binary so checkouts keep the bytes; a test compares the committed files with the generator output byte for byte.

## Related projects

- [ldap-lint](https://github.com/chasebuilds/ldap-lint): offline Active Directory export auditor
- [win-baseline](https://github.com/chasebuilds/win-baseline): Windows hardening baseline comparator

## License

MIT. See [LICENSE](LICENSE).
