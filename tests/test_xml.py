import pytest

from gpo_lint.safexml import UnsafeXMLError, decode_xml_bytes, parse_xml_bytes
from gpo_lint.xmlreport import parse_report

# Hand-written in the single-GPO report shape, with the namespaces and prefixes the exporter uses.
SINGLE = """<?xml version="1.0" encoding="utf-16"?>
<GPO xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://www.microsoft.com/GroupPolicy/Settings">
  <Identifier>
    <Identifier xmlns="http://www.microsoft.com/GroupPolicy/Types">{0e5c2a7d-1111-4c2a-9a55-000000000001}</Identifier>
    <Domain xmlns="http://www.microsoft.com/GroupPolicy/Types">corp.example</Domain>
  </Identifier>
  <Name>Sample Policy</Name>
  <IncludeComments>true</IncludeComments>
  <SecurityDescriptor>
    <Permissions xmlns="http://www.microsoft.com/GroupPolicy/Types/Security">
      <TrusteePermissions>
        <Trustee><SID xmlns="http://www.microsoft.com/GroupPolicy/Types">S-1-5-11</SID><Name xmlns="http://www.microsoft.com/GroupPolicy/Types">NT AUTHORITY\\Authenticated Users</Name></Trustee>
        <Type xsi:type="PermissionType"><PermissionType>Allow</PermissionType></Type>
        <Standard><GPOGroupedAccessEnum>Apply Group Policy</GPOGroupedAccessEnum></Standard>
      </TrusteePermissions>
      <TrusteePermissions>
        <Trustee><Name xmlns="http://www.microsoft.com/GroupPolicy/Types">CORP\\Domain Admins</Name></Trustee>
        <Type xsi:type="PermissionType"><PermissionType>Allow</PermissionType></Type>
        <Standard><GPOGroupedAccessEnum>Edit settings, delete, modify security</GPOGroupedAccessEnum></Standard>
      </TrusteePermissions>
    </Permissions>
  </SecurityDescriptor>
  <FilterDataAvailable>true</FilterDataAvailable>
  <FilterName>Only laptops</FilterName>
  <Computer>
    <VersionDirectory>2</VersionDirectory>
    <Enabled>true</Enabled>
    <ExtensionData>
      <Extension xmlns:q1="http://www.microsoft.com/GroupPolicy/Settings/Security" xsi:type="q1:SecuritySettings">
        <q1:Account><q1:Name>MinimumPasswordLength</q1:Name><q1:SettingNumber>12</q1:SettingNumber><q1:Type>Password</q1:Type></q1:Account>
        <q1:Account><q1:Name>ClearTextPassword</q1:Name><q1:SettingBoolean>false</q1:SettingBoolean><q1:Type>Password</q1:Type></q1:Account>
        <q1:Audit><q1:Name>AuditLogonEvents</q1:Name><q1:SuccessAttempts>true</q1:SuccessAttempts><q1:FailureAttempts>false</q1:FailureAttempts></q1:Audit>
        <q1:UserRightsAssignment><q1:Name>SeBackupPrivilege</q1:Name>
          <q1:Member><SID xmlns="http://www.microsoft.com/GroupPolicy/Types">S-1-5-32-551</SID><Name xmlns="http://www.microsoft.com/GroupPolicy/Types">BUILTIN\\Backup Operators</Name></q1:Member>
        </q1:UserRightsAssignment>
        <q1:SecurityOptions>
          <q1:KeyName>MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel</q1:KeyName>
          <q1:SettingNumber>5</q1:SettingNumber>
          <q1:Display><q1:Name>Network security: LAN Manager authentication level</q1:Name><q1:Units /><q1:DisplayString>Send NTLMv2 response only. Refuse LM &amp; NTLM</q1:DisplayString></q1:Display>
        </q1:SecurityOptions>
        <q1:SecurityOptions><q1:KeyName>MACHINE\\Software\\Example\\Paths</q1:KeyName><q1:SettingStrings><q1:Value>a</q1:Value><q1:Value>b</q1:Value></q1:SettingStrings></q1:SecurityOptions>
        <q1:SecurityOptions><q1:KeyName>MACHINE\\Software\\Example\\Text</q1:KeyName><q1:SettingString>hi</q1:SettingString></q1:SecurityOptions>
        <q1:SecurityOptions><q1:SystemAccessPolicyName>LSAAnonymousNameLookup</q1:SystemAccessPolicyName><q1:SettingNumber>0</q1:SettingNumber></q1:SecurityOptions>
        <q1:RestrictedGroups>
          <q1:GroupName><SID xmlns="http://www.microsoft.com/GroupPolicy/Types">S-1-5-32-544</SID><Name xmlns="http://www.microsoft.com/GroupPolicy/Types">BUILTIN\\Administrators</Name></q1:GroupName>
          <q1:Member><Name xmlns="http://www.microsoft.com/GroupPolicy/Types">CORP\\Server Admins</Name></q1:Member>
        </q1:RestrictedGroups>
      </Extension>
      <Name>Security</Name>
    </ExtensionData>
    <ExtensionData>
      <Extension xmlns:q2="http://www.microsoft.com/GroupPolicy/Settings/Registry" xsi:type="q2:RegistrySettings">
        <q2:Policy><q2:Name>Turn off Autoplay</q2:Name><q2:State>Enabled</q2:State><q2:Category>Windows Components/AutoPlay Policies</q2:Category></q2:Policy>
        <q2:RegistrySetting><q2:KeyPath>SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest</q2:KeyPath><q2:AdmSetting>false</q2:AdmSetting><q2:Value><q2:Name>UseLogonCredential</q2:Name><q2:Number>0</q2:Number></q2:Value></q2:RegistrySetting>
        <q2:RegistrySetting><q2:KeyPath>Software\\Example</q2:KeyPath><q2:Value><q2:Name>Label</q2:Name><q2:String>x</q2:String></q2:Value></q2:RegistrySetting>
        <q2:RegistrySetting><q2:KeyPath>Software\\Example</q2:KeyPath></q2:RegistrySetting>
      </Extension>
      <Name>Registry</Name>
    </ExtensionData>
    <ExtensionData>
      <Extension xmlns:q3="http://www.microsoft.com/GroupPolicy/Settings/Auditing" xsi:type="q3:AuditSettings">
        <q3:AuditSetting><q3:PolicyTarget>System</q3:PolicyTarget><q3:SubcategoryName>Audit Process Creation</q3:SubcategoryName><q3:SettingValue>3</q3:SettingValue></q3:AuditSetting>
      </Extension>
      <Name>Advanced Audit Configuration</Name>
    </ExtensionData>
    <ExtensionData>
      <Extension xmlns:q4="http://www.microsoft.com/GroupPolicy/Settings/Lugs" xsi:type="q4:LugsSettings">
        <q4:LocalUsersAndGroups>
          <q4:Group name="Administrators (built-in)"><q4:Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
            <q4:Members><q4:Member name="CORP\\Ops" action="ADD" sid="" /><q4:Member name="CORP\\Old" action="REMOVE" sid="" /></q4:Members>
          </q4:Properties></q4:Group>
        </q4:LocalUsersAndGroups>
      </Extension>
      <Name>Local Users and Groups</Name>
    </ExtensionData>
  </Computer>
  <User>
    <Enabled>false</Enabled>
    <ExtensionData>
      <Extension xmlns:q5="http://www.microsoft.com/GroupPolicy/Settings/Registry" xsi:type="q5:RegistrySettings">
        <q5:RegistrySetting><q5:KeyPath>Software\\Policies\\UserThing</q5:KeyPath><q5:Value><q5:Name>On</q5:Name><q5:Number>1</q5:Number></q5:Value></q5:RegistrySetting>
      </Extension>
    </ExtensionData>
  </User>
  <LinksTo><SOMName>Laptops</SOMName><SOMPath>corp.example/Workstations/Laptops</SOMPath><Enabled>true</Enabled><NoOverride>true</NoOverride></LinksTo>
  <LinksTo><SOMName>corp</SOMName><SOMPath>corp.example</SOMPath><Enabled>false</Enabled><NoOverride>false</NoOverride></LinksTo>
</GPO>
"""


def gpo():
    (g,) = parse_report(SINGLE.encode("utf-16"), "single.xml")
    return g


def val(key, section="computer"):
    return gpo().get(key, section).value


def test_utf16_with_bom_and_utf16_declaration():
    assert SINGLE.encode("utf-16")[:2] in (b"\xff\xfe", b"\xfe\xff")
    assert gpo().name == "Sample Policy"


def test_utf8_bytes_with_utf16_declaration_still_parse():
    assert parse_report(SINGLE.encode("utf-8"), "x")[0].name == "Sample Policy"


def test_utf16_le_without_bom():
    assert parse_report(SINGLE.encode("utf-16-le"), "x")[0].name == "Sample Policy"


def test_utf16_be_without_bom():
    assert parse_report(SINGLE.encode("utf-16-be"), "x")[0].name == "Sample Policy"


def test_guid_normalised():
    assert gpo().guid == "{0E5C2A7D-1111-4C2A-9A55-000000000001}"


def test_domain():
    assert gpo().domain == "corp.example"


def test_wmi_filter():
    assert gpo().wmi_filter == "Only laptops"


def test_security_filtering_only_apply_permission():
    assert gpo().security_filtering == ["NT AUTHORITY\\Authenticated Users"]


def test_links():
    links = gpo().links
    assert [(link.som_path, link.enabled, link.enforced) for link in links] == [("corp.example/Workstations/Laptops", True, True), ("corp.example", False, False)]
    assert links[0].som_name == "Laptops"


def test_link_order_element_optional():
    xml = SINGLE.replace("<NoOverride>true</NoOverride>", "<NoOverride>true</NoOverride><LinkOrder>3</LinkOrder>")
    assert parse_report(xml.encode("utf-8"), "x")[0].links[0].link_order == 3
    assert gpo().links[0].link_order is None


def test_section_flags():
    g = gpo()
    assert g.computer_enabled and not g.user_enabled


def test_account_number_and_boolean():
    assert val("account:minimumpasswordlength") == 12
    assert val("account:cleartextpassword") == 0


def test_basic_audit():
    assert val("audit:auditlogonevents") == "Success"


def test_advanced_audit():
    assert val("auditsub:audit process creation") == "Success and Failure"


def test_user_rights_resolved():
    assert val("right:sebackupprivilege") == ["BUILTIN\\Backup Operators"]


def test_security_option_number_and_friendly_name():
    s = gpo().get("reg:hklm\\system\\currentcontrolset\\control\\lsa\\lmcompatibilitylevel")
    assert s.value == 5 and s.category == "secopt"
    assert s.name == "Network security: LAN Manager authentication level"


def test_security_option_strings():
    assert val("reg:hklm\\software\\example\\paths") == ["a", "b"]
    assert val("reg:hklm\\software\\example\\text") == "hi"


def test_system_access_option():
    assert val("sysaccess:lsaanonymousnamelookup") == 0


def test_restricted_group():
    assert val("rgroup:administrators") == ["CORP\\Server Admins"]


def test_lugs_only_added_members():
    assert val("gppgroup:administrators") == ["CORP\\Ops"]


def test_registry_setting_number_and_string():
    assert val("reg:hklm\\system\\currentcontrolset\\control\\securityproviders\\wdigest\\uselogoncredential") == 0
    assert val("reg:hklm\\software\\example\\label") == "x"


def test_registry_setting_without_value_skipped():
    assert not [k for k in gpo().settings if k[1] == "reg:hklm\\software\\example\\"]


def test_admx_policy_state():
    assert val("policy:windows components/autoplay policies/turn off autoplay") == "Enabled"


def test_user_section_registry_is_hkcu():
    assert val("reg:hkcu\\software\\policies\\userthing\\on", "user") == 1


def test_combined_report_many_gpos():
    body = SINGLE.split("?>", 1)[1]
    other = body.replace("Sample Policy", "Second").replace("000000000001", "000000000002")
    combined = f'<GPOS xmlns="http://www.microsoft.com/GroupPolicy/Settings">{body}{other}</GPOS>'
    gpos = parse_report(combined.encode("utf-8"), "all.xml")
    assert [g.name for g in gpos] == ["Sample Policy", "Second"]


def test_report_without_gpo_elements():
    with pytest.raises(ValueError, match="no <GPO>"):
        parse_report(b"<root/>", "x.xml")


def test_malformed_xml():
    with pytest.raises(ValueError, match="well-formed"):
        parse_report(b"<GPO><Name>x</GPO>", "x.xml")


def test_source_recorded():
    g = gpo()
    assert g.sources == ["single.xml"]
    assert all(s.source == "single.xml" for s in g.settings.values())


XXE = [
    b'<?xml version="1.0"?><!DOCTYPE GPO [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><GPO><Name>&xxe;</Name></GPO>',
    b'<!DOCTYPE GPO SYSTEM "http://example.invalid/x.dtd"><GPO/>',
    b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><GPO>&lol2;</GPO>',
    b"<!doctype gpo><GPO/>",
    b"<GPO><!ENTITY x 'y'></GPO>",
    '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE GPO [<!ENTITY a "b">]><GPO/>'.encode("utf-16"),
]


@pytest.mark.parametrize("data", XXE)
def test_dtd_and_entities_rejected(data):
    with pytest.raises(UnsafeXMLError):
        parse_xml_bytes(data)


def test_xxe_never_reaches_report_parser():
    with pytest.raises(UnsafeXMLError):
        parse_report(XXE[0], "evil.xml")


def test_decode_utf8_bom():
    assert decode_xml_bytes(b"\xef\xbb\xbf<a/>") == "<a/>"


def test_plain_xml_ok():
    assert parse_xml_bytes(b"<a><b>1</b></a>").find("b").text == "1"
