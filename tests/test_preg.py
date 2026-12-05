import itertools
import struct

import pytest

from gpo_lint.loader import pol_settings
from gpo_lint.preg import (
    REG_BINARY,
    REG_DWORD,
    REG_DWORD_BIG_ENDIAN,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_NONE,
    REG_QWORD,
    REG_SZ,
    PolError,
    build_pol,
    decode_data,
    dump,
    encode_entry,
    encode_value,
    parse_pol,
)

# Hand-assembled: key "A\B", value "V", REG_DWORD, size 4, data 42.
HAND = bytes.fromhex(
    "50526567 01000000"  # "PReg", version 1
    "5b00"  # [
    "41005c004200 0000"  # A \ B NUL
    "3b00"  # ;
    "5600 0000"  # V NUL
    "3b00 04000000"  # ; type 4
    "3b00 04000000"  # ; size 4
    "3b00 2a000000"  # ; data 0x2a
    "5d00"  # ]
)


def test_hand_assembled_entry_decodes():
    (e,) = parse_pol(HAND)
    assert (e.key, e.value_name, e.type, e.size, e.value) == ("A\\B", "V", REG_DWORD, 4, 42)
    assert e.offset == 8
    assert e.type_name == "REG_DWORD"


def test_builder_matches_hand_bytes():
    assert build_pol([("A\\B", "V", REG_DWORD, 42)]) == HAND


def test_header_signature_is_dword_0x67655250():
    assert struct.unpack("<I", HAND[:4])[0] == 0x67655250


@pytest.mark.parametrize(
    ("reg_type", "value"),
    [
        (REG_SZ, "hello"),
        (REG_SZ, ""),
        (REG_EXPAND_SZ, "%SystemRoot%\\x"),
        (REG_DWORD, 0),
        (REG_DWORD, 0xFFFFFFFF),
        (REG_DWORD_BIG_ENDIAN, 258),
        (REG_QWORD, 10737418240),
        (REG_QWORD, 0),
        (REG_MULTI_SZ, ["a", "b c", "d"]),
        (REG_MULTI_SZ, ["only"]),
        (REG_BINARY, "deadbeef"),
    ],
)
def test_roundtrip_types(reg_type, value):
    (e,) = parse_pol(build_pol([("Software\\Policies\\T", "Val", reg_type, value)]))
    assert e.type == reg_type
    assert e.value == value


def test_reg_sz_size_counts_terminating_nul():
    (e,) = parse_pol(build_pol([("K", "V", REG_SZ, "ab")]))
    assert e.size == 6


def test_multi_sz_ends_with_double_nul():
    data = encode_value(REG_MULTI_SZ, ["a", "b"])
    assert data.endswith(b"\x00\x00\x00\x00")
    assert decode_data(REG_MULTI_SZ, data) == ["a", "b"]


def test_qword_little_endian():
    assert encode_value(REG_QWORD, 1) == b"\x01" + b"\x00" * 7


def test_dword_big_endian_decode():
    assert decode_data(REG_DWORD_BIG_ENDIAN, b"\x00\x00\x01\x02") == 258


def test_short_dword_data_padded():
    assert decode_data(REG_DWORD, b"\x05") == 5


def test_empty_dword_is_zero():
    assert decode_data(REG_DWORD, b"") == 0


@pytest.mark.parametrize(
    ("name", "action", "target"),
    [
        ("**del.NoAutorun", "delete", "NoAutorun"),
        ("**Del.Mixed", "delete", "Mixed"),
        ("**delvals.", "delete-all-values", "**delvals."),
        ("**DeleteValues", "delete-values", "**DeleteValues"),
        ("**DeleteKeys", "delete-keys", "**DeleteKeys"),
        ("**SecureKey", "secure-key", "**SecureKey"),
        ("**soft.Thing", "soft-set", "Thing"),
        ("", "create-key", ""),
        ("Normal", "set", "Normal"),
    ],
)
def test_special_value_names(name, action, target):
    (e,) = parse_pol(build_pol([("K", name, REG_SZ, " ")]))
    assert e.action == action
    assert e.target_value == target


def test_delete_marker_becomes_deleted_setting():
    data = build_pol([("Software\\Policies\\X", "**del.Foo", REG_SZ, " ")])
    (s,) = pol_settings(data, "computer", "Registry.pol")
    assert s.deleted and s.value == "(deleted)"
    assert s.key == "reg:hklm\\software\\policies\\x\\foo"


def test_user_pol_maps_to_hkcu():
    (s,) = pol_settings(build_pol([("Software\\P", "V", REG_DWORD, 1)]), "user", "Registry.pol")
    assert s.key.startswith("reg:hkcu\\")
    assert s.section == "user"


def test_other_markers_are_not_settings():
    data = build_pol([("K", "**DeleteValues", REG_SZ, "a;b"), ("K", "**SecureKey", REG_DWORD, 1), ("K", "", REG_NONE, b"")])
    assert pol_settings(data, "computer", "x") == []



def test_many_entries_keep_order_and_offsets():
    entries = [("K", f"V{i}", REG_DWORD, i) for i in range(20)]
    parsed = parse_pol(build_pol(entries))
    assert [e.value for e in parsed] == list(range(20))
    assert all(a.offset < b.offset for a, b in itertools.pairwise(parsed))


def test_empty_body_ok():
    assert parse_pol(b"PReg\x01\x00\x00\x00") == []


def test_trailing_nul_padding_ignored():
    assert len(parse_pol(HAND + b"\x00\x00\x00\x00")) == 1


def test_missing_nul_terminator_tolerated():
    raw = b"PReg\x01\x00\x00\x00" + "[K;V;".encode("utf-16-le") + struct.pack("<I", 4) + ";".encode("utf-16-le") + struct.pack("<I", 4) + ";".encode("utf-16-le") + struct.pack("<I", 7) + "]".encode("utf-16-le")
    (e,) = parse_pol(raw)
    assert (e.key, e.value_name, e.value) == ("K", "V", 7)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"PReg",
        b"XReg\x01\x00\x00\x00",
        b"PReg\x02\x00\x00\x00",
    ],
)
def test_bad_header(data):
    with pytest.raises(PolError):
        parse_pol(data)


def test_truncated_data_reports_offset():
    with pytest.raises(PolError) as exc:
        parse_pol(HAND[:-4])
    assert "offset" in str(exc.value)


def test_size_past_end():
    bad = bytearray(HAND)
    size_pos = HAND.index(bytes.fromhex("3b00 04000000 3b00 2a"), 30) + 2
    bad[size_pos : size_pos + 4] = struct.pack("<I", 999)
    with pytest.raises(PolError, match="past end"):
        parse_pol(bytes(bad))


def test_missing_close_bracket():
    with pytest.raises(PolError, match=r"\]"):
        parse_pol(HAND[:-2] + "x".encode("utf-16-le"))


def test_missing_open_bracket():
    with pytest.raises(PolError):
        parse_pol(b"PReg\x01\x00\x00\x00" + "K".encode("utf-16-le"))


def test_encode_entry_layout():
    e = encode_entry("K", "V", REG_DWORD, b"\x01\x00\x00\x00")
    assert e.startswith("[K\x00;V\x00;".encode("utf-16-le"))
    assert e.endswith("]".encode("utf-16-le"))


def test_dump_lists_entries():
    text = dump(parse_pol(build_pol([("K", "V", REG_MULTI_SZ, ["a", "b"])])))
    assert "REG_MULTI_SZ" in text and "value=a, b" in text


def test_unicode_key_names():
    (e,) = parse_pol(build_pol([("Software\\Café", "Näme", REG_SZ, "ü")]))
    assert e.key.endswith("Café") and e.value == "ü"


def test_demo_pol_parses():
    from conftest import DEMO

    (pol,) = list(DEMO.glob("sysvol/*/Machine/Registry.pol"))
    entries = parse_pol(pol.read_bytes())
    types = {e.type_name for e in entries}
    assert {"REG_DWORD", "REG_SZ", "REG_MULTI_SZ", "REG_QWORD"} <= types
    assert any(e.action == "delete" for e in entries)
