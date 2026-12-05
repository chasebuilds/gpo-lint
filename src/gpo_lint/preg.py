"""Registry.pol (PReg) reader and writer, written from the published format.

File = ``PReg`` signature (DWORD 0x67655250, little-endian) + DWORD version 1, then entries
``[key;value;type;size;data]`` where the brackets and semicolons are UTF-16LE characters,
key and value are NUL-terminated UTF-16LE strings, type and size are little-endian DWORDs and
data is ``size`` raw bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

SIGNATURE = b"PReg"
VERSION = 1

REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN = 0, 1, 2, 3, 4, 5
REG_LINK, REG_MULTI_SZ, REG_QWORD = 6, 7, 11
TYPE_NAMES = {
    REG_NONE: "REG_NONE",
    REG_SZ: "REG_SZ",
    REG_EXPAND_SZ: "REG_EXPAND_SZ",
    REG_BINARY: "REG_BINARY",
    REG_DWORD: "REG_DWORD",
    REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN",
    REG_LINK: "REG_LINK",
    REG_MULTI_SZ: "REG_MULTI_SZ",
    REG_QWORD: "REG_QWORD",
}
TYPE_CODES = {v: k for k, v in TYPE_NAMES.items()}

_OPEN, _SEP, _CLOSE = "[".encode("utf-16-le"), ";".encode("utf-16-le"), "]".encode("utf-16-le")


class PolError(ValueError):
    def __init__(self, message: str, offset: int):
        super().__init__(f"{message} at byte offset {offset}")
        self.offset = offset


@dataclass
class PolEntry:
    key: str
    value_name: str
    type: int
    size: int
    data: bytes
    offset: int = 0

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.type, f"type {self.type}")

    @property
    def action(self) -> str:
        v = self.value_name.casefold()
        if v.startswith("**del."):
            return "delete"
        if v == "**delvals.":
            return "delete-all-values"
        if v.startswith("**deletevalues"):
            return "delete-values"
        if v.startswith("**deletekeys"):
            return "delete-keys"
        if v.startswith("**securekey"):
            return "secure-key"
        if v.startswith("**soft."):
            return "soft-set"
        if not self.value_name:
            return "create-key"
        return "set"

    @property
    def target_value(self) -> str:
        """The value a ``**del.`` or ``**soft.`` marker refers to."""
        v = self.value_name
        if v.casefold().startswith("**del."):
            return v[6:]
        if v.casefold().startswith("**soft."):
            return v[7:]
        return v

    @property
    def value(self) -> object:
        return decode_data(self.type, self.data)


def decode_data(reg_type: int, data: bytes) -> object:
    if reg_type in (REG_SZ, REG_EXPAND_SZ, REG_LINK):
        return data.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    if reg_type == REG_MULTI_SZ:
        text = data.decode("utf-16-le", errors="replace")
        return [s for s in text.split("\x00") if s]
    if reg_type == REG_DWORD:
        return struct.unpack_from("<I", data.ljust(4, b"\x00"))[0] if data else 0
    if reg_type == REG_DWORD_BIG_ENDIAN:
        return struct.unpack_from(">I", data.rjust(4, b"\x00")[-4:])[0] if data else 0
    if reg_type == REG_QWORD:
        return struct.unpack_from("<Q", data.ljust(8, b"\x00"))[0] if data else 0
    return data.hex()


def _read_string(buf: bytes, pos: int) -> tuple[str, int]:
    """Read UTF-16LE code units up to a NUL. Returns the text and the position after the NUL."""
    start = pos
    while True:
        if pos + 1 >= len(buf):
            raise PolError("unterminated string", start)
        unit = buf[pos : pos + 2]
        if unit == b"\x00\x00":
            return buf[start:pos].decode("utf-16-le", errors="replace"), pos + 2
        if unit == _SEP:
            # Some writers omit the NUL; treat ';' as the terminator and leave it for the caller.
            return buf[start:pos].decode("utf-16-le", errors="replace"), pos
        pos += 2


def _expect(buf: bytes, pos: int, token: bytes, what: str) -> int:
    if buf[pos : pos + 2] != token:
        raise PolError(f"expected {what!r}", pos)
    return pos + 2


def parse_pol(data: bytes) -> list[PolEntry]:
    if len(data) < 8 or data[:4] != SIGNATURE:
        raise PolError("missing PReg signature", 0)
    version = struct.unpack_from("<I", data, 4)[0]
    if version != VERSION:
        raise PolError(f"unsupported PReg version {version}", 4)
    pos, entries = 8, []
    while pos < len(data):
        if data[pos : pos + 2] != _OPEN and not data[pos:].strip(b"\x00"):
            break  # trailing NUL padding
        start = pos
        pos = _expect(data, pos, _OPEN, "[")
        key, pos = _read_string(data, pos)
        pos = _expect(data, pos, _SEP, ";")
        value_name, pos = _read_string(data, pos)
        pos = _expect(data, pos, _SEP, ";")
        if pos + 4 > len(data):
            raise PolError("truncated type", pos)
        reg_type = struct.unpack_from("<I", data, pos)[0]
        pos = _expect(data, pos + 4, _SEP, ";")
        if pos + 4 > len(data):
            raise PolError("truncated size", pos)
        size = struct.unpack_from("<I", data, pos)[0]
        pos = _expect(data, pos + 4, _SEP, ";")
        if pos + size > len(data):
            raise PolError(f"data runs past end of file (size {size})", pos)
        payload = data[pos : pos + size]
        pos = _expect(data, pos + size, _CLOSE, "]")
        entries.append(PolEntry(key, value_name, reg_type, size, payload, start))
    return entries


def encode_value(reg_type: int, value: object) -> bytes:
    if reg_type in (REG_SZ, REG_EXPAND_SZ, REG_LINK):
        return (str(value) + "\x00").encode("utf-16-le")
    if reg_type == REG_MULTI_SZ:
        items = list(value) if isinstance(value, (list, tuple)) else [str(value)]
        return ("".join(s + "\x00" for s in items) + "\x00").encode("utf-16-le")
    if reg_type == REG_DWORD:
        return struct.pack("<I", int(value))
    if reg_type == REG_DWORD_BIG_ENDIAN:
        return struct.pack(">I", int(value))
    if reg_type == REG_QWORD:
        return struct.pack("<Q", int(value))
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return bytes.fromhex(str(value))


def encode_entry(key: str, value_name: str, reg_type: int, data: bytes) -> bytes:
    return b"".join(
        [
            _OPEN,
            (key + "\x00").encode("utf-16-le"),
            _SEP,
            (value_name + "\x00").encode("utf-16-le"),
            _SEP,
            struct.pack("<I", reg_type),
            _SEP,
            struct.pack("<I", len(data)),
            _SEP,
            data,
            _CLOSE,
        ]
    )


def build_pol(entries: list[tuple[str, str, int, object]]) -> bytes:
    """Build a Registry.pol from ``(key, value_name, type, value)`` tuples."""
    body = b"".join(encode_entry(k, v, t, encode_value(t, val)) for k, v, t, val in entries)
    return SIGNATURE + struct.pack("<I", VERSION) + body


def dump(entries: list[PolEntry]) -> str:
    lines = []
    for e in entries:
        val = e.value
        shown = ", ".join(val) if isinstance(val, list) else val
        lines.append(f"@{e.offset:#06x}  {e.action:<17} {e.key}\\{e.value_name}  {e.type_name}  size={e.size}  value={shown}")
    return "\n".join(lines)
