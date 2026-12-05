"""Hardened XML loading: decode the bytes ourselves and refuse DTDs before expat sees them."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

_DECL = re.compile(r"^\s*<\?xml[^>]*\?>", re.IGNORECASE)
_FORBIDDEN = re.compile(r"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)", re.IGNORECASE)


class UnsafeXMLError(ValueError):
    """The document carries a DTD or entity declaration, which this tool never processes."""


def decode_xml_bytes(data: bytes) -> str:
    """Decode report bytes. Get-GPOReport writes UTF-16 with a BOM; hand-edited copies are often UTF-8."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8")
    if len(data) >= 2 and data[0] == 0 and data[1] != 0:
        return data.decode("utf-16-be")
    if len(data) >= 2 and data[0] != 0 and data[1] == 0:
        return data.decode("utf-16-le")
    return data.decode("utf-8")


def parse_xml_bytes(data: bytes) -> ET.Element:
    text = decode_xml_bytes(data)
    if _FORBIDDEN.search(text):
        raise UnsafeXMLError("DOCTYPE/ENTITY declarations are not allowed in GPO reports")
    # The declaration may claim utf-16 while we already hold a str; drop it.
    text = _DECL.sub("", text, count=1)
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"not well-formed XML: {exc}") from exc
