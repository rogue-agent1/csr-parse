#!/usr/bin/env python3
"""csr_parse: Parse DER-encoded ASN.1 structures."""
import sys

class ASN1Node:
    def __init__(self, tag: int, length: int, value, children=None):
        self.tag = tag
        self.length = length
        self.value = value
        self.children = children or []

    def is_constructed(self) -> bool:
        return bool(self.tag & 0x20)

    def tag_name(self) -> str:
        names = {0x01: "BOOLEAN", 0x02: "INTEGER", 0x03: "BIT STRING",
                 0x04: "OCTET STRING", 0x05: "NULL", 0x06: "OID",
                 0x0C: "UTF8String", 0x13: "PrintableString",
                 0x16: "IA5String", 0x17: "UTCTime", 0x18: "GeneralizedTime",
                 0x30: "SEQUENCE", 0x31: "SET"}
        if self.tag in names:
            return names[self.tag]
        if self.tag & 0xC0 == 0x80:
            return f"CONTEXT[{self.tag & 0x1F}]"
        return f"0x{self.tag:02X}"

    def __repr__(self):
        return f"ASN1({self.tag_name()}, len={self.length})"

def parse_der(data: bytes, offset: int = 0) -> tuple:
    if offset >= len(data):
        raise ValueError("Unexpected end of data")
    tag = data[offset]; offset += 1
    # Length
    lb = data[offset]; offset += 1
    if lb < 0x80:
        length = lb
    elif lb == 0x80:
        raise ValueError("Indefinite length not supported")
    else:
        num_bytes = lb & 0x7F
        length = int.from_bytes(data[offset:offset+num_bytes], "big")
        offset += num_bytes
    value = data[offset:offset+length]
    node = ASN1Node(tag, length, value)
    # Parse children for constructed types
    if tag & 0x20 or tag in (0x30, 0x31) or (tag & 0xC0 == 0x80 and length > 0):
        try:
            children = []
            child_offset = 0
            while child_offset < length:
                child, consumed = parse_der(value, child_offset)
                children.append(child)
                child_offset = consumed
            node.children = children
        except (ValueError, IndexError):
            pass  # Not actually constructed
    return node, offset + length

def parse_oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for b in data[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)

def parse_integer(data: bytes) -> int:
    return int.from_bytes(data, "big", signed=True)

def dump(node: ASN1Node, indent: int = 0) -> str:
    prefix = "  " * indent
    info = f"{prefix}{node.tag_name()} (len={node.length})"
    if node.tag == 0x06:
        info += f" = {parse_oid(node.value)}"
    elif node.tag == 0x02 and node.length <= 8:
        info += f" = {parse_integer(node.value)}"
    elif node.tag in (0x0C, 0x13, 0x16):
        info += f" = {node.value.decode('utf-8', errors='replace')}"
    elif node.tag == 0x17:
        info += f" = {node.value.decode('ascii')}"
    lines = [info]
    for child in node.children:
        lines.append(dump(child, indent + 1))
    return "\n".join(lines)

def test():
    # Build a simple DER sequence
    # SEQUENCE { INTEGER(42), UTF8String("hello"), OID(2.5.4.3) }
    int_der = bytes([0x02, 0x01, 42])
    utf8_der = bytes([0x0C, 0x05]) + b"hello"
    oid_bytes = bytes([85, 4, 3])  # 2.5.4.3
    oid_der = bytes([0x06, len(oid_bytes)]) + oid_bytes
    inner = int_der + utf8_der + oid_der
    seq = bytes([0x30, len(inner)]) + inner
    node, consumed = parse_der(seq)
    assert node.tag == 0x30
    assert len(node.children) == 3
    assert node.children[0].tag == 0x02
    assert parse_integer(node.children[0].value) == 42
    assert node.children[1].value == b"hello"
    assert parse_oid(node.children[2].value) == "2.5.4.3"
    # Dump
    text = dump(node)
    assert "SEQUENCE" in text
    assert "42" in text
    assert "hello" in text
    assert "2.5.4.3" in text
    # Nested sequence
    inner2 = bytes([0x30, len(int_der)]) + int_der
    seq2 = bytes([0x30, len(inner2)]) + inner2
    node2, _ = parse_der(seq2)
    assert len(node2.children) == 1
    assert len(node2.children[0].children) == 1
    print("All tests passed!")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        test()
    elif len(sys.argv) > 1:
        with open(sys.argv[1], "rb") as f:
            data = f.read()
        node, _ = parse_der(data)
        print(dump(node))
    else:
        print("Usage: csr_parse.py <file.der> | csr_parse.py test")
