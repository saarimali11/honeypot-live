# Tests for the Malwaredex analyzer. Every "sample" here is built from harmless
# bytes inside the test, no real malware is ever used.

import struct

from analyzer.analyze import analyze, elf_info, entropy, file_type, indicators, readable_strings


def fake_elf(bits=64, machine=62, little=True):
    """Just enough of an ELF header for the parser to read. It can't run."""
    order = "<" if little else ">"
    head = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if little else 2, 1]) + b"\x00" * 9
    return head + struct.pack(order + "HH", 2, machine) + b"\x00" * 40


def test_elf_header_is_read():
    assert elf_info(fake_elf(64, 62)) == {"bits": 64, "endian": "little", "cpu": "x86-64", "kind": "executable"}
    assert elf_info(fake_elf(32, 3))["cpu"] == "x86 (32-bit)"
    assert elf_info(fake_elf(32, 8, little=False))["endian"] == "big"


def test_not_an_elf_gives_none():
    assert elf_info(b"#!/bin/bash\necho hi\n") is None


def test_file_types():
    assert file_type(fake_elf()) == "elf"
    assert file_type(b"#!/bin/bash\n") == "script"
    assert file_type(b"plain words\n") == "text"
    assert file_type(b"\x00\xff\x10\x80") == "data"


def test_entropy_range():
    assert entropy(b"\x00" * 1000) == 0.0
    assert entropy(bytes(range(256)) * 4) == 8.0


def test_strings_and_hidden_urls():
    blob = b"\x00\x01Hello, world!\x00\x02wget http://203.0.113.45/bins/x86\x00"
    assert "Hello, world!" in readable_strings(blob)
    found = indicators(blob)
    assert found["urls"] == ["http://203.0.113.xx/bins/x86"]
    assert found["ips"] == ["203.0.113.xx"]


def test_full_report_on_a_file(tmp_path):
    sample = tmp_path / "sample"
    sample.write_bytes(fake_elf())
    report = analyze(sample)
    assert report["type"] == "elf"
    assert len(report["sha256"]) == 64
    assert report["elf"]["cpu"] == "x86-64"