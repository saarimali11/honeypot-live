# Malwaredex analyzer: takes apart a captured file WITHOUT ever running it.
#
# Everything here only reads bytes. Nothing is executed, imported or opened by
# another program, so even real malware is just data to this script.
# Run it on the VM where the files are, never copy samples to a laptop.

import hashlib
import json
import math
import re
import struct
import sys
from collections import Counter

from collector.geo import mask_ip

MAX_BYTES = 20 * 1024 * 1024  # skip anything huge, Cowrie samples are usually tiny

# CPU types from the ELF header (e_machine field)
MACHINES = {2: "SPARC", 3: "x86 (32-bit)", 8: "MIPS", 20: "PowerPC", 40: "ARM",
            62: "x86-64", 183: "ARM64", 243: "RISC-V"}

URL = re.compile(rb"(?:https?|ftp|tftp)://[!#-&(-;=?-~]+")  # printable chars only, stops at quotes/<>
IPV4 = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def file_type(data):
    """Guess what kind of file this is from its first bytes (its 'magic number')."""
    if data[:4] == b"\x7fELF":
        return "elf" # a Linux program
    if data[:2] == b"#!":
        return "script" # shell/python script
    if data.split(b" ", 1)[0] in (b"ssh-rsa", b"ssh-ed25519", b"ecdsa-sha2-nistp256"):
        return "ssh_key" # an attacker's key, plan so they can log back in
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:2] == b"PK":
        return "zip"
    if data and all(32 <= b < 127 or b in (9, 10, 13) for b in data[:512]):
        return "text"
    return "data"


def elf_info(data):
    """Read the ELF header: 32/64-bit, byte order, CPU, and program type."""
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    bits = {1: 32, 2: 64}.get(data[4])
    order = "<" if data[5] == 1 else ">"   # 1 = little endian, 2 = big endian
    e_type, e_machine = struct.unpack_from(order + "HH", data, 16)
    return {
        "bits": bits,
        "endian": "little" if order == "<" else "big",
        "cpu": MACHINES.get(e_machine, f"unknown ({e_machine})"),
        "kind": {2: "executable", 3: "shared/PIE"}.get(e_type, f"type {e_type}"),
    }


def entropy(data):
    """Shannon entropy in bits per byte (0-8). Above ~7.2 usually means packed or encrypted."""
    if not data:
        return 0.0
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(data).values()), 2)


def readable_strings(data, min_len=6):
    """Pull out runs of printable text, the same idea as the Unix 'strings' tool."""
    return [s.decode() for s in re.findall(rb"[ -~]{%d,}" % min_len, data)]


def indicators(data):
    """URLs and IPs hidden inside the file. IPs are masked before they're kept."""
    urls = sorted({u.decode(errors="replace") for u in URL.findall(data)})
    ips = sorted({mask_ip(i.decode()) for i in IPV4.findall(data)})
    # mask IPs that appear inside URLs too
    urls = [IPV4.sub(lambda m: mask_ip(m.group().decode()).encode(), u.encode()).decode() for u in urls]
    return {"urls": urls, "ips": [i for i in ips if i != "unknown"]}


def analyze(path):
    """Full static report for one captured file."""
    with open(path, "rb") as f:
        data = f.read(MAX_BYTES + 1)
    too_big = len(data) > MAX_BYTES
    data = data[:MAX_BYTES]
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "truncated": too_big,
        "type": file_type(data),
        "elf": elf_info(data),
        "entropy": entropy(data),
        "strings": readable_strings(data)[:30],
        "indicators": indicators(data),
    }


if __name__ == "__main__":
    # usage: python -m analyzer.analyze file1 [file2 ...]
    print(json.dumps([analyze(p) for p in sys.argv[1:]], indent=2))