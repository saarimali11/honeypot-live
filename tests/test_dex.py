# Tests for building the Malwaredex. MalwareBazaar is never called here,
# the lookups are faked so the tests work offline.

import analyzer.dex as dex
from analyzer.dex import intel, scrub, stats

FAKE_RECORD = {
    "first_seen": "2025-11-08 11:46:13",
    "tags": ["IRC", "sh"],
    "vendor_intel": {
        "ReversingLabs": {"threat_name": "Linux.Trojan.Generic", "scanner_percent": "66.67", "first_seen": "2017-06-15 21:03:26"},
        "Triage": {"score": "9", "signatures": [{"signature": "Adds new SSH keys", "score": "8"}]},
    },
}


def test_discord_webhooks_are_redacted():
    leaked = "post to https://discord.com/api/webhooks/123/abcDEF_secret then exit"
    assert scrub(leaked) == "post to [discord webhook redacted] then exit"


def test_long_strings_get_cut():
    assert scrub("a" * 500).endswith("…")
    assert len(scrub("a" * 500)) == 121


def test_intel_reads_the_useful_bits():
    info = intel(FAKE_RECORD)
    assert info["threat_name"] == "Linux.Trojan.Generic"
    assert info["sandbox_score"] == 9
    assert info["first_seen"] == "2017-06-15"  # oldest date wins
    assert info["behaviours"] == ["Adds new SSH keys"]


def test_unknown_samples_count_as_stealthy():
    s = stats({"entropy": 8.0}, intel(None))
    assert s["packed"] == 100
    assert s["stealth"] == 90
    assert s["spread"] == 0


def test_stats_from_real_intel():
    s = stats({"entropy": 4.0}, intel(FAKE_RECORD))
    assert s["spread"] == 90
    assert s["stealth"] == 33
    assert s["age_days"] > 3000


def test_build_names_and_numbers_samples(tmp_path, monkeypatch):
    (tmp_path / "a").write_bytes(b"#!/bin/bash\necho hi https://discord.com/api/webhooks/1/x\n")
    (tmp_path / "b").write_bytes(b"\x7fELF" + b"\x00" * 60)
    monkeypatch.setattr(dex, "lookup", lambda sha, key: FAKE_RECORD if len(sha) == 64 else None)
    entries = dex.build(tmp_path)
    assert [e["number"] for e in entries] == ["#001", "#002"]
    assert all("webhooks/1" not in u for e in entries for u in e["urls"])



def test_tiny_harmless_files_are_scouts():
    s = stats({"entropy": 2.0, "size": 512, "type": "elf"}, intel(None))
    assert s["class"] == "scout"
    assert s["stealth"] is None


def test_planted_ssh_keys_are_persistence():
    s = stats({"entropy": 5.9, "size": 389, "type": "ssh_key"}, intel(None))
    assert s["class"] == "persistence"