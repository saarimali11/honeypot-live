# Builds the Malwaredex: one entry per captured file, ready for the website.
#
# For each sample it combines:
#   - my own static analysis (analyze.py, never runs the file)
#   - what MalwareBazaar knows about its fingerprint (only the hash is sent)
#   - the creature name I gave it (names.json)
# then turns that into stats for the creature card.
#
# Anything an attacker could use is scrubbed before it's saved: IPs are already
# masked by analyze.py, and live secrets like Discord webhooks get redacted here.

import json
import os
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from analyzer.analyze import analyze

NAMES = json.loads((Path(__file__).parent / "names.json").read_text())
MB_API = "https://mb-api.abuse.ch/api/v1/"

# live attacker secrets that must never be published
SECRETS = [
    (re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\S+"), "[discord webhook redacted]"),
    (re.compile(r"https://api\.telegram\.org/bot\S+"), "[telegram bot redacted]"),
     # the name a botnet signs its planted ssh keys with. not something I want on my site
    (re.compile(r"mdrfckr", re.I), "[tag]"),
]


def scrub(text, limit=120):
    """Redact secrets and cut long strings so the website only shows short, safe text."""
    for pattern, replacement in SECRETS:
        text = pattern.sub(replacement, text)
    return text if len(text) <= limit else text[:limit] + "…"


def lookup(sha256, key):
    """Ask MalwareBazaar about a fingerprint. Returns its record, or None if unknown or offline."""
    if not key:
        return None
    body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode()
    req = urllib.request.Request(MB_API, data=body, headers={"Auth-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.load(r)
    except Exception:
        return None
    if data.get("query_status") != "ok":
        return None
    return data["data"][0]


def intel(record):
    """Pull the few fields I use out of a MalwareBazaar record."""
    if not record:
        return {"known": False}
    vi = record.get("vendor_intel") or {}
    rl = vi.get("ReversingLabs") or {}
    triage = vi.get("Triage") or {}
    seen = [d for d in (record.get("first_seen"), rl.get("first_seen")) if d]
    return {
        "known": True,
        "tags": record.get("tags") or [],
        "threat_name": rl.get("threat_name"),
        "detection_pct": float(rl["scanner_percent"]) if rl.get("scanner_percent") else None,
        "sandbox_score": int(triage["score"]) if triage.get("score") else None,
        "behaviours": [s["signature"].strip() for s in triage.get("signatures") or []][:6],
        "first_seen": min(seen)[:10] if seen else None,
    }


def stats(report, info):
    """Creature stats (0-100) worked out from real data, not made up."""
    packed = round(report["entropy"] / 8 * 100)

    # test files and planted keys aren't "stealthy", antivirus just has nothing to catch
    tiny = report.get("size") is not None and report["size"] < 1024
    if report.get("type") == "ssh_key" or (tiny and (info.get("sandbox_score") or 0) <= 1):
        kind = "persistence" if report.get("type") == "ssh_key" else "scout"
        return {"class": kind, "spread": 0, "stealth": None, "packed": packed, "age_days": 0}

    spread = (info.get("sandbox_score") or 0) * 10
    # stealth = share of antivirus engines that DON'T catch it (unknown files count as stealthy)
    pct = info.get("detection_pct")
    stealth = round(100 - pct) if pct is not None else (90 if not info["known"] else 50)
    age_days = 0
    if info.get("first_seen"):
        first = datetime.fromisoformat(info["first_seen"]).replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - first).days
    return {"class": "payload", "spread": spread, "stealth": stealth, "packed": packed, "age_days": age_days}

def build(folder, key=None, cache=None):
    """Analyse every file in the downloads folder and return the dex, biggest threats first.

    cache is an optional dict of sha256 -> MalwareBazaar record, so the exporter
    doesn't ask MalwareBazaar about the same file every 5 minutes.
    """
    entries = []
    cache = {} if cache is None else cache
    for path in sorted(Path(folder).iterdir()):
        if not path.is_file():
            continue
        report = analyze(path)
        sha = report["sha256"]
        if sha not in cache:
            record = lookup(sha, key)
            if record:  # only remember hits, unknown files get re-checked next run
                cache[sha] = record
        info = intel(cache.get(sha))
        entries.append({
            "name": NAMES.get(report["sha256"], "Unnamed"),
            "sha256": report["sha256"],
            "size": report["size"],
            "type": report["type"],
            "cpu": (report["elf"] or {}).get("cpu"),
            "entropy": report["entropy"],
            "upx": any("UPX" in s for s in report["strings"]),
            "strings": [scrub(s) for s in report["strings"][:10]],
            "urls": [scrub(u) for u in report["indicators"]["urls"]],
            "intel": info,
            "stats": stats(report, info),
        })
    entries.sort(key=lambda e: (e["stats"]["spread"], e["size"]), reverse=True)
    for i, e in enumerate(entries, 1):
        e["number"] = f"#{i:03d}"
    return entries


if __name__ == "__main__":
    # usage: ABUSE_KEY=... python -m analyzer.dex <downloads folder> <output.json>
    folder, out = sys.argv[1], sys.argv[2]
    dex = build(folder, os.environ.get("ABUSE_KEY"))
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(dex, indent=2))
    for e in dex:
        s = e["stats"]
        print(f'{e["number"]} {e["name"]:<18} {s.get("class", "payload"):<11} spread {s["spread"]:>3}  stealth {str(s["stealth"]):>4}  packed {s["packed"]:>3}')