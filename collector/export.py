# Turns everything the trap has seen into 3 small JSON files for the website:
#   attacks.json - the latest attack sessions (for the globe and the live feed)
#   stats.json - totals, top passwords, countries, attack types
#   dex.json - the Malwaredex
#
# This is the privacy gate. Nothing leaves the VM unless it went through here:
# real IPs are only used for the location lookup, then masked, my own IPs are
# dropped completely, and attacker text is scrubbed before it's saved.

import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path

from analyzer.dex import build as build_dex
from analyzer.dex import scrub
from collector.geo import locate, mask_ip, open_db
from collector.label import TECHNIQUES, label
from collector.parse import build_sessions, read_events

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAX_ATTACKS = 300 # the website only needs recent ones
MAX_COMMANDS = 15 # per session, enough for the replay


def clean(text):
    """Mask any IP typed into a command, redact secrets, and cut it short."""
    return scrub(IPV4.sub(lambda m: mask_ip(m.group()), text or ""))


def load_sessions(log_dir):
    """Read today's log plus Cowrie's older daily logs (cowrie.json.2026-12-21 etc)."""
    files = Path(log_dir).glob("cowrie.json*")
    sessions = build_sessions(chain.from_iterable(read_events(f) for f in files))
    # oldest first, so the newest ones are at the end
    return sorted(sessions, key=lambda s: s["start"] or "")


def public_session(s, reader):
    """One session in the shape the website uses. The real IP never makes it in here."""
    kind, techniques = label(s)
    where = locate(reader, s["src_ip"]) if reader else None
    return {
        "time": s["start"],
        "ip": mask_ip(s["src_ip"]),
        "country": where["country"] if where else None,
        "code": where["country_code"] if where else None,
        "lat": where["lat"] if where else None,
        "lon": where["lon"] if where else None,
        "kind": kind,
        "techniques": techniques,
        "tries": len(s["logins"]),
        "logged_in": s["logged_in"],
        "commands": [clean(c) for c in s["commands"][:MAX_COMMANDS]],
        "files": [f["sha256"][:12] for f in s["files"] if f["sha256"]],
    }


def summarize(attacks, all_sessions):
    """Totals and top-10 lists for the stats panel."""
    passwords = Counter(l["password"] for s in all_sessions for l in s["logins"] if l["password"] is not None)
    usernames = Counter(l["username"] for s in all_sessions for l in s["logins"] if l["username"])
    per_day = Counter((s["start"] or "")[:10] for s in all_sessions if s["start"])
    return {
        "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "first_attack": all_sessions[0]["start"] if all_sessions else None,
        "sessions": len(all_sessions),
        "attackers": len({s["src_ip"] for s in all_sessions}),
        "logged_in": sum(1 for s in all_sessions if s["logged_in"]),
        "countries": Counter(a["country"] for a in attacks if a["country"]).most_common(10),
        "kinds": Counter(label(s)[0] for s in all_sessions).most_common(),
        "techniques": [[t, TECHNIQUES[t], n] for t, n in
                       Counter(t for s in all_sessions for t in label(s)[1]).most_common()],
        # passwords and usernames are what bots guess, not anyone's real login, so they're safe to show
        "top_passwords": [[clean(p), n] for p, n in passwords.most_common(10)],
        "top_usernames": [[clean(u), n] for u, n in usernames.most_common(10)],
        "per_day": sorted(per_day.items()),
    }


def export(log_dir, out_dir, geo_db=None, downloads=None, abuse_key=None, my_ips=(), cache_path=None):
    """Write attacks.json, stats.json and dex.json into out_dir."""
    sessions = [s for s in load_sessions(log_dir) if s["src_ip"] and s["src_ip"] not in my_ips]
    reader = open_db(geo_db) if geo_db and Path(geo_db).exists() else None

    recent = sessions[-MAX_ATTACKS:]
    attacks = [public_session(s, reader) for s in reversed(recent)]  # newest first
    stats = summarize(attacks, sessions)

    dex = []
    if downloads and Path(downloads).is_dir():
        cache = json.loads(Path(cache_path).read_text()) if cache_path and Path(cache_path).exists() else {}
        dex = build_dex(downloads, abuse_key, cache)
        if cache_path:
            Path(cache_path).write_text(json.dumps(cache))

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in (("attacks.json", attacks), ("stats.json", stats), ("dex.json", dex)):
        (out / name).write_text(json.dumps(data, indent=1))
    return stats


if __name__ == "__main__":
    # usage: python -m collector.export <cowrie log dir> <output dir>
    # optional env: GEO_DB, DOWNLOADS, ABUSE_KEY, MY_IPS (comma separated), MB_CACHE
    stats = export(
        sys.argv[1], sys.argv[2],
        geo_db=os.environ.get("GEO_DB"),
        downloads=os.environ.get("DOWNLOADS"),
        abuse_key=os.environ.get("ABUSE_KEY"),
        my_ips=tuple(filter(None, os.environ.get("MY_IPS", "").split(","))),
        cache_path=os.environ.get("MB_CACHE"),
    )
    print(f'{stats["sessions"]} sessions, {stats["attackers"]} attackers, updated {stats["updated"]}')