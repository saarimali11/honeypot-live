# Reads Cowrie's JSON log and turns it into attack sessions.
#
# Cowrie writes one JSON event per line (connect, login attempt, command, file, close).
# One attacker visit is spread across many lines that share a "session" id, so this
# file groups them back together into one record per visit.

import json
import sys
from collections import Counter


def read_events(path):
    """Yield each event in the log as a dict, skipping lines that aren't valid JSON."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                # a half-written line at the end of a live log, not worth crashing over
                continue


def new_session(sid):
    """Empty record for one attacker visit."""
    return {
        "id": sid,
        "src_ip": None,
        "start": None,
        "end": None,
        "client": None, # the SSH software the bot used
        "logins": [], # every username/password it tried
        "logged_in": False, # did any login work
        "commands": [], # what it typed once inside
        "files": [], # anything it downloaded or uploaded
    }


def build_sessions(events):
    """Group events by session id and return a list of session records, oldest first."""
    sessions = {}

    for e in events:
        sid = e.get("session")
        if not sid:
            continue
        s = sessions.setdefault(sid, new_session(sid))
        kind = e.get("eventid", "")
        ts = e.get("timestamp")

        # timestamps are ISO strings, so comparing them as text still sorts by time
        if ts:
            if s["start"] is None or ts < s["start"]:
                s["start"] = ts
            if s["end"] is None or ts > s["end"]:
                s["end"] = ts
        if e.get("src_ip"):
            s["src_ip"] = e["src_ip"]

        if kind == "cowrie.client.version":
            s["client"] = e.get("version")

        elif kind in ("cowrie.login.success", "cowrie.login.failed"):
            ok = kind.endswith("success")
            s["logins"].append({"username": e.get("username"), "password": e.get("password"), "success": ok})
            if ok:
                s["logged_in"] = True

        elif kind == "cowrie.command.input":
            s["commands"].append(e.get("input", ""))

        elif kind in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            # download = pulled from a URL or written with a command, upload = pushed in over SCP
            s["files"].append({
                "sha256": e.get("shasum"),
                "how": "upload" if kind.endswith("upload") else "download",
                "source": e.get("url") or e.get("filename"),
            })

    return sorted(sessions.values(), key=lambda s: s["start"] or "")


def summarize(sessions):
    """Quick numbers for printing, the same ones the website will show later."""
    # some bots try a key or an empty login with no password, skip those here
    passwords = Counter(l["password"] for s in sessions for l in s["logins"] if l["password"] is not None)
    return {
        "sessions": len(sessions),
        "attackers": len({s["src_ip"] for s in sessions if s["src_ip"]}),
        "logged_in": sum(1 for s in sessions if s["logged_in"]),
        "commands": sum(len(s["commands"]) for s in sessions),
        "files": len({f["sha256"] for s in sessions for f in s["files"] if f["sha256"]}),
        "top_passwords": passwords.most_common(5),
    }


if __name__ == "__main__":
    # usage: python -m collector.parse path/to/cowrie.json
    path = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/sample-cowrie.json"
    stats = summarize(build_sessions(read_events(path)))
    for k, v in stats.items():
        print(f"{k:>14}: {v}")