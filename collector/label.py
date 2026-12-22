# Labels each session with what kind of attack it was, plus the MITRE ATT&CK
# techniques it used.
# ATT&CK is the shared list of attacker techniques that
# security teams use, so "T1110" means the same thing to every SOC.

import re

# what each technique id means, so the website can show a name instead of a code
TECHNIQUES = {
    "T1110": "Brute Force",
    "T1078": "Valid Accounts",
    "T1059.004": "Unix Shell",
    "T1082": "System Information Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1098.004": "SSH Authorized Keys",
    "T1496": "Resource Hijacking",
    "T1497": "Virtualization/Sandbox Evasion",
}

# patterns are checked against every command the attacker typed
RECON = re.compile(r"\b(uname|lscpu|lspci|nproc|hostname|whoami|id|free|df)\b|/proc/(cpuinfo|meminfo|version)")
DOWNLOAD = re.compile(r"\b(wget|curl|tftp|ftpget|scp)\b")
SSH_KEYS = re.compile(r"authorized_keys")
MINER = re.compile(r"xmrig|minerd|cpuminer|stratum\+tcp|monero|nicehash", re.I)
# shell edge cases bots use to spot fake shells like Cowrie (maths, subshells, odd quoting)
HONEYPOT_CHECK = re.compile(r"\$\(\(\d+\s*[+*-]\s*\d+\)\)|v=outer|/proc/self/stat|_filter_")


def label(session):
    """Return (attack_type, [technique ids]) for one session from parse.build_sessions."""
    cmds = " ; ".join(session["commands"])
    t = set()

    if session["logins"]:
        t.add("T1110")
    if session["logged_in"]:
        t.add("T1078")
    if session["commands"]:
        t.add("T1059.004")
    if RECON.search(cmds):
        t.add("T1082")
    if DOWNLOAD.search(cmds) or session["files"]:
        t.add("T1105")
    if SSH_KEYS.search(cmds):
        t.add("T1098.004")
    if MINER.search(cmds):
        t.add("T1496")
    if HONEYPOT_CHECK.search(cmds):
        t.add("T1497")

    # one main label per session, most serious first
    if "T1496" in t:
        kind = "miner"
    elif "T1105" in t or "T1098.004" in t:
        kind = "malware_drop"
    elif "T1497" in t:
        kind = "honeypot_check"
    elif session["commands"]:
        kind = "recon"
    elif session["logins"]:
        kind = "brute_force"
    else:
        kind = "scan"

    return kind, sorted(t)


if __name__ == "__main__":
    # usage: python -m collector.label path/to/cowrie.json
    import sys
    from collections import Counter

    from collector.parse import build_sessions, read_events

    path = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/sample-cowrie.json"
    kinds = Counter(label(s)[0] for s in build_sessions(read_events(path)))
    for kind, n in kinds.most_common():
        print(f"{kind:>15}: {n}")