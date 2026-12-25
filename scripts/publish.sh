#!/bin/bash
# Runs every 5 minutes from cron on the VM.
# Builds the website's data (masked + scrubbed by collector/export.py)
# and pushes it to the "data" branch on GitHub.
# That branch only ever keeps one commit, so the repo doesn't fill up with history.

set -euo pipefail

REPO="$HOME/honeypot-live"
OUT="$HOME/site-out"

# if the last run is still going, skip this one instead of piling up
exec 9>/tmp/publish.lock
flock -n 9 || exit 0

# private settings that only live on the VM (abuse.ch key, my own IPs), never in git
set -a
source "$HOME/.honeypot.env"
set +a

export GEO_DB="$REPO/data/GeoLite2-City.mmdb"
export DOWNLOADS="$REPO/honeypot/var/lib/cowrie/downloads"
export MB_CACHE="$REPO/data/mb-cache.json"

cd "$REPO"

# sudo because cowrie saves some downloads as owner-only files
sudo --preserve-env=ABUSE_KEY,MY_IPS,GEO_DB,DOWNLOADS,MB_CACHE \
    .venv/bin/python -m collector.export honeypot/var/log/cowrie "$OUT"

cd "$OUT"
git add attacks.json stats.json dex.json

# replace the one commit instead of stacking a new one every 5 minutes
if git rev-parse -q --verify HEAD >/dev/null; then
    git commit -q --amend --reset-author -m "live data"
else
    git commit -q -m "live data"
fi
git push -q -f origin data