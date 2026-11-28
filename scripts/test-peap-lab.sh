#!/bin/bash
# Host administrator only; use the existing synthetic server profile.
set -euo pipefail
test "$#" -eq 3 || test "$#" -eq 4 || { echo "Usage: bash $0 FIXTURE_DIR PROFILE SERVER_DNS [system|legacy]" >&2; exit 2; }
mode="${4:-system}"
case "$mode" in system|legacy) ;; *) echo "Invalid crypto mode" >&2; exit 2;; esac
lab=$(realpath "$1")
test -d "$lab" && test -f "$lab/server-root.crt"
cd "$(dirname "$0")/.."
sudo -v
sudo timeout 15s docker compose exec -T --interactive=false ui python3 -c '
import json,sys
from main import db
from eap_profiles import validation_material
with db() as c:
    c.execute("BEGIN")
    row=c.execute("SELECT id FROM eap_profiles WHERE name=?",(sys.argv[1],)).fetchone()
    if row is None: raise SystemExit("Synthetic profile missing")
    print(json.dumps(validation_material(c,row["id"])))
' "$2" </dev/null | sudo docker run --rm -i \
  --network none --security-opt no-new-privileges \
  --tmpfs /run/freeradiusui-eap-check:rw,noexec,nosuid,nodev,size=32m,mode=0755 \
  --mount "type=bind,source=$lab/server-root.crt,target=/lab-fixtures/server-root.crt,readonly" \
  --entrypoint /usr/bin/timeout freeradiusui-validator:latest \
  120s python3 /usr/local/bin/peap-lab.py "$3" "$mode"
echo "PEAP lab pipeline: PASS"
