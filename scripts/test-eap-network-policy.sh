#!/bin/bash
# Test only the chosen synthetic profile. Never print the material pipeline.
set -euo pipefail
test "$#" -eq 4 || { echo "Usage: bash $0 FIXTURE_DIR PROFILE SERVER_DNS EXPECTED_VLAN_OR_deny" >&2; exit 2; }
lab=$(realpath "$1")
test -d "$lab" && test -f "$lab/allowed.crt"
sudo -v
sudo timeout 15s docker compose exec -T --interactive=false ui python3 -c '
import json,sys
from main import db
from eap_profiles import validation_material
with db() as c:
    c.execute("BEGIN")
    row=c.execute("SELECT id FROM eap_profiles WHERE name=?",(sys.argv[1],)).fetchone()
    if row is None: raise SystemExit("Test profile missing")
    material=validation_material(c,row["id"])
    rules=[]
    for r in c.execute("SELECT priority,identity,action,enabled,vlan_id FROM network_policies WHERE profile_id=? ORDER BY priority",(row["id"],)):
        rule=dict(r)
        rule["enabled"]=bool(rule["enabled"])
        rules.append(rule)
    print(json.dumps({"material":material,"rules":rules}))
' "$2" </dev/null | sudo docker run --rm -i \
  --network none --security-opt no-new-privileges \
  --tmpfs /run/freeradiusui-eap-check:rw,noexec,nosuid,nodev,size=32m,mode=0755 \
  --mount "type=bind,source=$lab,target=/lab-fixtures,readonly" \
  --entrypoint /usr/bin/timeout freeradiusui-validator:latest \
  120s python3 /usr/local/bin/eap-lab.py "$3" "$4"
echo "EAP policy pipeline: PASS"
