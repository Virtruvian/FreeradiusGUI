#!/bin/bash
# Host administrator only. No raw fixture, shared secret or packet output.
set -euo pipefail
test "$#" -eq 3 || { echo "Usage: bash $0 FIXTURE_DIR SERVER_DNS EXPECTED_VLAN_OR_deny" >&2; exit 2; }
cd "$(dirname "$0")/.."
lab=$(realpath "$1")
test -d "$lab"
sudo -v
status() {
    sudo timeout 8s docker compose --profile runtime exec -T --interactive=false --user 10001 radius python3 -c '
import json,socket
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.settimeout(4)
    s.connect("/run/freeradiusui-activation/activate.sock")
    s.sendall(b"{\"action\":\"status\"}\n")
    with s.makefile("rb") as f: r=json.loads(f.readline(2049))
if r.get("status")!="ready" or not r.get("supports_eap") or not r.get("active_version"): raise SystemExit("Runtime not ready")
print(r["active_version"],r["digest"])
' </dev/null
}
before=$(status)
echo "Active configuration: v${before%% *}"
python_source=$(cat scripts/test-active-eap.py)
sudo timeout 10s docker compose --profile runtime exec -T --interactive=false radius python3 -c "$python_source" --self-test </dev/null
tar -C "$lab" -cf - server-root.crt allowed.crt allowed.key denied.crt denied.key untrusted.crt untrusted.key |
    sudo timeout 100s docker compose --profile runtime exec -T radius python3 -c "$python_source" "$2" "$3"
after=$(status)
test "$before" = "$after" || { echo "Active configuration changed during test" >&2; exit 1; }
echo "Active configuration unchanged: v${after%% *}"
