#!/bin/sh
# A validly authenticated probe from the loopback client must receive a denial.
set -eu
secret=$(cat /run/freeradiusui/health-secret)
test -n "$secret"
result=$(printf '%s\n' 'User-Name = "freeradiusui-health-probe"' 'User-Password = "SyntheticProbeOnly"' 'Message-Authenticator = 0x00' |
    radclient -x -r 1 -t 3 127.0.0.1:1812 auth "$secret" 2>&1 || true)
unset secret
if printf '%s\n' "$result" | grep -Fq 'Received Access-Reject'; then
    /usr/local/bin/radius-status healthy
    echo 'RADIUS health probe: Access-Reject OK'
else
    /usr/local/bin/radius-status unhealthy
    echo 'RADIUS health probe failed (details suppressed)' >&2
    exit 1
fi
