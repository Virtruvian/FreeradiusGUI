#!/bin/sh
# Isolated deny-by-default runtime; no UI draft is activated here.
set -eu
umask 077
/usr/local/bin/radius-status starting
cd /etc/freeradius/3.0
install -d -m 0700 /run/freeradiusui
secret=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
test "$(printf '%s' "$secret" | wc -c)" -eq 64
printf '%s\n' "$secret" > /run/freeradiusui/health-secret
cat > clients.conf <<EOF
client local_health {
    ipaddr = 127.0.0.1
    secret = $secret
    require_message_authenticator = yes
    limit_proxy_state = yes
}
EOF
printf '%s\n' '# Empty local users: no UI draft activated.' > mods-config/files/authorize
chown root:freerad clients.conf mods-config/files/authorize
chmod 0640 clients.conf mods-config/files/authorize
unset secret
if ! freeradius -XC >/tmp/radius-start-check.log 2>&1; then
    /usr/local/bin/radius-status unhealthy
    echo 'Isolated runtime configuration validation FAILED (logs suppressed)' >&2
    exit 1
fi
rm -f /tmp/radius-start-check.log
echo 'Isolated runtime configuration valid; no UI draft active; starting FreeRADIUS'
exec freeradius -f
