#!/bin/sh
set -eu
umask 077
cd /etc/freeradius/3.0
cat > mods-config/files/authorize
cat > clients.conf <<'EOF'
client localtest {
    ipaddr = 127.0.0.1
    secret = TemporaryLabSecret2026
    require_message_authenticator = yes
}
EOF
chown root:freerad clients.conf mods-config/files/authorize
chmod 0640 clients.conf mods-config/files/authorize
freeradius -XC >/tmp/check.log 2>&1 || { echo 'Candidate validation FAILED (logs suppressed)' >&2; exit 1; }
echo 'Candidate validation OK'
freeradius -f >/tmp/radius.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
sleep 3
kill -0 "$pid" || { echo 'RADIUS startup FAILED' >&2; exit 1; }
check() {
    printf 'User-Name = "%s"\nUser-Password = "%s"\nMessage-Authenticator = 0x00\n' "$1" "$2" |
        radclient -x -r 1 -t 3 127.0.0.1:1812 auth TemporaryLabSecret2026 >/tmp/result.log 2>&1 || true
    if grep -q "Received $3" /tmp/result.log; then
        echo "$4: $3 OK"
    else
        echo "$4: expected $3 FAILED (logs suppressed)" >&2
        exit 1
    fi
}
check testuser TemporaryLabPassword2026 Access-Accept 'Known password'
check testuser WrongPassword Access-Reject 'Wrong password'
check unknown-ui-lab-user TemporaryLabPassword2026 Access-Reject 'Unknown user'
echo 'Local PAP export test PASSED'
