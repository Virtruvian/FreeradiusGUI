#!/bin/sh
set -eu
umask 077
conf=/etc/freeradius/3.0/clients.conf
if [ ! -f "$conf" ]; then echo 'FreeRADIUS config directory not found' >&2; exit 1; fi
cat > "$conf"
chown root:freerad "$conf"
chmod 0640 "$conf"
if freeradius -XC >/tmp/validation.log 2>&1; then
  echo 'FreeRADIUS candidate syntax: OK (packaged baseline + generated clients.conf)'
else
  echo 'FreeRADIUS candidate syntax: FAILED (debug output suppressed to protect secrets)' >&2
  exit 1
fi
