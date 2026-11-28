#!/bin/sh
# Publish only a fixed status and timestamp, never credentials or RADIUS logs.
set -eu
test "$#" -eq 1 || exit 2
case "$1" in
    starting|healthy|unhealthy) ;;
    *) exit 2 ;;
esac
dir=/run/freeradiusui-status
install -d -m 0755 "$dir"
tmp=$(mktemp "$dir/.status.XXXXXX")
trap 'rm -f "$tmp"' EXIT
printf '{"status":"%s","checked_at":%s}\n' "$1" "$(date +%s)" > "$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$dir/status.json"
