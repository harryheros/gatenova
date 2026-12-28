#!/bin/sh
# Exercise the actual namespace stub without root or a systemd manager.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
awk '/^cat > .*bin\/systemctl"/ {copy=1; next} copy && /^EOF$/ {exit} copy' \
    "$(dirname "$0")/netns-e2e.sh" > "$dir/systemctl"
chmod +x "$dir/systemctl"
unit=gatenova-ppp@wan1.service
state() { "$dir/systemctl" show --property=ActiveState --value "$unit"; }
"$dir/systemctl" restart "$unit"
[ "$(state)" = active ]
"$dir/systemctl" stop "$unit"
[ "$(state)" = inactive ]
"$dir/systemctl" start gatenova-ha.service
[ "$(state)" = inactive ]
