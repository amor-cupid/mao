#!/bin/sh
# sh pack.sh MaoVPN.app maovpn-unsigned.ipa
#
# Packs the unsigned build for TrollStore: entitlements are put into the
# binaries with ldid (a build with signing off carries none), including
# application-identifier and team-identifier, without which the system
# runs the tunnel but lets the app ask it nothing.
# Adapted from yamabiko mobile/vpn/pack.sh (PolyForm Noncommercial).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/Payload"
cp -R "$1" "$work/Payload/"
app=$work/Payload/$(basename "$1")
team=TROLLTROLL

entitle() {
  id=$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$2/Info.plist")
  bin=$2/$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "$2/Info.plist")
  cp "$1" "$work/entitlements"
  /usr/libexec/PlistBuddy -c "Add :application-identifier string $team.$id" \
    -c "Add :com.apple.developer.team-identifier string $team" "$work/entitlements"
  ldid "-S$work/entitlements" "$bin"
  for has in "<string>$team.$id</string>" "<string>$team</string>" packet-tunnel-provider; do
    ldid -e "$bin" | grep -qF "$has" || { echo "$bin does not carry $has" >&2; exit 1; }
  done
}
entitle "$here/App/App.entitlements" "$app"
entitle "$here/Tunnel/Tunnel.entitlements" "$app/PlugIns/MaoVPNTunnel.appex"

rm -f "$2"
out=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
(cd "$work" && zip -qr "$out" Payload)
ls -la "$out"
# CI retrigger: macos job was cancelled while queued.
# CI retrigger 2: billing checked, no limit; retry macos-15 pool.
