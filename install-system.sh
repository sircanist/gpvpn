#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# Install for all users. Run as root.
# PREFIX is /usr (default, for image builds) or /usr/local (for a normal system).
# Set DESTDIR to install into another root.
set -euo pipefail
cd "$(dirname "$0")"
D="${DESTDIR:-}"
P="${PREFIX:-/usr}"
case "$P" in  # gpvpn looks for the root helper in these two places only
  /usr) HELPER=/usr/libexec/gpvpn-root ;;
  /usr/local) HELPER=/usr/local/sbin/gpvpn-root ;;
  *) echo "PREFIX must be /usr or /usr/local" >&2; exit 1 ;;
esac
if [ -z "$D" ]; then
  /usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' ||
    { echo "gpvpn needs /usr/bin/python3 to be Python 3.9 or newer" >&2; exit 1; }
  command -v update-desktop-database >/dev/null ||
    { echo "Install desktop-file-utils first" >&2; exit 1; }
fi

# The files name /usr/bin/gpvpn; point them at the prefix
put() { sed "s|/usr/bin/gpvpn|$P/bin/gpvpn|g" "$2" | install -Dm "$1" /dev/stdin "$D$3"; }

install -Dm 755 gpvpn.py "$D$P/bin/gpvpn"
put 755 gpvpn-root "$HELPER"
for f in open-vpn gpvpn-callback; do
  put 644 "data/$f.desktop" "$P/share/applications/$f.desktop"
done
put 644 gpvpn.conf.example "$P/share/doc/gpvpn/gpvpn.conf.example"
install -Dm 644 -t "$D$P/share/doc/gpvpn" README.md gpvpn-hip.conf.example
install -Dm 644 -t "$D$P/share/licenses/gpvpn" LICENSE COPYING
[ -n "$D" ] || update-desktop-database "$P/share/applications"
