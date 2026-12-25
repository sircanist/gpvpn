#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# Install into /usr and /etc, for image builds. Run as root.
# Set DESTDIR to install into another root.
set -euo pipefail
cd "$(dirname "$0")"
D="${DESTDIR:-}"
install -Dm 755 gpvpn.py "$D/usr/bin/gpvpn"
install -Dm 755 gpvpn-root "$D/usr/libexec/gpvpn-root"
install -Dm 644 -t "$D/usr/share/applications" data/open-vpn.desktop data/gpvpn-callback.desktop
install -Dm 644 -t "$D/etc/xdg/autostart" data/gpvpn-first-login.desktop
install -Dm 644 -t "$D/usr/share/doc/gpvpn" README.md gpvpn.conf.example
install -Dm 644 -t "$D/usr/share/licenses/gpvpn" LICENSE COPYING
[ -n "$D" ] || update-desktop-database /usr/share/applications
