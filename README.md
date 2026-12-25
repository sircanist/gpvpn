# gpvpn

Connect to a GlobalProtect VPN from a browser bookmark: SAML login happens in
your normal browser (Flatpak Firefox included), then plain `openconnect` runs
the tunnel. Needs only Python 3 and openconnect.

**Status:** tested with openconnect 9.12 against a mock server, up to and
including the host report. The tunnel itself and AlmaLinux are untested.

## Install

On AlmaLinux 10, openconnect comes from EPEL:

    sudo dnf install epel-release
    sudo dnf install openconnect

Then, from this repo:

    install -Dm 755 gpvpn.py ~/.local/bin/gpvpn.py
    ~/.local/bin/gpvpn.py install vpn.example.com 6.2.9
    ~/.local/bin/gpvpn.py connect vpn.example.com

`6.2.9` is the client version to report. Once connecting works, bookmark
`myvpn://connect`. If login works but openconnect rejects it, run the install
step with `GPVPN_PORTAL=1` in front.

## Host (HIP) report

The client identifies itself as GlobalProtect; get your VPN admin's approval.
Everything reported about the computer is measured. See exactly what is sent:

    ~/.local/bin/gpvpn.py hip

- Only ClamAV is detected as antivirus.
- Missing patches are not reported.
- openconnect 9.12 always sends app version `5.1.5-8` when connecting. The
  chosen version appears only in the host report.

## Optional: no sudo password

`gpvpn-root` is a root-owned helper that fixes the server and account, so sudo
can allow it without allowing openconnect in general:

    sudo install -o root -g root -m 755 gpvpn-root /usr/local/sbin/gpvpn-root
    sudo install -o root -g root -m 644 gpvpn.conf.example /etc/gpvpn.conf
    sudoedit /etc/gpvpn.conf
    sudo visudo -f /etc/sudoers.d/gpvpn

with this line:

    youruser ALL=(root) NOPASSWD: /usr/local/sbin/gpvpn-root

`gpvpn.py` uses the helper whenever it is installed. The server and mode in
`/etc/gpvpn.conf` must match the ones given to `gpvpn.py install`.
Any program running as you can then start this VPN, but only with a valid
login cookie for it.

## Notes

- While waiting for a login, a website could send a forged login link. Leave
  the browser's "always allow" box unticked and check the `Logged in as` name.
- Never share `globalprotectcallback:` links: they contain a login cookie.

## Tests

    python3 -m unittest discover tests

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
