# gpvpn

Connect to a GlobalProtect VPN from a browser bookmark: SAML login happens in
your normal browser (Flatpak Firefox included), then plain `openconnect` runs
the tunnel. Needs only Python 3.9 or newer and openconnect.

**Status:** tested with openconnect 9.12 against a mock server, up to and
including the host report. The tunnel itself and AlmaLinux are untested.

## Install

**For one user.** openconnect comes from EPEL on AlmaLinux 10
(`sudo dnf install epel-release`, then `sudo dnf install openconnect`). Then:

    install -Dm 755 gpvpn.py ~/.local/bin/gpvpn
    ~/.local/bin/gpvpn setup

**For all users, in /usr/local.** For example on openSUSE Leap 16:

    sudo zypper install openconnect desktop-file-utils
    sudo env PREFIX=/usr/local ./install-system.sh

Each user then runs `gpvpn setup` once. Run the script again to update. Leap 15
is too old: its `/usr/bin/python3` is Python 3.6.

**In a system image.** Install openconnect, then run `install-system.sh`
as root during the build; it installs into `/usr`. Each user then runs
`gpvpn setup` once. Don't use `/usr/local` here: on image-based systems it is
often a link into `/var`, which image updates don't touch.

## Use

Several VPNs can be saved, for example one for split and one for full tunnel:

    gpvpn add split split.example.com
    gpvpn add full full.example.com
    gpvpn connect full

Each has its own bookmark: `myvpn://split` and `myvpn://full`.
`myvpn://connect`, or `gpvpn connect` without a name, uses the first one.
`gpvpn list` shows them. Whether a tunnel is split or full is decided by the
VPN server, not by the name. Only one can be connected at a time.

Settings are in `~/.config/gpvpn.json`. If login works but openconnect rejects
it, add the VPN again with `portal` at the end.

## Host (HIP) report

The client identifies itself as GlobalProtect; get your VPN admin's approval.
Everything reported about the computer is measured. See exactly what is sent:

    gpvpn hip

- Cortex XDR and ClamAV are detected; other security software is not.
  For Cortex XDR, "real-time protection" means its main process is running:
  its own status command needs root. The product and vendor names are not
  confirmed against an official client's report yet.
- Missing patches are not reported.
- Patch management is detected for dnf and zypper. It is reported as enabled
  only while automatic updates are on: `dnf-automatic.timer` for dnf,
  `os-update.timer` (package `os-update`) for zypper. The product and vendor
  names for zypper are from OPSWAT's list, which GlobalProtect uses, but not
  confirmed against an official client's report yet.
- The client version is in the host report only. openconnect 9.12 always sends
  user agent `PAN GlobalProtect`, app version `5.1.5-8` and OS version
  `linux-64`, and ignores its own `--useragent` option for GlobalProtect.

## Overriding the HIP report

To iterate on what the VPN's HIP check accepts, put overrides in a root-owned
`/etc/gpvpn-hip.conf` (see `gpvpn-hip.conf.example`). Any field set there
replaces the measured one; everything else stays measured. Anti-malware entries take the form `NAME | VENDOR | VERSION | RUNNING | DEFVER
| ENGVER` (the last two optional) and are emitted with the same attribute shape
GlobalProtect-openconnect uses, so you can reproduce its products and values
(SentinelOne, Microsoft Defender ATP, ClamAV, Bitdefender). It applies to both
`gpvpn hip` and `gpvpn connect`, and whenever any override is active gpvpn
prints a line to the terminal naming how many fields were overridden, so an
override file is never in effect unnoticed. Only root can edit the file.

## Reproducing GlobalProtect-openconnect's report

The following `/etc/gpvpn-hip.conf` makes the posture-relevant values match
[GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect)'s
Linux report. Fill in your own anti-malware versions, and keep only the products
you want reported:

```ini
client-version = 6.3.3-619
os = Linux Ubuntu 24.04.3 LTS
disk-encryption = encrypted
cryptsetup-version = 2.3.3
patch-management = yes
dnf-version = 4.2.23

firewall = IPTables | IPTables | 1.8.4 | no
firewall = nftables | The Netfilter Project | 0.9.3 | n/a

anti-malware = Sentinel Agent | SentinelOne | VERSION | yes
anti-malware = Microsoft Defender ATP | Microsoft Corporation | VERSION | yes | DEFVER | ENGVER
anti-malware = ClamAV | Cisco Systems, Inc. | VERSION | no | DEFVER
anti-malware = Bitdefender Endpoint Security Tools | Bitdefender | VERSION | yes | DEFVER | ENGVER
```

The anti-malware entries come out byte-for-byte like that project's (same
attributes, `prodType="3"`, `osType="1"`, today's date; SentinelOne without
`defver`). The only remaining difference: gpvpn's disk-encryption covers `/` and `/home`,
whereas that project reports `/` only. Everything else — host info, anti-malware,
firewall, patch-management, the cryptsetup and dnf version strings, and the empty
disk-backup and data-loss-prevention lists — matches.

## Optional: no sudo password

`gpvpn-root` is a root-owned helper that fixes the servers and account, so sudo
can allow it without allowing openconnect in general. `install-system.sh` puts
it in `/usr/libexec`, or in `/usr/local/sbin` with `PREFIX=/usr/local`; otherwise:

    sudo install -o root -g root -m 755 gpvpn-root /usr/local/sbin/gpvpn-root

Then create its settings and the sudo rule:

    sudo install -o root -g root -m 644 gpvpn.conf.example /etc/gpvpn.conf
    sudoedit /etc/gpvpn.conf
    sudo visudo -f /etc/sudoers.d/gpvpn

with this line (use the path where the helper is):

    youruser ALL=(root) NOPASSWD: /usr/libexec/gpvpn-root

`gpvpn` uses the helper once `/etc/gpvpn.conf` exists. `HOSTS` there
must list every VPN address you use. Any program running as you can then
start this VPN, but only with a valid login cookie for it.

## Notes

- While waiting for a login, a website could send a forged login link. Leave
  the browser's "always allow" box unticked and check the `Logged in as` name.
- Never share `globalprotectcallback:` links: they contain a login cookie.

## Tests

    python3 -m unittest discover tests

## License

LGPL-3.0-or-later. See [LICENSE](LICENSE) and [COPYING](COPYING).
