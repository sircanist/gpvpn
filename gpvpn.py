#!/usr/bin/python3 -I
# SPDX-License-Identifier: LGPL-3.0-or-later
"""GlobalProtect SAML login in your normal browser, then plain openconnect.

  gpvpn setup                      add VPNs step by step
  gpvpn add NAME HOST [portal]     add or change one, such as: add split vpn1.example.com
  gpvpn remove NAME
  gpvpn list
  gpvpn connect [NAME]             log in and connect; the first VPN if left out
  gpvpn hip                        show the host report that would be sent

Needs only Python 3.9+ and openconnect. Bookmark links are myvpn://NAME.

The client identifies itself as GlobalProtect, with the version set in setup. Everything the
host report says about this computer is measured, never assumed.
"""
import base64, http.server, json, os, pwd, re, secrets, shutil, socket, struct, subprocess
import sys, threading, time, uuid
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

SCHEME = "globalprotectcallback:"
RUNTIME = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
SOCK = os.path.join(RUNTIME, "gpvpn.sock")
# Optional root helper, used once /etc/gpvpn.conf exists (see README)
WRAPPERS = ("/usr/local/sbin/gpvpn-root", "/usr/libexec/gpvpn-root")
WRAPPER_CONF = "/etc/gpvpn.conf"
# Optional root-owned file of HIP report overrides (see README)
HIP_CONF = "/etc/gpvpn-hip.conf"
ME = Path(__file__).resolve()


def installed_for_all(me, local=Path("/usr/local")):
    """Installed by install-system.sh: owned by root, launchers already in place.

    /usr/local can be a link into /var (image-based systems), so compare real paths.
    A copy put there by hand has no launchers and is set up per user."""
    if me == (local / "bin/gpvpn").resolve():
        return (local / "share/applications/open-vpn.desktop").exists()
    return me.is_relative_to("/usr") and not me.is_relative_to("/usr/local")


SYSTEM = installed_for_all(ME)
HOST_RE = r"[A-Za-z0-9][A-Za-z0-9.-]*(:\d+)?"
NAME_RE = r"[a-z0-9][a-z0-9-]{0,30}"
VERSION_RE = r"[0-9][0-9.-]*"
CONFIG = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".config/gpvpn.json"
DEFAULT_VERSION = "6.3.3-619"


def b64(text):
    text = urllib.parse.unquote(text).strip()
    return base64.b64decode(text + "=" * (-len(text) % 4)).decode()


def os_name():
    for line in Path("/etc/os-release").read_text().splitlines():
        if line.startswith("PRETTY_NAME="):
            return "Linux " + line.partition("=")[2].strip("\"'")
    return "Linux"


def prelogin(host, portal):
    path = "global-protect" if portal else "ssl-vpn"
    data = urllib.parse.urlencode({
        "tmp": "tmp", "clientVer": "4100", "clientos": "Linux",
        "default-browser": "1", "cas-support": "yes"}).encode()
    req = urllib.request.Request(f"https://{host}/{path}/prelogin.esp", data,
                                 {"User-Agent": "PAN GlobalProtect"})
    for attempt in range(1, 6):  # the network may still be coming up
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                x = ET.fromstring(r.read())
            break
        except urllib.error.HTTPError as e:
            sys.exit(f"The VPN refused the login request: {e}")
        except OSError as e:
            if attempt == 5:
                sys.exit(f"Can't reach the VPN: {e}")
            print(f"Can't reach the VPN yet ({e}); retrying...")
            time.sleep(attempt * 2)
    if not x.findtext("saml-request"):
        sys.exit("No SAML login offered: " + (x.findtext("msg") or "no reason given"))
    if (x.findtext("saml-default-browser") or "").lower() != "yes":
        print("Note: the VPN doesn't advertise external-browser login; "
              "it may never call back.")
    return x.findtext("saml-auth-method"), b64(x.findtext("saml-request"))


def open_login(method, request):
    """Open the browser. Returns the local web server, if one was needed."""
    url, srv = request, None
    if method == "POST":  # the request is an HTML form: serve it locally
        path = "/" + secrets.token_urlsafe(32)  # other programs can't guess it

        class Page(http.server.BaseHTTPRequestHandler):
            timeout = 5

            def do_GET(self):
                if (self.path != path or self.headers.get("Host")
                        != f"127.0.0.1:{self.server.server_port}"):
                    return self.send_error(404)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(request.encode())

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), Page)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_port}{path}"
    elif not url.startswith("https://"):
        sys.exit("Unexpected login address from the VPN")
    subprocess.run(["xdg-open", url], check=True)
    return srv


def parse(callback):
    user, kind, cookie = extract(callback)
    if not all(v and v.isprintable() for v in (user, cookie)):
        raise ValueError("unexpected characters in the login result")
    return user, kind, cookie


def extract(callback):
    if not callback.startswith(SCHEME):
        raise ValueError("not a login link")
    body = callback[len(SCHEME):].lstrip("/")
    if body.startswith("cas-as="):
        q = urllib.parse.parse_qs(body)
        return q["un"][0], "token", q["token"][0]
    html = b64(body)
    def tag(name):
        m = re.search(f"<{name}>(.*?)</{name}>", html, re.S)
        return m and m.group(1).strip()
    user = tag("saml-username")
    for kind in ("prelogin-cookie", "portal-userauthcookie"):
        if user and tag(kind) and tag(kind) != "empty":
            return user, kind, tag(kind)
    raise ValueError("no usable cookie")


def receive(s, deadline):
    """Wait for a valid login link from a process of the same user."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            sys.exit("Timed out waiting for the browser")
        s.settimeout(left)
        try:
            conn, _ = s.accept()
        except socket.timeout:
            continue
        with conn:
            uid = struct.unpack("3i", conn.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
            if uid != os.getuid():
                continue
            try:
                data, end = b"", time.monotonic() + 5
                while len(data) <= 65536:
                    conn.settimeout(max(0.01, end - time.monotonic()))
                    chunk = conn.recv(8192)
                    if not chunk:
                        return parse(data.decode())
                    data += chunk
                print("Ignored an oversized login link")
            except (ValueError, KeyError, OSError):
                print("Ignored an invalid login link; still waiting...")


def connect(name):
    vpn = VPNS[name]
    host, portal = vpn["host"], vpn.get("portal", False)
    if out("pgrep", "-x", "openconnect"):
        sys.exit("A VPN is already connected. Press Ctrl+C in its window first.")
    print(f"Connecting to {name} ({host})")
    if not shutil.which("openconnect", path=os.environ["PATH"] + ":/usr/sbin"):
        sys.exit("openconnect is not installed")
    if not os.access(__file__, os.X_OK):
        sys.exit(f"{ME} must be executable: run setup first")
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    web = None
    with socket.socket(socket.AF_UNIX) as s:
        old = os.umask(0o177)  # socket readable and writable by you only
        s.bind(SOCK)
        os.umask(old)
        s.listen(1)
        try:
            web = open_login(*prelogin(host, portal))
            print("Waiting for you to log in in the browser (5 minutes)...")
            user, kind, cookie = receive(s, time.monotonic() + 300)
        finally:  # both listeners are gone before the VPN starts
            os.unlink(SOCK)
            if web:
                web.shutdown()
                web.server_close()
    print(f"Logged in as {user}. Starting openconnect; Ctrl+C disconnects.")
    mode = "portal" if portal else "gateway"
    cmd = ["sudo", "openconnect", "--protocol=gp", f"--user={user}",
           f"--usergroup={mode}:{kind}",
           "--os=linux-64", f"--version-string={VERSION}",
           # host report: run as you, not as root
           f"--csd-user={pwd.getpwuid(os.getuid()).pw_name}",
           f"--csd-wrapper={ME}",
           "--passwd-on-stdin", host]
    if os.path.exists(WRAPPER_CONF):
        for wrapper in WRAPPERS:
            if os.access(wrapper, os.X_OK):
                cmd = ["sudo", wrapper, kind, host, mode]
                break
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, text=True)
    p.stdin.write(cookie + "\n")
    p.stdin.close()
    while True:
        try:
            return p.wait()
        except KeyboardInterrupt:  # openconnect gets it too; let it clean up
            pass


def out(*cmd):
    """Output of a command, or None if it is missing or fails."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                           env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout.strip() if p.returncode == 0 else None


def rpm(package):
    return out("rpm", "-q", "--qf", "%{VERSION}", package)


def active(unit):
    return "yes" if out("systemctl", "is-active", unit) == "active" else "no"


def encrypted(mount):
    """True only if every disk path under this mount goes through dm-crypt."""
    def crypt(node):
        kids = node.get("children") or []
        return node.get("type") == "crypt" or bool(kids) and all(map(crypt, kids))
    src = out("findmnt", "-nvo", "SOURCE", "--mountpoint", mount)
    if not src:
        return None  # not a separate mount
    tree = json.loads(out("lsblk", "-sJo", "NAME,TYPE", src) or "{}").get("blockdevices")
    return bool(tree) and all(map(crypt, tree))


def interfaces():
    """Physical-looking interfaces with an address, the default route's first."""
    nics = [n for n in json.loads(out("ip", "-j", "addr") or "[]")
            if n.get("link_type") == "ether" and n.get("addr_info")]
    default = {r.get("dev") for r in json.loads(out("ip", "-j", "route", "show", "default") or "[]")}
    return sorted(nics, key=lambda n: n["ifname"] not in default)


def addresses(nic, family):
    return [a["local"] for a in nic["addr_info"] if a.get("family") == family and a.get("local")]


def computer_domain():
    realm = (out("realm", "list", "--name-only") or "").splitlines()
    return realm[0] if realm else out("dnsdomainname") or ""


def cortex_xdr():
    """(version, "yes" or "no" for running) of the Cortex XDR agent, or None.

    cytool needs root, so this looks at the agent's version file and at its main
    process, pmd, running as root."""
    base = Path("/opt/traps")
    try:
        if not base.is_dir():
            return None
        m = re.search(r"-(\d+(?:\.\d+)+)", (base / "version.txt").read_text())
        version = m[1] if m else ""
    except OSError:
        version = ""  # installed, but not readable for normal users
    running = "no"
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (proc.stat().st_uid == 0 and (proc / "cmdline").read_bytes()
                    .split(b"\0")[0] == b"/opt/traps/bin/pmd"):
                running = "yes"
                break
        except OSError:
            continue
    return version, running


def parse_hip_overrides(text):
    """Field overrides from the config text. 'anti-malware' may repeat and is
    stored as a list of [name, vendor, version, running]; the rest are strings."""
    ov = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key == "anti-malware":
            parts = [p.strip() for p in value.split("|")] + [""] * 6
            ov.setdefault("anti-malware", []).append(parts[:6])
        elif key == "firewall" and "|" in value:
            parts = [p.strip() for p in value.split("|")] + [""] * 4
            ov.setdefault("firewall-products", []).append(parts[:4])
        elif key:
            ov[key] = value
    return ov


def hip_overrides():
    """Read HIP_CONF if present. It must be owned by root and writable only by
    root, so that only an administrator can change what the report says."""
    try:
        st = os.stat(HIP_CONF)
    except FileNotFoundError:
        return {}
    if st.st_uid != 0 or st.st_mode & 0o022:
        print(f"Ignoring {HIP_CONF}: it must be owned by root and not writable "
              "by anyone else", file=sys.stderr)
        return {}
    return parse_hip_overrides(Path(HIP_CONF).read_text())


def hip_report(cookie="", ip="", ipv6="", md5=""):
    c = {k: v[0] for k, v in urllib.parse.parse_qs(cookie).items()}
    ov = hip_overrides()
    if ov:
        print(f"HIP: {len(ov)} field(s) overridden from {HIP_CONF}", file=sys.stderr)
    now = datetime.now()
    nics = interfaces()
    domain = ov.get("domain", computer_domain())
    if nics:  # the local address, as the official client reports
        ip = next(iter(addresses(nics[0], "inet")), "")
        ipv6 = next(iter(addresses(nics[0], "inet6")), "")
    host = ov.get("host-name") or c.get("computer") or socket.gethostname()
    host_id = ov.get("host-id") or str(uuid.UUID(Path("/etc/machine-id").read_text().strip()))
    version = ov.get("client-version", VERSION)
    osn = ov.get("os", os_name())

    def add(parent, tag, text=None, **attrs):
        e = ET.SubElement(parent, tag, attrs)
        e.text = text
        return e

    def product(lst, name, version, vendor, **attrs):
        info = add(add(lst, "entry"), "ProductInfo")
        add(info, "Prod", name=name, version=version, vendor=vendor, **attrs)
        return info

    root = ET.Element("hip-report", name="hip-report")
    for tag, text in (
            ("md5-sum", md5), ("user-name", c.get("user", "")),
            ("domain", domain), ("host-name", host),
            ("host-id", host_id), ("ip-address", ip), ("ipv6-address", ipv6),
            ("generate-time", now.strftime("%m/%d/%Y %H:%M:%S")),
            ("hip-report-version", "4")):
        add(root, tag, text)
    cats = add(root, "categories")

    info = add(cats, "entry", name="host-info")
    for tag, text in (
            ("client-version", version), ("os", osn), ("os-vendor", "Linux"),
            ("domain", domain), ("host-name", host), ("host-id", host_id)):
        add(info, tag, text)
    nets = add(info, "network-interface")
    for nic in nics:
        e = add(nets, "entry", name=nic["ifname"])
        add(e, "description", nic["ifname"])
        add(e, "mac-address", nic["address"])
        for tag, family in (("ip-address", "inet"), ("ipv6-address", "inet6")):
            box = add(e, tag)
            for address in addresses(nic, family):
                add(box, "entry", name=address)

    def category(name):
        return add(add(cats, "entry", name=name), "list")

    lst = category("anti-malware")
    today = {"datemon": f"{now:%m}", "dateday": f"{now:%d}", "dateyear": f"{now:%Y}"}

    def anti_malware(name, vendor, version, running="yes", defver="", engver="", dates=None):
        # Same attribute shape as GlobalProtect-openconnect's Linux entries.
        attrs = {"prodType": "3", "osType": "1", "engver": engver, **(dates or today)}
        if defver:
            attrs["defver"] = defver
        i = product(lst, name, version, vendor, **attrs)
        add(i, "real-time-protection", running or "yes")
        add(i, "last-full-scan-time", "n/a")

    if "anti-malware" in ov:
        for name, vendor, version, running, defver, engver in ov["anti-malware"]:
            anti_malware(name, vendor, version, running, defver, engver)
    else:
        xdr = cortex_xdr()
        if xdr:
            anti_malware("Cortex XDR", "Palo Alto Networks, Inc.", xdr[0], xdr[1])
        # "ClamAV 1.4.3/27850/Thu Dec 24 ...": program, definitions, their date
        clam = re.match(r"ClamAV ([^/\s]+)(?:/(\d+)/(.+))?", out("clamscan", "--version") or "")
        if clam:
            dates = None
            try:
                d = datetime.strptime(" ".join((clam[3] or "").split()), "%a %b %d %H:%M:%S %Y")
                dates = {"datemon": f"{d:%m}", "dateday": f"{d:%d}", "dateyear": f"{d:%Y}"}
            except ValueError:
                pass
            anti_malware("ClamAV", "Cisco Systems, Inc.", clam[1],
                         active("clamav-clamonacc.service"), defver=clam[2] or "", dates=dates)
    category("disk-backup")

    lst = category("disk-encryption")
    drives = [(m, encrypted(m)) for m in ("/", "/home")]
    i = product(lst, "cryptsetup",
                ov.get("cryptsetup-version") or rpm("cryptsetup") or rpm("cryptsetup-libs")
                or "n/a", "GitLab Inc.")
    box = add(i, "drives")
    if "disk-encryption" in ov:
        drives = [("/", ov["disk-encryption"]), ("/home", ov["disk-encryption"])]
    else:
        drives = [(m, "encrypted" if s else "unencrypted")
                  for m, s in drives if s is not None]
    for mount, state in drives:
        e = add(box, "entry")
        add(e, "drive-name", mount)
        add(e, "enc-state", state)

    lst = category("firewall")
    if ov.get("firewall-products"):
        for name, vendor, version, enabled in ov["firewall-products"]:
            add(product(lst, name, version, vendor), "is-enabled", enabled or "no")
    elif "firewall" in ov:
        add(product(lst, "firewalld", rpm("firewalld") or "n/a", "Red Hat, Inc."),
            "is-enabled", ov["firewall"])
    elif rpm("firewalld"):
        add(product(lst, "firewalld", rpm("firewalld"), "Red Hat, Inc."), "is-enabled",
            active("firewalld.service"))

    lst = category("patch-management")
    dnf_ver = ov.get("dnf-version") or rpm("dnf")
    zypper_ver = rpm("zypper")
    # "enabled" means that the distribution's own automatic update timer is on
    managers = [("Dandified Yum", "Red Hat, Inc.", dnf_ver, "dnf-automatic.timer"),
                ("Zypper", "SUSE LINUX GmbH", zypper_ver, "os-update.timer")]
    if "patch-management" in ov and (dnf_ver or not zypper_ver):
        managers = [("Dandified Yum", "Red Hat, Inc.", dnf_ver or "n/a", None)]
    for name, vendor, version, timer in managers:
        if version:
            add(product(lst, name, version, vendor), "is-enabled",
                ov["patch-management"] if "patch-management" in ov else active(timer))
    # missing-patches is left out: an empty one would claim there are none
    category("data-loss-prevention")
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")


def hip_wrapper(args):
    """Called by openconnect with --cookie, --client-ip, --md5 and so on."""
    o = dict(zip(args[::2], args[1::2]))
    if o.get("--client-os") != "Linux" or not o.get("--md5"):
        sys.exit("Unexpected host report request")
    print(hip_report(o.get("--cookie", ""), o.get("--client-ip", ""),
                     o.get("--client-ipv6", ""), o["--md5"]))


def load():
    """(Re)read the user's settings. VPNS keeps its order; the first is the default."""
    global VPNS, VERSION
    try:
        c = json.loads(CONFIG.read_text())
    except FileNotFoundError:
        c = {}
    VPNS = c.get("vpns", {})
    if "host" in c:  # format of the first version
        VPNS = {"vpn": {"host": c["host"], "portal": c.get("portal", False)}}
    VERSION = c.get("version", DEFAULT_VERSION)


def ask(question, pattern, default=""):
    while True:
        text = input(f"{question}{f' [{default}]' if default else ''}: ").strip() or default
        text = re.sub(r"^https?://|/.*$", "", text)
        if not text or re.fullmatch(pattern, text):
            return text
        print("That doesn't look right, please try again.")


def save():
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.write_text(json.dumps({"version": VERSION, "vpns": VPNS}, indent=2) + "\n")


def show():
    if not VPNS:
        print("No VPNs yet. Run: gpvpn setup")
    for i, (name, v) in enumerate(VPNS.items()):
        print(f"{name:12} {v['host']}{' (portal)' if v.get('portal') else ''}"
              f"   myvpn://{name}{'   default' if i == 0 else ''}")


def add(name, host, mode="gateway"):
    if name == "connect":
        sys.exit("'connect' is reserved, please use another name")
    VPNS[name] = {"host": host, "portal": mode == "portal"}
    save()
    register()
    show()


def remove(name):
    if not VPNS.pop(name, None):
        sys.exit(f"No VPN named {name}")
    save()
    show()


def setup():
    global VERSION
    if not sys.stdin.isatty():
        sys.exit("Not set up yet. Run: gpvpn setup")
    print("GlobalProtect VPN setup\n")
    if VPNS:
        show()
        print()
    start = len(VPNS)
    while True:
        host = ask("VPN address, such as vpn.example.com (empty to "
                   f"{'finish' if VPNS else 'cancel'})", HOST_RE)
        if not host:
            break
        name = ask("Short name for it, such as split or full", f"(?!connect$){NAME_RE}",
                   "" if VPNS else "vpn")
        if not name:
            print("It needs a name; not added.")
            continue
        if len(VPNS) == start == 0:
            VERSION = ask("GlobalProtect client version to report", VERSION_RE, VERSION)
        portal = ask("Log in to the portal instead of the gateway? Usually no (y/n)",
                     "[yYnN]", "n") in "yY"
        VPNS[name] = {"host": host, "portal": portal}
        save()
        print()
    if not VPNS:
        print("Nothing saved.")
        return
    register()
    print("\nDone. Bookmark these links in Firefox:")
    show()


def register():
    """Make myvpn:// and the login link open this script."""
    apps = Path.home() / ".local/share/applications"
    names = (("open-vpn", "myvpn"), ("gpvpn-callback", SCHEME[:-1]))
    if SYSTEM:  # drop launchers of an older copy in the home folder
        for name, _ in names:
            f = apps / f"{name}.desktop"
            if f.exists() and "gpvpn" in f.read_text():
                f.unlink()
    else:
        if re.search(r'[\s"\\%$`]', str(ME)):
            sys.exit("Move this script to a path without spaces or symbols first")
        ME.chmod(ME.stat().st_mode & ~0o022 | 0o700)
        apps.mkdir(parents=True, exist_ok=True)
        for (name, scheme), title, cmd, terminal in zip(
                names, ("Connect VPN", "VPN login callback"),
                (f"{ME} bookmark %u", f"{ME} %u"), (True, False)):
            (apps / f"{name}.desktop").write_text(
                f"[Desktop Entry]\nType=Application\nName={title}\nExec={cmd}\n"
                f"Terminal={str(terminal).lower()}\nNoDisplay=true\n"
                f"MimeType=x-scheme-handler/{scheme};\n")
    if apps.is_dir():
        subprocess.run(["update-desktop-database", str(apps)], check=True)
    for name, scheme in names:
        subprocess.run(["xdg-mime", "default", f"{name}.desktop",
                        f"x-scheme-handler/{scheme}"], check=True)


def connect_or_setup(name=None):
    if not VPNS:
        setup()
        if not VPNS:
            return 1
    name = name or next(iter(VPNS))
    if name not in VPNS:
        print(f"No VPN named {name}. These are set up:")
        show()
        return 1
    return connect(name)


def bookmark(link="myvpn://connect"):
    """A link can only pick one of the saved VPNs, never give an address."""
    m = re.fullmatch(f"myvpn:(?://)?({NAME_RE})/?", link)
    if not m:
        sys.exit("That link isn't valid")
    return connect_or_setup(None if m[1] == "connect" else m[1])


def pause(run):
    """For windows opened by a launcher: keep errors readable."""
    try:
        code = run()
    except SystemExit as e:
        code = e.code
        if isinstance(code, str):
            print(code)
    except Exception as e:
        code = f"{type(e).__name__}: {e}"
        print(code)
    if code:
        input("Press Enter to close this window.")


def main():
    a = sys.argv[1:]
    cmd, args = (a[0], a[1:]) if a else ("", [])
    if len(a) == 1 and cmd.startswith(SCHEME):
        with socket.socket(socket.AF_UNIX) as c:
            try:
                c.connect(SOCK)
                c.sendall(cmd.encode())
            except OSError:
                sys.exit("No VPN login is waiting")
    elif "--md5" in a:
        hip_wrapper(a)
    elif a == ["hip"]:
        print(hip_report())
    elif a == ["list"]:
        show()
    elif a == ["setup"]:
        setup()
    elif cmd == "bookmark" and len(args) <= 1:
        pause(lambda: bookmark(*args))
    elif (cmd == "add" and len(args) in (2, 3)
          and all(map(re.fullmatch, (NAME_RE, HOST_RE, "portal|gateway"), args))):
        add(*args)
    elif cmd == "remove" and len(args) == 1:
        remove(*args)
    elif cmd == "connect" and len(args) <= 1:
        sys.exit(connect_or_setup(*args))
    else:
        sys.exit(__doc__)


load()

if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled")
