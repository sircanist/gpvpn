#!/usr/bin/python3 -I
# SPDX-License-Identifier: LGPL-3.0-or-later
"""GlobalProtect SAML login in your normal browser, then plain openconnect.

  gpvpn setup [HOST [CLIENT_VERSION]]  save your VPN settings; asks if left out
  gpvpn connect [HOST]                 log in and connect (sets up first if needed)
  gpvpn hip                            show the host report that would be sent

Needs only Python 3 and openconnect. The bookmark link is myvpn://connect.

The client identifies itself as GlobalProtect CLIENT_VERSION. Everything the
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
ME = Path(__file__).resolve()
# Installed by the system image: read-only, launchers are already in place
SYSTEM = ME.is_relative_to("/usr") and not ME.is_relative_to("/usr/local")
HOST_RE = r"[A-Za-z0-9][A-Za-z0-9.-]*(:\d+)?"
VERSION_RE = r"[0-9][0-9.-]*"
CONFIG = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".config/gpvpn.json"
DEFAULT_VERSION = "5.1.5-8"  # openconnect 9.12's own default


def b64(text):
    text = urllib.parse.unquote(text).strip()
    return base64.b64decode(text + "=" * (-len(text) % 4)).decode()


def prelogin(host):
    path = "global-protect" if PORTAL else "ssl-vpn"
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


def connect(host):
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
            web = open_login(*prelogin(host))
            print("Waiting for you to log in in the browser (5 minutes)...")
            user, kind, cookie = receive(s, time.monotonic() + 300)
        finally:  # both listeners are gone before the VPN starts
            os.unlink(SOCK)
            if web:
                web.shutdown()
                web.server_close()
    print(f"Logged in as {user}. Starting openconnect; Ctrl+C disconnects.")
    cmd = ["sudo", "openconnect", "--protocol=gp", f"--user={user}",
           f"--usergroup={'portal' if PORTAL else 'gateway'}:{kind}",
           "--os=linux-64", f"--version-string={VERSION}",
           # host report: run as you, not as root
           f"--csd-user={pwd.getpwuid(os.getuid()).pw_name}",
           f"--csd-wrapper={ME}",
           "--passwd-on-stdin", host]
    if os.path.exists(WRAPPER_CONF):
        for wrapper in WRAPPERS:
            if os.access(wrapper, os.X_OK):
                cmd = ["sudo", wrapper, kind]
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


def hip_report(cookie="", ip="", ipv6="", md5=""):
    c = {k: v[0] for k, v in urllib.parse.parse_qs(cookie).items()}
    now = datetime.now()
    osr = dict(l.split("=", 1) for l in Path("/etc/os-release").read_text().splitlines()
               if "=" in l)
    os_name = "Linux " + osr.get("PRETTY_NAME", "").strip("\"'")
    host = c.get("computer") or socket.gethostname()
    host_id = str(uuid.UUID(Path("/etc/machine-id").read_text().strip()))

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
            ("domain", c.get("domain", "")), ("host-name", host),
            ("host-id", host_id), ("ip-address", ip), ("ipv6-address", ipv6),
            ("generate-time", now.strftime("%m/%d/%Y %H:%M:%S")),
            ("hip-report-version", "4")):
        add(root, tag, text)
    cats = add(root, "categories")

    info = add(cats, "entry", name="host-info")
    for tag, text in (
            ("client-version", VERSION), ("os", os_name), ("os-vendor", "Linux"),
            ("domain", c.get("domain", "")), ("host-name", host), ("host-id", host_id)):
        add(info, tag, text)
    nets = add(info, "network-interface")
    for nic in json.loads(out("ip", "-j", "addr") or "[]"):
        if nic.get("link_type") != "ether" or not nic.get("addr_info"):
            continue
        e = add(nets, "entry", name=nic["ifname"])
        add(e, "description", nic["ifname"])
        add(e, "mac-address", nic["address"].replace(":", "-"))
        for tag, family in (("ip-address", "inet"), ("ipv6-address", "inet6")):
            box = add(e, tag)
            for a in nic["addr_info"]:
                if a.get("family") == family and a.get("local"):
                    add(box, "entry", name=a["local"])

    def category(name):
        return add(add(cats, "entry", name=name), "list")

    clam = rpm("clamav")
    defs = max((f.stat().st_mtime for f in Path("/var/lib/clamav").glob("daily.c?d")),
               default=None) if clam and os.access("/var/lib/clamav", os.X_OK) else None
    for name in ("antivirus", "anti-malware"):
        lst = category(name)
        if clam:
            d = datetime.fromtimestamp(defs) if defs else None
            i = product(lst, "ClamAV", clam, "Cisco Systems, Inc.", **({
                "dateday": f"{d:%d}", "datemon": f"{d:%m}", "dateyear": f"{d:%Y}"} if d else {}))
            add(i, "real-time-protection", active("clamav-clamonacc.service"))
            add(i, "last-full-scan-time", "n/a")
    category("disk-backup")

    lst = category("disk-encryption")
    drives = [(m, encrypted(m)) for m in ("/", "/home")]
    i = product(lst, "cryptsetup", rpm("cryptsetup") or rpm("cryptsetup-libs") or "n/a",
                "GitLab Inc.")
    box = add(i, "drives")
    for mount, state in drives:
        if state is not None:
            e = add(box, "entry")
            add(e, "drive-name", mount)
            add(e, "enc-state", "encrypted" if state else "unencrypted")

    lst = category("firewall")
    version = rpm("firewalld")
    if version:
        add(product(lst, "firewalld", version, "Red Hat, Inc."), "is-enabled",
            active("firewalld.service"))

    lst = category("patch-management")
    version = rpm("dnf")
    if version:
        add(product(lst, "Dandified Yum", version, "Red Hat, Inc."), "is-enabled",
            active("dnf-automatic.timer"))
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
    """(Re)read the user's settings."""
    global SETTINGS, VERSION, PORTAL
    try:
        SETTINGS = json.loads(CONFIG.read_text())
    except FileNotFoundError:
        SETTINGS = {}
    VERSION = SETTINGS.get("version", DEFAULT_VERSION)
    PORTAL = os.environ.get("GPVPN_PORTAL", "1" if SETTINGS.get("portal") else "0") == "1"


def ask(question, pattern, default=""):
    while True:
        text = input(f"{question}{f' [{default}]' if default else ''}: ").strip() or default
        text = re.sub(r"^https?://|/.*$", "", text)
        if not text or re.fullmatch(pattern, text):
            return text
        print("That doesn't look right, please try again.")


def save(settings):
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.write_text(json.dumps(settings) + "\n")
    load()


def setup(host=None, version=None):
    portal = PORTAL
    if not host:
        if not sys.stdin.isatty():
            sys.exit("Not set up yet. Run: gpvpn setup")
        print("GlobalProtect VPN setup\n")
        host = ask("VPN address, such as vpn.example.com (empty to skip)",
                   HOST_RE, SETTINGS.get("host", ""))
        if not host:
            save({"skipped": True})
            print("Skipped. Run 'gpvpn setup' whenever you need it.")
            return
        version = ask("GlobalProtect client version to report", VERSION_RE, VERSION)
        yes = ask("Log in to the portal instead of the gateway? Usually no (y/n)",
                  "[yYnN]", "y" if portal else "n")
        portal = yes in "yY"
    save({"host": host, "version": version or VERSION, "portal": portal})
    register()
    print("Done. Connect with 'gpvpn connect', or bookmark this in Firefox: myvpn://connect")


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
        term = bool(shutil.which("ptyxis"))
        start = f"{'ptyxis --new-window -- ' if term else ''}{ME} bookmark"
        for (name, scheme), title, cmd, terminal in zip(
                names, ("Connect VPN", "VPN login callback"),
                (start, f"{ME} %u"), (not term, False)):
            (apps / f"{name}.desktop").write_text(
                f"[Desktop Entry]\nType=Application\nName={title}\nExec={cmd}\n"
                f"Terminal={str(terminal).lower()}\nNoDisplay=true\n"
                f"MimeType=x-scheme-handler/{scheme};\n")
    if apps.is_dir():
        subprocess.run(["update-desktop-database", str(apps)], check=True)
    for name, scheme in names:
        subprocess.run(["xdg-mime", "default", f"{name}.desktop",
                        f"x-scheme-handler/{scheme}"], check=True)


def connect_or_setup(host=None):
    if not host and not SETTINGS.get("host"):
        setup()
    host = host or SETTINGS.get("host")
    return connect(host) if host else 1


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


def first_login():
    """Autostarted by the system image: offer setup once per user."""
    if (CONFIG.exists() or not 1000 <= os.getuid() < 60000
            or "rd.live" in Path("/proc/cmdline").read_text()):
        return
    os.execvp("ptyxis", ["ptyxis", "--new-window", "--", str(ME), "first-setup"])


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
    elif a == ["bookmark"]:
        pause(connect_or_setup)
    elif a == ["first-setup"]:
        pause(setup)
    elif a == ["first-login"]:
        first_login()
    elif (cmd in ("setup", "connect") and len(args) <= (2 if cmd == "setup" else 1)
          and all(map(re.fullmatch, (HOST_RE, VERSION_RE), args))):
        sys.exit(setup(*args) if cmd == "setup" else connect_or_setup(*args))
    else:
        sys.exit(__doc__)


load()

if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled")
