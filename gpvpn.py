#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
"""GlobalProtect SAML login in your normal browser, then plain openconnect.

  gpvpn.py install HOST [CLIENT_VERSION]   save settings, register the bookmark
                                           link (myvpn://connect)
  gpvpn.py connect HOST                    log in and connect
  gpvpn.py hip                             show the host report that would be sent

Needs only Python 3 and openconnect. Run install with GPVPN_PORTAL=1 set to log
in to the portal instead of the gateway.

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
WRAPPER = "/usr/local/sbin/gpvpn-root"  # optional, see README
CONFIG = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".config/gpvpn.json"
try:
    SETTINGS = json.loads(CONFIG.read_text())
except FileNotFoundError:
    SETTINGS = {}
VERSION = SETTINGS.get("version", "5.1.5-8")  # openconnect 9.12's own default
PORTAL = os.environ.get("GPVPN_PORTAL", "1" if SETTINGS.get("portal") else "0") == "1"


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
        sys.exit("Run the install step first (the script must be executable)")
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
           f"--csd-wrapper={Path(__file__).resolve()}",
           "--passwd-on-stdin", host]
    if os.access(WRAPPER, os.X_OK):
        cmd = ["sudo", WRAPPER, kind]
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


def install(host, version=VERSION):
    me = Path(__file__).resolve()
    if re.search(r'[\s"\\%$`]', str(me)):
        sys.exit("Move this script to a path without spaces or symbols first")
    me.chmod(me.stat().st_mode & ~0o022 | 0o700)
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.write_text(json.dumps({"version": version, "portal": PORTAL}) + "\n")
    apps = Path.home() / ".local/share/applications"
    apps.mkdir(parents=True, exist_ok=True)
    run = f"/usr/bin/python3 -I {me}"
    term = bool(shutil.which("ptyxis"))
    start = f"{'ptyxis --new-window -- ' if term else ''}{run} connect {host}"
    for name, title, cmd, terminal, scheme in (
            ("open-vpn", "Connect VPN", start, not term, "myvpn"),
            ("gpvpn-callback", "VPN login callback", f"{run} %u", False, SCHEME[:-1])):
        (apps / f"{name}.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName={title}\nExec={cmd}\n"
            f"Terminal={str(terminal).lower()}\nNoDisplay=true\n"
            f"MimeType=x-scheme-handler/{scheme};\n")
    subprocess.run(["update-desktop-database", str(apps)], check=True)
    for name, scheme in (("open-vpn", "myvpn"), ("gpvpn-callback", SCHEME[:-1])):
        subprocess.run(["xdg-mime", "default", f"{name}.desktop",
                        f"x-scheme-handler/{scheme}"], check=True)
    print("Done. Bookmark this in Firefox: myvpn://connect")


def main():
    a = sys.argv[1:]
    if len(a) == 1 and a[0].startswith(SCHEME):
        with socket.socket(socket.AF_UNIX) as c:
            try:
                c.connect(SOCK)
                c.sendall(a[0].encode())
            except OSError:
                sys.exit("No VPN login is waiting")
    elif a == ["hip"]:
        print(hip_report())
    elif "--md5" in a:
        hip_wrapper(a)
    elif (len(a) in (2, 3) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*(:\d+)?", a[1])
          and (len(a) == 2 or a[0] == "install" and re.fullmatch(r"[0-9][0-9.-]*", a[2]))
          and a[0] in ("connect", "install")):
        sys.exit({"connect": connect, "install": install}[a[0]](*a[1:]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
