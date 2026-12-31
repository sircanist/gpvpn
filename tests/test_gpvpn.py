import base64, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gpvpn

S = gpvpn.SCHEME


class Callback(unittest.TestCase):
    def test_token(self):
        self.assertEqual(gpvpn.parse(S + "cas-as=1&un=a@b.c&token=T"), ("a@b.c", "token", "T"))

    def test_cookie(self):
        html = "<!-- <prelogin-cookie>C+/=</prelogin-cookie><saml-username>u</saml-username> -->"
        self.assertEqual(gpvpn.parse(S + base64.b64encode(html.encode()).decode()),
                         ("u", "prelogin-cookie", "C+/="))

    def test_bad(self):
        for bad in ("x", S + "!!junk", S + "cas-as=1&un=a%0Ab&token=T", S + "cas-as=1&un=a"):
            with self.subTest(bad), self.assertRaises((ValueError, KeyError)):
                gpvpn.parse(bad)


class Install(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def install(self, prefix, dest):
        return subprocess.run([self.ROOT / "install-system.sh"], capture_output=True,
                              env={**os.environ, "PREFIX": prefix, "DESTDIR": dest})

    def test_every_path_follows_the_prefix(self):
        for prefix, helper in (("/usr", "/usr/libexec"), ("/usr/local", "/usr/local/sbin")):
            with self.subTest(prefix), tempfile.TemporaryDirectory() as d:
                self.assertEqual(self.install(prefix, d).returncode, 0)
                me = f"{prefix}/bin/gpvpn"
                self.assertTrue(os.access(d + me, os.X_OK))
                self.assertIn(f"{helper}/gpvpn-root", gpvpn.WRAPPERS)
                self.assertTrue(os.access(f"{d}{helper}/gpvpn-root", os.X_OK))
                self.assertIn(f"HIP_SCRIPT={me}\n", Path(f"{d}{helper}/gpvpn-root").read_text())
                apps = Path(f"{d}{prefix}/share/applications")
                start = (apps / "open-vpn.desktop").read_text()
                self.assertIn(f"\nExec={me} bookmark %u\nTerminal=true\n", start)
                self.assertIn(f"\nExec={me} %u\n", (apps / "gpvpn-callback.desktop").read_text())

    def test_other_prefix_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertNotEqual(self.install("/opt/x", d).returncode, 0)
            self.assertEqual(os.listdir(d), [])

    def test_installed_for_all(self):
        self.assertTrue(gpvpn.installed_for_all(Path("/usr/bin/gpvpn")))
        self.assertFalse(gpvpn.installed_for_all(Path("/home/u/.local/bin/gpvpn")))
        with tempfile.TemporaryDirectory() as d:  # /usr/local as a link into /var
            real, local = Path(d).resolve() / "var", Path(d) / "local"
            (real / "bin").mkdir(parents=True)
            (real / "bin/gpvpn").touch()
            local.symlink_to(real)
            me = (local / "bin/gpvpn").resolve()
            self.assertFalse(gpvpn.installed_for_all(me, local))
            (real / "share/applications").mkdir(parents=True)
            (real / "share/applications/open-vpn.desktop").touch()
            self.assertTrue(gpvpn.installed_for_all(me, local))


class Encryption(unittest.TestCase):
    def check(self, tree):
        replies = ["/dev/x", json.dumps({"blockdevices": tree})]
        with mock.patch.object(gpvpn, "out", side_effect=replies):
            return gpvpn.encrypted("/")

    def test_every_path_must_be_encrypted(self):
        disk = {"type": "part", "children": [{"type": "disk"}]}
        crypt = {"type": "crypt", "children": [disk]}
        lvm = lambda *k: {"type": "lvm", "children": list(k)}
        self.assertTrue(self.check([lvm(crypt)]))
        self.assertFalse(self.check([lvm(crypt, disk)]))
        self.assertFalse(self.check([disk]))
        self.assertFalse(self.check([]))


class HipOverrides(unittest.TestCase):
    def test_parse(self):
        ov = gpvpn.parse_hip_overrides(
            "# a comment\n"
            "client-version = 6.3.3-619\n"
            "disk-encryption = encrypted   # inline comment\n"
            "anti-malware = Cortex XDR | Palo Alto Networks, Inc. | 8.9.0 | yes\n"
            "anti-malware = ClamAV | Cisco\n")
        self.assertEqual(ov["client-version"], "6.3.3-619")
        self.assertEqual(ov["disk-encryption"], "encrypted")
        self.assertEqual(ov["anti-malware"], [
            ["Cortex XDR", "Palo Alto Networks, Inc.", "8.9.0", "yes", "", ""],
            ["ClamAV", "Cisco", "", "", "", ""]])

    def test_report_applies_overrides(self):
        ov = {"host-name": "OVHOST", "disk-encryption": "encrypted",
              "firewall": "yes",
              "anti-malware": [["Cortex XDR", "PAN", "9.9.9", "yes", "", ""]]}
        with mock.patch.object(gpvpn, "hip_overrides", return_value=ov):
            xml = gpvpn.hip_report()
        self.assertIn("OVHOST", xml)
        self.assertIn("<enc-state>encrypted</enc-state>", xml)
        self.assertNotIn("unencrypted", xml)
        self.assertIn('version="9.9.9"', xml)
        self.assertIn("<is-enabled>yes</is-enabled>", xml)

    def test_cryptsetup_and_dnf_version_override(self):
        ov = {"cryptsetup-version": "2.3.3", "dnf-version": "4.2.23",
              "patch-management": "yes"}
        with mock.patch.object(gpvpn, "hip_overrides", return_value=ov):
            xml = gpvpn.hip_report()
        self.assertIn('name="cryptsetup" version="2.3.3"', xml)
        self.assertIn('name="Dandified Yum" version="4.2.23"', xml)

    def patching(self, installed, ov={}, timers=()):
        with (mock.patch.object(gpvpn, "hip_overrides", return_value=ov),
              mock.patch.object(gpvpn, "rpm", side_effect=installed.get),
              mock.patch.object(gpvpn, "active",
                                side_effect=lambda u: "yes" if u in timers else "no")):
            root = gpvpn.ET.fromstring(gpvpn.hip_report().split("\n", 1)[1])
        return [(e.find("ProductInfo/Prod").get("name"), e.find("ProductInfo/Prod").get("version"),
                 e.findtext("ProductInfo/is-enabled"))
                for e in root.findall(".//entry[@name='patch-management']/list/entry")]

    def test_patch_management_is_measured(self):
        dnf, zypper = {"dnf": "4.20"}, {"zypper": "1.14"}
        self.assertEqual(self.patching({}), [])
        self.assertEqual(self.patching(dnf, timers=["dnf-automatic.timer"]),
                         [("Dandified Yum", "4.20", "yes")])
        self.assertEqual(self.patching(zypper), [("Zypper", "1.14", "no")])
        self.assertEqual(self.patching(zypper, timers=["os-update.timer"]),
                         [("Zypper", "1.14", "yes")])
        self.assertEqual(self.patching({**dnf, **zypper}, timers=["os-update.timer"]),
                         [("Dandified Yum", "4.20", "no"), ("Zypper", "1.14", "yes")])

    def test_patch_management_override(self):
        ov = {"patch-management": "yes"}
        self.assertEqual(self.patching({}, ov), [("Dandified Yum", "n/a", "yes")])
        self.assertEqual(self.patching({"zypper": "1.14"}, ov), [("Zypper", "1.14", "yes")])
        self.assertEqual(self.patching({"zypper": "1.14"}, {**ov, "dnf-version": "4.2.23"}),
                         [("Dandified Yum", "4.2.23", "yes")])

    def test_firewall_products_override(self):
        ov = {"firewall-products": [
            ["IPTables", "IPTables", "1.8.4", "no"],
            ["nftables", "The Netfilter Project", "0.9.3", "n/a"]]}
        with mock.patch.object(gpvpn, "hip_overrides", return_value=ov):
            xml = gpvpn.hip_report()
        self.assertIn('name="IPTables"', xml)
        self.assertIn('name="nftables"', xml)
        self.assertIn("<is-enabled>n/a</is-enabled>", xml)
        self.assertNotIn("firewalld", xml)

    def test_firewall_pipe_parses_as_product(self):
        ov = gpvpn.parse_hip_overrides(
            "firewall = IPTables | IPTables | 1.8.4 | no\n")
        self.assertEqual(ov["firewall-products"], [["IPTables", "IPTables", "1.8.4", "no"]])
        self.assertNotIn("firewall", ov)

    def test_firewall_yes_still_simple(self):
        ov = gpvpn.parse_hip_overrides("firewall = yes\n")
        self.assertEqual(ov["firewall"], "yes")
        self.assertNotIn("firewall-products", ov)

    def test_anti_malware_has_yuezk_shape(self):
        ov = {"anti-malware": [["Sentinel Agent", "SentinelOne", "25.3", "yes", "", ""]]}
        with mock.patch.object(gpvpn, "hip_overrides", return_value=ov):
            xml = gpvpn.hip_report()
        for attr in ('name="Sentinel Agent"', 'vendor="SentinelOne"',
                     'prodType="3"', 'osType="1"', "datemon=", "dateday=", "dateyear="):
            self.assertIn(attr, xml)
        self.assertNotIn("Cortex XDR", xml)


class CortexXdr(unittest.TestCase):
    def test_absent(self):
        with mock.patch.object(gpvpn.Path, "is_dir", return_value=False):
            self.assertIsNone(gpvpn.cortex_xdr())


class Bookmark(unittest.TestCase):
    def test_links_pick_saved_vpns_only(self):
        vpns = {"split": {"host": "a.example"}, "full": {"host": "b.example"}}
        with mock.patch.object(gpvpn, "VPNS", vpns), \
                mock.patch.object(gpvpn, "connect") as connect:
            for link, name in (("myvpn://connect", "split"), ("myvpn://full", "full"),
                               ("myvpn://split/", "split")):
                gpvpn.bookmark(link)
                connect.assert_called_with(name)
            connect.reset_mock()
            gpvpn.bookmark("myvpn://other")
            for bad in ("myvpn://evil.example", "myvpn://-x", "myvpn://a/b", "https://x"):
                with self.assertRaises(SystemExit):
                    gpvpn.bookmark(bad)
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
