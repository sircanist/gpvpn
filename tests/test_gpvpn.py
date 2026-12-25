import base64, json, sys, unittest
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


if __name__ == "__main__":
    unittest.main()
