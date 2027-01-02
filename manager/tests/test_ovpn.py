import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ovpn import MAX_SIZE, OvpnValidationError, validate_ovpn

VALID = b"""\
# exported profile
client
dev tun
proto udp
remote vpn.example.com 1194
remote 203.0.113.7 443 tcp
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
auth SHA256
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth-nocache
remote-random
verb 3
mute 20
reneg-sec 0
tun-mtu 1500
fragment 1300
key-direction 1
verify-x509-name "My VPN Server" name
topology subnet
pull
explicit-exit-notify 1
compress lz4
allow-compression no
<ca>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUexample
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBexample
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIIEexample
-----END PRIVATE KEY-----
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
deadbeef
-----END OpenVPN Static key V1-----
</tls-crypt>
"""


class ValidateOvpnTests(unittest.TestCase):
    def test_valid_profile(self):
        profile = validate_ovpn(VALID)
        self.assertTrue(allowed_profile(profile))
        self.assertFalse(profile.auth_user_pass)
        self.assertEqual(profile.remotes, ("vpn.example.com", "203.0.113.7"))
        self.assertEqual(
            profile.inline_blocks, frozenset({"ca", "cert", "key", "tls-crypt"})
        )
        self.assertIn("client", profile.directives)

    def test_auth_user_pass_without_arg(self):
        data = b"client\nremote vpn.example.com\nauth-user-pass\n"
        self.assertTrue(validate_ovpn(data).auth_user_pass)

    def test_auth_user_pass_with_path_rejected(self):
        data = b"client\nremote vpn.example.com\nauth-user-pass /etc/shadow\n"
        with self.assertRaises(OvpnValidationError):
            validate_ovpn(data)

    def test_comments_crlf_bom_and_case(self):
        data = (
            "\ufeff# comment\r\n; another\r\nCLIENT\r\ndev tun\r\n"
            "remote vpn.example.com 1194 udp\r\n<CA>\r\nabc\r\n</CA>\r\n"
        ).encode("utf-8")
        profile = validate_ovpn(data)
        self.assertEqual(profile.remotes, ("vpn.example.com",))

    def test_size_cap(self):
        body = b"client\nremote vpn.example.com\n" + b"#" * MAX_SIZE
        with self.assertRaises(OvpnValidationError):
            validate_ovpn(body)

    def test_empty_and_invalid_utf8(self):
        for data in (b"", b"client\nremote \xff\xfe\n", b"client\x00\nremote a\n"):
            with self.assertRaises(OvpnValidationError):
                validate_ovpn(data)

    def test_requires_remote(self):
        with self.assertRaises(OvpnValidationError):
            validate_ovpn(b"client\ndev tun\n")

    def test_rejects_dangerous_directives(self):
        dangerous = [
            "script-security 3",
            "up /bin/sh",
            "down /bin/sh",
            "route-up /bin/sh",
            "route-pre-down /bin/sh",
            "ipchange /bin/sh",
            "learn-address /bin/sh",
            "client-connect /bin/sh",
            "client-disconnect /bin/sh",
            "auth-user-pass-verify /bin/sh via-env",
            "plugin /evil.so",
            "config /etc/passwd",
            "chroot /",
            "cd /",
            "setenv FOO bar",
            "ignore foo",
            "askpass /tmp/x",
            "ca ca.crt",
            "cert client.crt",
            "key client.key",
            "tls-auth ta.key 1",
            "tls-crypt ta.key",
            "dh dh.pem",
            "crl-verify crl.pem",
            "secret static.key",
            "route 0.0.0.0 0.0.0.0",
            "http-proxy 127.0.0.1 8080",
        ]
        for line in dangerous:
            with self.subTest(line=line):
                data = f"client\nremote vpn.example.com\n{line}\n".encode()
                with self.assertRaises(OvpnValidationError):
                    validate_ovpn(data)

    def test_rejects_unknown_inline_blocks(self):
        for tag in ("config", "script", "up", "ca-extra"):
            data = f"client\nremote a\n<{tag}>\nx\n</{tag}>\n".encode()
            with self.subTest(tag=tag):
                with self.assertRaises(OvpnValidationError):
                    validate_ovpn(data)

    def test_rejects_unterminated_block_and_tag_inside_block(self):
        with self.assertRaises(OvpnValidationError):
            validate_ovpn(b"client\nremote a\n<ca>\ndata\n")
        with self.assertRaises(OvpnValidationError):
            validate_ovpn(b"client\nremote a\n<ca>\n<up>\n</ca>\n")

    def test_rejects_bad_arguments(self):
        cases = [
            "remote vpn.example.com 99999",
            "remote bad host name extra",
            "remote vpn.example.com notaport",
            "remote vpn.example.com 1194 icmp",
            "remote -oops",
            "proto icmp",
            "dev eth0",
            "verb 99",
            "tun-mtu 100",
            "key-direction 2",
            "topology ring",
            "allow-compression maybe",
            "remote-cert-tls client extra",
            "verify-x509-name name",
            "resolv-retry soon",
            "compress lz4 extra",
            "client extra",
            'remote "unterminated',
            "data-ciphers AES-256-GCM;rm",
        ]
        for line in cases:
            with self.subTest(line=line):
                data = f"client\nremote vpn.example.com\n{line}\n".encode()
                with self.assertRaises(OvpnValidationError):
                    validate_ovpn(data)


def allowed_profile(profile):
    return profile is not None


if __name__ == "__main__":
    unittest.main()
