import base64
import codecs
import json
import unittest

from keygate.rules import scan_blob


def segment(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


def jwt(role, algorithm="HS256"):
    header = json.dumps({"alg": algorithm}, separators=(",", ":")).encode()
    body = json.dumps({"role": role}, separators=(",", ":")).encode()
    return b".".join((segment(header), segment(body), segment(b"fixture-signature")))


def token(prefix):
    # Deliberately nonissued test value, assembled only inside a test process.
    return prefix + b"Ab3" * 12


def key_header(label):
    return b"-" * 5 + b"BEGIN " + label + b"-" * 5


class RuleTests(unittest.TestCase):
    def test_stripe_modes_and_permissions(self):
        for mode in (b"live", b"test"):
            for kind, rule in ((b"sk", "stripe-secret"), (b"rk", "stripe-restricted")):
                with self.subTest(mode=mode, kind=kind):
                    value = token(kind + b"_" + mode + b"_")
                    self.assertEqual(list(scan_blob(b'"' + value + b'"')), [(1, rule)])

    def test_webhook_and_opaque_supabase(self):
        webhook = token(b"whsec_")
        opaque = b"sb_secret_" + b"A-b_3" * 8
        blob = b"\n".join((b"token=" + webhook, b"token=" + opaque))
        self.assertEqual(list(scan_blob(blob)), [(1, "stripe-webhook"), (2, "supabase-secret")])

    def test_public_and_environment_references(self):
        forms = [token(b"pk_live_"), token(b"pk_test_"), token(b"sb_publishable_"),
                 b"process.env.STRIPE_SECRET_KEY", b"SUPABASE_SECRET_KEY=${SUPABASE_SECRET_KEY}",
                 b"whsec_...", b"sk_live_<YOUR_API_KEY>", token(b"prefix_sk_live_"),
                 jwt("anon"), key_header(b"PUBLIC KEY"), key_header(b"CERTIFICATE")]
        self.assertEqual(list(scan_blob(b"\n".join(forms))), [])

    def test_all_private_headers(self):
        for prefix in (b"", b"RSA ", b"EC ", b"DSA ", b"OPENSSH ", b"ENCRYPTED "):
            with self.subTest(prefix=prefix):
                self.assertEqual(list(scan_blob(key_header(prefix + b"PRIVATE KEY"))), [(1, "private-key")])

    def test_bom_and_line_counts(self):
        value = token(b"sk_live_")
        logical = b"line1\r\nline2\r'" + value + b"'\n" + token(b"rk_test_")
        expected = [(3, "stripe-secret"), (4, "stripe-restricted")]
        for codec, bom in (("utf-8", codecs.BOM_UTF8), ("utf-16-le", codecs.BOM_UTF16_LE),
                           ("utf-16-be", codecs.BOM_UTF16_BE)):
            with self.subTest(codec=codec):
                self.assertEqual(list(scan_blob(bom + logical.decode().encode(codec))), expected)
        self.assertEqual(list(scan_blob(b"\xff\xfe\x00")), [])
        self.assertEqual(list(scan_blob(b"\xff" + value)), [(1, "stripe-secret")])

    def test_per_line_dedup_and_redaction(self):
        secret = token(b"sk_test_")
        restricted = token(b"rk_test_")
        report = list(scan_blob(b" ".join([restricted, secret, restricted, secret]) + b"\n" + secret))
        self.assertEqual(report, [(1, "stripe-secret"), (1, "stripe-restricted"), (2, "stripe-secret")])
        self.assertNotIn(secret.decode(), repr(report))
        self.assertNotIn(restricted.decode(), repr(report))

    def test_decoded_role(self):
        self.assertEqual(list(scan_blob(b"KEY='" + jwt("service_role") + b"'")), [(1, "supabase-service-role-jwt")])
        for role in ("anon", "authenticated", ["service_role"], {"role": "service_role"}):
            with self.subTest(role=role):
                self.assertEqual(list(scan_blob(jwt(role))), [])
        self.assertEqual(list(scan_blob(jwt("service_role", "none"))), [])

    def test_malformed_and_oversized_candidates(self):
        header, payload, signature = jwt("service_role").split(b".")
        invalid = [(header, b"***", signature),
                   (header, payload + b"=", signature),
                   (header, payload, b"Z"),
                   (header, payload, b"ZZ"),  # noncanonical encoding
                   (header, segment(b"[" * 1400 + b"]" * 1400), signature),
                   (header, segment(b"ROLE"), signature),
                   (header, segment(b'{"role":"service_role","extra":"' + b"A" * 8192 + b'"}'), signature)]
        self.assertEqual(list(scan_blob(b"\n".join(b".".join(parts) for parts in invalid))), [])
        self.assertEqual(list(scan_blob(b"A" * 200000 + b"\n" + token(b"whsec_"))), [(2, "stripe-webhook")])
