import base64
import contextlib
import hmac
import io
import json
import time
import unittest

from jwt_guard import InvalidToken, verify


KEY = bytes(range(32))
NOW = 1_700_000_000
HEADER = {"alg": "HS256"}
CLAIMS = {"iss": "issuer", "aud": "reader", "exp": NOW + 60}


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def segment(value):
    return b64(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def signed(header, payload, key=KEY):
    message = header + b"." + payload
    tag = hmac.new(key, message, "sha256").digest()
    return (message + b"." + b64(tag)).decode("ascii")


def issue(*, header=HEADER, key=KEY, **claims):
    return signed(segment(header), segment({**CLAIMS, **claims}), key)


def check(token, key=KEY, **options):
    settings = dict(issuer="issuer", audience="reader", now=NOW)
    return verify(token, key, **{**settings, **options})


class JwtGuardTests(unittest.TestCase):
    def reject(self, token, *args, **kwargs):
        with self.assertRaises(InvalidToken):
            check(token, *args, **kwargs)

    def test_returns_authenticated_claims(self):
        extra = {"sub": "Été", "roles": ["read"], "meta": {"ok": True}}
        token = issue(header={"alg": "HS256", "typ": "JWT"}, **extra)
        self.assertEqual(check(token), {**CLAIMS, **extra})

    def test_audience_array_matches_any_position(self):
        claims = check(issue(aud=["writer", "reader"]))
        self.assertEqual(claims["aud"], ["writer", "reader"])

    def test_default_clock(self):
        now = int(time.time())
        self.assertEqual(check(issue(exp=now + 60), now=None)["exp"], now + 60)
        self.reject(issue(exp=now - 60), now=None)

    def test_unsigned_and_signed_none(self):
        token = issue(header={"alg": "none"})
        self.reject(token.rsplit(".", 1)[0] + ".")
        self.reject(token)

    def test_only_exact_hs256(self):
        self.reject(issue(header={}))
        for alg in ("RS256", "HS384", "hs256", "HS256 ", None, ["HS256"]):
            with self.subTest(alg=alg):
                self.reject(issue(header={"alg": alg}))

    def test_unsupported_header_parameters(self):
        for extra in ({"crit": ["b64"], "b64": False}, {"typ": "other"}, {"jwk": {}}):
            with self.subTest(extra=extra):
                self.reject(issue(header={**HEADER, **extra}))

    def test_payload_change_invalidates_signature(self):
        header, _, signature = issue().split(".")
        changed = issue(sub="changed").split(".")[1]
        self.reject(".".join((header, changed, signature)))

    def test_wrong_key(self):
        self.reject(issue(), KEY[::-1])

    def test_only_canonical_full_signature(self):
        message, tag = issue().rsplit(".", 1)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        alias = tag[:-1] + alphabet[alphabet.index(tag[-1]) + 1]
        for bad in (tag[:-1], tag + "=", tag + "A", alias):
            self.reject(message + "." + bad)

    def test_compact_format_and_input_type(self):
        token = issue()
        for bad in (None, token.encode(), "", "a.b", "a..b", token + ".x", "é" + token):
            self.reject(bad)

    def test_size_limit_inclusive(self):
        header = segment(HEADER)
        body = json.dumps(CLAIMS).encode()
        at_limit = signed(header, b64(body.ljust(6095)))
        over_limit = signed(header, b64(body.ljust(6096)))
        self.assertEqual((len(at_limit), len(over_limit)), (8192, 8193))
        self.assertEqual(check(at_limit), CLAIMS)
        self.reject(over_limit)

    def test_signed_noncanonical_segments(self):
        header, body = segment(HEADER), segment(CLAIMS)
        self.reject(signed(header + b"=", body))
        self.reject(signed(header, body + b"!"))
        self.reject(signed(header, body + b"="))

    def test_strict_utf8_json_objects(self):
        for raw in (b"[]", b"null", b"{", b'{"a":"\xff"}'):
            self.reject(signed(b64(raw), segment(CLAIMS)))
            self.reject(signed(segment(HEADER), b64(raw)))
        self.reject(signed(segment(HEADER), b64(json.dumps(CLAIMS).encode("utf-16"))))

    def test_duplicate_header_key(self):
        raw = b'{"alg":"none","alg":"HS256"}'
        self.reject(signed(b64(raw), segment(CLAIMS)))

    def test_duplicate_claims_including_nested_and_escaped(self):
        for field in (b'"exp":0', br'"e\u0078p":0', b'"meta":{"k":1,"k":2}'):
            body = b"{" + field + b"," + json.dumps(CLAIMS).encode()[1:]
            self.reject(signed(segment(HEADER), b64(body)))

    def test_invalid_numbers_and_excessive_nesting(self):
        deep = b"[" * 1500 + b"0" + b"]" * 1500
        for value in (b"NaN", b"Infinity", b"-Infinity", b"1e9999", deep,
                      br'"\ud800"', br'{"\udfff":0}'):
            body = json.dumps(CLAIMS).encode()[:-1] + b',"extra":' + value + b"}"
            self.reject(signed(segment(HEADER), b64(body)))

    def test_depth_counts_the_outer_object(self):
        nested = 0
        for _ in range(31):
            nested = [nested]
        self.assertEqual(check(issue(extra=nested))["extra"], nested)
        self.reject(issue(extra=[nested]))

    def test_exp_required(self):
        self.reject(signed(segment(HEADER), segment({"iss": "issuer", "aud": "reader"})))

    def test_expiration_is_exclusive_even_with_skew(self):
        self.assertEqual(check(issue(exp=NOW + 1))["exp"], NOW + 1)
        self.reject(issue(exp=NOW), skew=10)
        self.reject(issue(exp=NOW - 1))

    def test_time_claims_require_nonnegative_integers(self):
        for name in ("exp", "nbf", "iat"):
            for value in (None, True, -1, str(NOW + 1), float(NOW + 1)):
                with self.subTest(name=name, value=value):
                    self.reject(issue(**{name: value}), skew=5)

    def test_not_before_boundary(self):
        token = issue(nbf=NOW + 5)
        self.assertEqual(check(token, skew=5)["nbf"], NOW + 5)
        self.reject(token, skew=4)

    def test_issued_at_boundary(self):
        token = issue(iat=NOW + 1)
        self.assertEqual(check(token, skew=1)["iat"], NOW + 1)
        self.reject(token)

    def test_issuer_required_and_exact(self):
        self.reject(signed(segment(HEADER), segment({"aud": "reader", "exp": NOW + 1})))
        for issuer in ("Issuer", "issuer ", None, ["issuer"]):
            self.reject(issue(iss=issuer))

    def test_audience_required_and_exact(self):
        self.reject(signed(segment(HEADER), segment({"iss": "issuer", "exp": NOW + 1})))
        for audience in ("readers", "Reader", ["writer", "Reader"]):
            self.reject(issue(aud=audience))

    def test_malformed_audience_invalidates_entire_array(self):
        for audience in (None, [], ["reader", None], [" ", "reader"], {"reader": True}):
            self.reject(issue(aud=audience))

    def test_key_type_and_minimum_size(self):
        for key in (b"", KEY[:-1]):
            self.reject(issue(key=key), key)
        self.reject(issue(), None)
        self.reject(issue(), KEY.decode("ascii"))

    def test_asymmetric_key_material_rejected(self):
        for prefix in (b"-----BEGIN PUBLIC KEY-----\n", b"ssh-rsa "):
            key = prefix + b"A" * 48
            self.reject(issue(key=key), key)

    def test_identity_configuration_cannot_disable_checks(self):
        for name, claim in (("issuer", "iss"), ("audience", "aud")):
            for value in ("", " ", None, 1):
                self.reject(issue(**{claim: value}), **{name: value})

    def test_invalid_clock_or_skew(self):
        for value in (-1, True, 0.5, "1", float("nan")):
            self.reject(issue(), now=value)
            self.reject(issue(), skew=value)

    def test_failures_do_not_expose_inputs(self):
        key = b"synthetic-key-for-error-checks-only"
        malformed = signed(segment(HEADER), b64(b"{"), key)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            for token in (malformed, issue(), "invalid\u2603"):
                with self.assertRaises(InvalidToken) as caught:
                    check(token, key)
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn(token, repr(caught.exception))
                self.assertNotIn(key.decode(), repr(caught.exception))
        self.assertEqual(output.getvalue(), "")
