import base64
from concurrent.futures import ThreadPoolExecutor
import hmac
import json
import secrets
from threading import Barrier
import unittest

from agent_iam_guard import AgentIAMGuard, AgentPrincipal, GuardError


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.material = secrets.token_bytes(32)
        self.guard = self.gateway()
        self.principal = AgentPrincipal("owner", "worker", {"files", "search"},
                                        {"read", "write", "list"})

    def gateway(self, **options):
        options.setdefault("clock", lambda: self.now)
        return AgentIAMGuard(self.material, **options)

    def issue(self, scopes=("read",), ttl=60):
        return self.guard.issue(self.principal, tool="files", scopes=scopes, ttl=ttl)

    def verify(self, compact, principal=None, tool="files", required=("read",)):
        return self.guard.verify(compact, principal or self.principal, tool=tool,
                                 required_scopes=required)

    def sign(self, raw):
        # Sign independently so even malformed inputs reach the claims checks.
        head = "v1." + encode(raw)
        return head + "." + encode(hmac.digest(self.material, head.encode(), "sha256"))

    def signed(self, **changes):
        claims = dict(delegator_id="owner", agent_id="worker", aud="mcp",
                      tool="files", scopes=["read"], iat=1000, exp=1060,
                      jti=secrets.token_hex(16))
        claims.update(changes)
        return self.sign(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())

    def test_principal_freezes_input_collections(self):
        tools, scopes = ["files"], {"read"}
        principal = AgentPrincipal("owner", "worker", tools, scopes)
        tools.append("search")
        scopes.add("write")
        self.assertEqual(principal.allowed_tools, frozenset({"files"}))
        self.assertEqual(principal.max_scopes, frozenset({"read"}))
        with self.assertRaises(AttributeError):
            principal.agent_id = "other"

    def test_bad_identities_and_ambiguous_permissions(self):
        for args in [("", "a", [], []), ("u", " a", [], []), ("u", "a", "files", []),
                     ("u", "a", [], "read"), ("u", "a", ["*"], []),
                     ("u", "a", [], ["read", "read"]), ("u", "a", [], [None])]:
            with self.subTest(args=args), self.assertRaises(GuardError):
                AgentPrincipal(*args)

    def test_configuration_rejects_weak_keys_and_unsafe_limits(self):
        for material in [None, bytes(31), "x" * 32, bytearray(32)]:
            with self.assertRaises(GuardError):
                AgentIAMGuard(material)
        for options in [dict(audience="web"), dict(audience="mcp:"),
                        dict(skew=-1), dict(skew=31), dict(skew=True),
                        dict(replay_capacity=0), dict(clock=None)]:
            with self.subTest(options=options), self.assertRaises(GuardError):
                self.gateway(**options)

    def test_compact_round_trip_and_independent_mac(self):
        compact = self.issue(["write", "read"])
        version, body, mac = compact.split(".")
        self.assertEqual(version, "v1")
        self.assertNotIn("=", compact)
        self.assertEqual(mac, encode(hmac.digest(self.material, ("v1." + body).encode(), "sha256")))
        grant = self.verify(compact)
        self.assertEqual((grant.delegator_id, grant.agent_id, grant.aud, grant.tool),
                         ("owner", "worker", "mcp", "files"))
        self.assertEqual(grant.scopes, {"read", "write"})
        self.assertEqual((grant.iat, grant.exp), (1000, 1060))
        self.assertRegex(grant.jti, "^[0-9a-f]{32}$")
        self.assertNotEqual(grant.jti, self.verify(self.issue()).jti)

    def test_issue_enforces_policy(self):
        for tool, scopes in [("admin", []), ("files", ["read", "admin"]),
                             ("files", "read"), ("files", ["read", "read"])]:
            with self.subTest(tool=tool, scopes=scopes), self.assertRaises(GuardError):
                self.guard.issue(self.principal, tool=tool, scopes=scopes)

    def test_invalid_lifetimes_and_clock(self):
        for ttl in [0, -1, 301, True, 1.5, None]:
            with self.subTest(ttl=ttl), self.assertRaises(GuardError):
                self.issue(ttl=ttl)
        for self.now in [-1, True, float("nan"), float("inf")]:
            with self.assertRaises(GuardError):
                self.issue()

    def test_both_identities_must_match(self):
        compact = self.issue()
        for owner, worker in [("other", "worker"), ("owner", "other")]:
            stranger = AgentPrincipal(owner, worker, {"files"}, {"read"})
            with self.assertRaises(GuardError):
                self.verify(compact, stranger)
            with self.assertRaises(GuardError):
                self.guard.exchange(compact, stranger, scopes=[])
        self.verify(compact)

    def test_revocation_applies_to_verify_and_exchange(self):
        compact = self.issue(["read", "write"])
        for tools, scopes in [([], ["read", "write"]), (["files"], ["read"])]:
            current = AgentPrincipal("owner", "worker", tools, scopes)
            with self.assertRaises(GuardError):
                self.verify(compact, current)
            with self.assertRaises(GuardError):
                self.guard.exchange(compact, current, scopes=["read"])

    def test_wrong_operation_cannot_spend_grant(self):
        compact = self.issue()
        for tool, scopes in [("search", ["read"]), ("files", ["read", "write"]),
                             ("files", "read")]:
            with self.assertRaises(GuardError):
                self.verify(compact, tool=tool, required=scopes)
        self.verify(compact)

    def test_distinct_mcp_gateways_with_same_key_are_isolated(self):
        other = self.gateway(audience="mcp:archive")
        compact = other.issue(self.principal, tool="files", scopes=["read"])
        with self.assertRaises(GuardError):
            self.verify(compact)
        with self.assertRaises(GuardError):
            self.guard.exchange(compact, self.principal, scopes=[])
        other.verify(compact, self.principal, tool="files", required_scopes=["read"])

    def test_valid_mac_does_not_authorize_web_or_mixed_audiences(self):
        for audience in ["web", "MCP", "mcp ", "mcp.web", ["web", "mcp"], None]:
            compact = self.signed(aud=audience)
            with self.subTest(audience=audience), self.assertRaises(GuardError):
                self.verify(compact)
            with self.assertRaises(GuardError):
                self.guard.exchange(compact, self.principal, scopes=[])

    def test_mac_covers_payload_and_version(self):
        compact = self.issue()
        version, body, mac = compact.split(".")
        other_body = self.issue(["write"]).split(".")[1]
        changed = ("A" if mac[0] != "A" else "B") + mac[1:]
        for parts in [(version, other_body, mac), (version, body, changed), ("v2", body, mac)]:
            with self.assertRaises(GuardError):
                self.verify(".".join(parts), required=[])
        self.material = secrets.token_bytes(32)
        with self.assertRaises(GuardError):
            self.verify(self.signed())

    def test_malformed_envelopes_fail_closed(self):
        compact = self.issue()
        for value in [None, b"", "", "x" * 9000, compact + "=", compact + ".",
                      compact + "\n", compact[:-1], "\u2603" + compact]:
            with self.assertRaises(GuardError):
                self.verify(value)

    def test_rejects_signed_noncanonical_or_malformed_json(self):
        body = self.signed().split(".")[1]
        raw = base64.urlsafe_b64decode(body + "==")
        for value in [b"{}", b"[]", b"\xff", b"{", b" " + raw,
                      b'{"aud":"web",' + raw[1:], b"[" * 2000 + b"]" * 2000]:
            with self.assertRaises(GuardError):
                self.verify(self.sign(value))

    def test_signed_claim_types_and_bounds_are_checked(self):
        for changes in [dict(extra=1), dict(tool=[]), dict(scopes="read"),
                        dict(scopes=["read", "read"]), dict(scopes=["admin"]),
                        dict(jti=""), dict(jti=["x"]),
                        dict(exp=1060.0), dict(iat=1000, exp=1000),
                        dict(exp=1301), dict(iat=999.5)]:
            with self.subTest(changes=changes), self.assertRaises(GuardError):
                self.verify(self.signed(**changes), required=[])
        self.now = 1
        with self.assertRaises(GuardError):
            self.verify(self.signed(iat=True, exp=100))

    def test_future_issue_time_skew_boundary(self):
        self.guard = self.gateway(skew=3)
        compact = self.issue()
        parent = self.issue()
        self.now = 996
        with self.assertRaises(GuardError):
            self.verify(compact)
        with self.assertRaises(GuardError):
            self.guard.exchange(parent, self.principal, scopes=[])
        self.now = 997
        self.verify(compact)
        child = self.guard.exchange(parent, self.principal, scopes=["read"])
        self.assertEqual(self.verify(child).iat, 1000)

    def test_expiry_is_exclusive_including_skew(self):
        compact = self.issue()
        self.now = 1060
        with self.assertRaises(GuardError):
            self.verify(compact)
        self.guard = self.gateway(skew=3)
        self.now = 1062
        self.verify(compact)
        self.now = 1063
        with self.assertRaises(GuardError):
            self.verify(self.signed())

    def test_exchange_preserves_context_and_cuts_lifetime(self):
        parent = self.signed(scopes=["read", "write"], jti="a" * 32)
        self.now = 1010
        child = self.guard.exchange(parent, self.principal, scopes=["read"], ttl=15)
        grant = self.verify(child)
        self.assertEqual(grant.scopes, {"read"})
        self.assertEqual((grant.iat, grant.exp), (1010, 1025))
        self.assertNotEqual(grant.jti, "a" * 32)
        with self.assertRaises(GuardError):
            self.verify(parent)
        with self.assertRaises(GuardError):
            self.guard.exchange(parent, self.principal, scopes=[])

    def test_cannot_regain_dropped_scopes_even_with_principal_authority(self):
        parent = self.issue(["read", "write"])
        child = self.guard.exchange(parent, self.principal, scopes=["read"])
        with self.assertRaises(GuardError):
            self.guard.exchange(child, self.principal, scopes=["read", "write"])
        with self.assertRaises(GuardError):
            self.guard.exchange(child, self.principal, scopes=["list"])
        self.verify(child)

    def test_equal_and_empty_subsets_retain_original_deadline(self):
        parent = self.issue()
        self.now += 20
        child = self.guard.exchange(parent, self.principal, scopes=["read"])
        last = self.guard.exchange(child, self.principal, scopes=[])
        with self.assertRaises(GuardError):
            self.verify(last)
        grant = self.verify(last, required=[])
        self.assertEqual((grant.scopes, grant.exp), (frozenset(), 1060))

    def test_exchange_cannot_extend_or_revive_parent(self):
        self.guard = self.gateway(skew=5)
        parent = self.issue()
        self.now = 1059
        for ttl in [2, 0, True]:
            with self.assertRaises(GuardError):
                self.guard.exchange(parent, self.principal, scopes=[], ttl=ttl)
        self.now = 1060
        with self.assertRaises(GuardError):
            self.guard.exchange(parent, self.principal, scopes=[])
        self.verify(parent)

    def test_verification_spends_for_both_operations(self):
        compact = self.issue()
        self.verify(compact)
        with self.assertRaises(GuardError):
            self.verify(compact)
        with self.assertRaises(GuardError):
            self.guard.exchange(compact, self.principal, scopes=[])

    def test_replay_key_is_jti_not_serialized_bytes(self):
        self.verify(self.signed(jti="b" * 32))
        with self.assertRaises(GuardError):
            self.verify(self.signed(jti="b" * 32, exp=1090))

    def test_competing_verification_and_exchange_yield_one_success(self):
        compact = self.issue()
        start = Barrier(8)

        def attempt(index):
            start.wait(timeout=5)
            try:
                if index % 2:
                    self.verify(compact)
                else:
                    self.guard.exchange(compact, self.principal, scopes=[])
                return True
            except GuardError:
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(8))), 1)

    def test_cache_keeps_live_entries_through_skew_and_fails_closed_when_full(self):
        self.guard = self.gateway(skew=2, replay_capacity=1)
        first, second = self.issue(ttl=1), self.issue()
        self.verify(first)
        self.now = 1002
        with self.assertRaises(GuardError):
            self.verify(second)
        with self.assertRaises(GuardError):
            self.verify(first)
        self.now = 1003
        self.verify(second)

    def test_clock_rollback_cannot_reopen_pruned_grant(self):
        first = self.issue(ttl=1)
        self.verify(first)
        self.now += 2
        self.verify(self.issue())
        self.now -= 2
        with self.assertRaises(GuardError):
            self.verify(first)
