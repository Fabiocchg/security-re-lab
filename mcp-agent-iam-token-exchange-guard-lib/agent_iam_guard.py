"""Issue, attenuate and redeem single-use grants at one MCP gateway."""

import base64
from dataclasses import dataclass
import heapq
import hmac
import json
import re
import secrets
from threading import Lock
import time
from typing import FrozenSet, NamedTuple


class GuardError(ValueError):
    """The operation was denied. Never dispatch a tool on failure."""


def _require(condition, reason):
    if not condition:
        raise GuardError(reason)


def _name(value):
    _require(type(value) is str and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,63}", value),
             "invalid identifier")
    return value


def _names(values):
    _require(type(values) in (list, tuple, set, frozenset) and len(values) <= 64,
             "expected a bounded collection of names")
    names = frozenset(_name(value) for value in values)
    _require(len(names) == len(values), "duplicate name")
    return names


def _ttl(seconds):
    _require(type(seconds) is int and 1 <= seconds <= 300, "invalid lifetime")
    return seconds


class AgentPrincipal:
    """Current authorization supplied by the gateway's trusted identity layer."""

    delegator_id: str
    agent_id: str
    allowed_tools: FrozenSet[str]
    max_scopes: FrozenSet[str]

    def __post_init__(self):
        _name(self.delegator_id)
        _name(self.agent_id)
        object.__setattr__(self, "allowed_tools", _names(self.allowed_tools))
        object.__setattr__(self, "max_scopes", _names(self.max_scopes))


AgentPrincipal = dataclass(frozen=True)(AgentPrincipal)


class Grant(NamedTuple):
    delegator_id: str
    agent_id: str
    aud: str
    tool: str
    scopes: FrozenSet[str]
    iat: int
    exp: int
    jti: str


def _permissions(principal, tool, scopes):
    _require(type(principal) is AgentPrincipal, "invalid principal")
    _require(_name(tool) in principal.allowed_tools, "tool denied")
    requested = _names(scopes)
    _require(requested <= principal.max_scopes, "scopes exceed current policy")
    return requested


def _encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _payload(grant):
    fields = grant._asdict()
    fields["scopes"] = sorted(grant.scopes)
    return _encode(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii"))


class AgentIAMGuard:
    """Share one instance across all consumers of the same grants."""

    def __init__(self, signing_key, *, audience="mcp", skew=0, clock=time.time,
                 replay_capacity=10000):
        _require(type(signing_key) is bytes and len(signing_key) >= 32, "invalid signing key")
        _require(type(audience) is str and re.fullmatch(r"mcp(?::[a-z0-9][a-z0-9._-]{0,59})?", audience),
                 "expected an MCP audience")
        _require(type(skew) is int and 0 <= skew <= 30, "invalid clock skew")
        _require(callable(clock), "invalid clock")
        _require(type(replay_capacity) is int and replay_capacity > 0, "invalid replay capacity")
        self._signing_material = signing_key
        self._audience = audience
        self._skew = skew
        self._clock = clock
        self._capacity = replay_capacity
        self._used = set()
        self._deadlines = []
        self._last = 0
        self._lock = Lock()

    def _now(self):
        value = self._clock()
        _require(type(value) in (int, float) and 0 <= value < 2**63, "invalid time")
        return int(value)

    def _mac(self, head):
        return _encode(hmac.digest(self._signing_material, head.encode("ascii"), "sha256"))

    def _mint(self, principal, tool, scopes, issued, expires):
        grant = Grant(principal.delegator_id, principal.agent_id, self._audience,
                      tool, scopes, issued, expires, secrets.token_hex(16))
        head = "v1." + _payload(grant)
        return head + "." + self._mac(head)

    def issue(self, principal, *, tool, scopes, ttl=60):
        """Mint one tool-specific grant within the principal's current policy."""
        requested = _permissions(principal, tool, scopes)
        now = self._now()
        return self._mint(principal, tool, requested, now, now + _ttl(ttl))

    def _open(self, compact, principal):
        _require(type(compact) is str and len(compact) <= 8192 and compact.isascii(),
                 "invalid grant")
        head, dot, mac = compact.rpartition(".")
        _require(dot and head.startswith("v1.") and hmac.compare_digest(self._mac(head), mac),
                 "invalid grant signature")
        body = head[3:]
        try:
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            fields = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise GuardError("invalid payload") from None

        _require(type(fields) is dict and fields.keys() == set(Grant._fields), "invalid claims")
        _require(fields["aud"] == self._audience, "wrong audience")
        fields["scopes"] = _permissions(principal, fields["tool"], fields["scopes"])
        grant = Grant(**fields)
        _require(grant.delegator_id == principal.delegator_id and grant.agent_id == principal.agent_id,
                 "wrong principal")
        _require(type(grant.jti) is str and re.fullmatch("[0-9a-f]{32}", grant.jti), "invalid jti")
        _require(type(grant.iat) is int and type(grant.exp) is int and grant.iat >= 0,
                 "invalid timestamps")
        _ttl(grant.exp - grant.iat)
        # A single wire representation also rules out duplicate JSON keys.
        _require(_payload(grant) == body, "noncanonical payload")
        return grant

    def _check_use(self, grant):
        # Keep the lock until _remember records the spent identifier.
        now = self._now()
        _require(now >= self._last, "clock moved backwards")
        _require(grant.iat <= now + self._skew and now < grant.exp + self._skew,
                 "grant outside validity window")
        self._last = now
        while self._deadlines and self._deadlines[0][0] <= now:
            _, expired = heapq.heappop(self._deadlines)
            self._used.remove(expired)
        _require(grant.jti not in self._used, "grant already spent")
        _require(len(self._used) < self._capacity, "replay cache full")
        return now

    def _remember(self, grant):
        self._used.add(grant.jti)
        heapq.heappush(self._deadlines, (grant.exp + self._skew, grant.jti))

    def verify(self, compact, principal, *, tool, required_scopes):
        """Authorize one operation and spend the grant before returning its claims."""
        grant = self._open(compact, principal)
        _require(_name(tool) == grant.tool, "wrong tool")
        _require(_names(required_scopes) <= grant.scopes, "insufficient scopes")
        with self._lock:
            self._check_use(grant)
            self._remember(grant)
        return grant

    def exchange(self, compact, principal, *, scopes, ttl=None):
        """Spend the parent for one child with the same identity, tool and audience."""
        parent = self._open(compact, principal)
        requested = _names(scopes)
        _require(requested <= parent.scopes, "scope widening denied")
        with self._lock:
            now = self._check_use(parent)
            issued = max(now, parent.iat)
            expires = parent.exp if ttl is None else issued + _ttl(ttl)
            _require(issued < expires <= parent.exp, "invalid child lifetime")
            child = self._mint(principal, parent.tool, requested, issued, expires)
            self._remember(parent)
            return child
