"""Verify compact HS256 tokens with a single trusted symmetric key."""

import base64
import hmac
import json
import math
import time


MAX_TOKEN_SIZE = 8192
MAX_JSON_DEPTH = 32


class InvalidToken(ValueError):
    """The token or verification settings failed validation."""


def _encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _validate_json(value, depth=0):
    # JSON decoders can accept unpaired surrogates, nonfinite floats and deep trees.
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError
    elif isinstance(value, (dict, list)):
        if depth >= MAX_JSON_DEPTH:
            raise ValueError
        if isinstance(value, dict):
            for key in value:
                key.encode("utf-8")
            value = value.values()
        for item in value:
            _validate_json(item, depth + 1)


def _decode_object(segment):
    padded = segment + b"=" * (-len(segment) % 4)
    raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    if _encode(raw) != segment:
        raise ValueError
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(obj, dict):
        raise ValueError
    _validate_json(obj)
    return obj


def _authenticated_claims(token, secret):
    if type(token) is not str or len(token) > MAX_TOKEN_SIZE:
        raise ValueError
    if type(secret) is not bytes or len(secret) < 32:
        raise ValueError
    # Catch common cases of accidentally supplying an asymmetric key.
    key_prefixes = (b"-----BEGIN ", b"ssh-", b"ecdsa-", b"sk-ssh-", b"sk-ecdsa-")
    if secret.lstrip().startswith(key_prefixes):
        raise ValueError

    header, payload, signature = token.encode("ascii").split(b".")
    mac = hmac.digest(secret, header + b"." + payload, "sha256")
    if not hmac.compare_digest(_encode(mac), signature):
        raise ValueError

    # The header never selects a key or algorithm.
    allowed = ({"alg": "HS256"}, {"alg": "HS256", "typ": "JWT"})
    if _decode_object(header) not in allowed:
        raise ValueError
    return _decode_object(payload)


def _seconds(value):
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def _nonblank(value):
    return type(value) is str and bool(value.strip())


def verify(token: str, secret: bytes, *, issuer: str, audience: str,
           skew: int = 0, now: int | None = None) -> dict:
    """Return verified claims or raise InvalidToken. Skew never extends expiry."""
    try:
        claims = _authenticated_claims(token, secret)
        current = _seconds(int(time.time()) if now is None else now)
        latest = current + _seconds(skew)
        audiences = claims.get("aud")
        if isinstance(audiences, str):
            audiences = [audiences]

        if (
            _nonblank(issuer) and claims.get("iss") == issuer
            and _nonblank(audience)
            and isinstance(audiences, list)
            and all(_nonblank(item) for item in audiences)
            and audience in audiences
            and _seconds(claims.get("exp")) > current
            and _seconds(claims.get("nbf", 0)) <= latest
            and _seconds(claims.get("iat", 0)) <= latest
        ):
            return claims
    except (ValueError, OverflowError, RecursionError):
        pass
    # Raise outside the handler so parser errors cannot expose input via __context__.
    raise InvalidToken("invalid token")
