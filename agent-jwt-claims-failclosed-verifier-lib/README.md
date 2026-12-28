# jwt_guard

Verify compact HS256 JWTs with Python 3.10+ and the standard library.
Supply a dedicated, randomly generated HMAC key of at least 32 bytes from
trusted configuration. Never use public key material or let a token choose the key.

```python
from jwt_guard import InvalidToken, verify

def can_read(token: str, secret: bytes) -> bool:
    try:
        claims = verify(token, secret, issuer="accounts", audience="catalog", skew=5)
    except InvalidToken:
        return False
    return claims.get("can_read") is True
```

- Tokens are limited to 8,192 ASCII characters with unpadded base64url segments.
  The header requires `alg` equal to `HS256` and permits only an optional `typ` of `JWT`.
  JSON allows up to 32 nested containers including the outer object.
  Duplicate keys are rejected at every depth.
- `iss` must match exactly. `aud` must match exactly or contain the expected
  audience in an array of nonblank strings.
- Use nonnegative integer Unix seconds. Required `exp` must be later than the
  current time. Optional `nbf` and `iat` may lead it by at most `skew` seconds
  (default zero). Omit `now` to use the system clock. Override it only in tests.
- Verification returns a claims dictionary or raises a generic `InvalidToken`.
  Keep tokens, keys and traceback locals out of logs.

Run `python3 -B -m unittest -v test_jwt_guard` to test.

## License

MIT/Apache-2.0 TBD owner selection
