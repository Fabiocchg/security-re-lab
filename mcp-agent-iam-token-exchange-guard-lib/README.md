# Agent IAM Guard

A Python 3 standard-library guard for one MCP gateway. Each grant binds a
delegator and agent to one tool, one audience and an explicit set of scopes.

```python
import secrets
from agent_iam_guard import AgentIAMGuard, AgentPrincipal

guard = AgentIAMGuard(secrets.token_bytes(32), audience="mcp:files")
agent = AgentPrincipal("owner", "worker", {"files"}, {"read", "write"})
parent = guard.issue(agent, tool="files", scopes={"read", "write"}, ttl=60)
child = guard.exchange(parent, agent, scopes={"read"})
grant = guard.verify(child, agent, tool="files", required_scopes={"read"})
assert grant.scopes == {"read"}
```

Keep issuance and the signing key inside the trusted gateway. Use at least
32 random key bytes. Supply the current principal from authenticated identity
and policy, and derive the tool and required scopes from the actual operation.
Dispatch only after verification succeeds. A denial raises `GuardError`.

- The gateway accepts only its exact audience, `mcp` or a configured name
  such as `mcp:files`. Web and multi-audience grants fail.
- Exchange spends the parent. The child gets a fresh `jti`, a subset of the
  parent's scopes and the same expiry unless a shorter lifetime is requested.
- HMAC-SHA256 covers the version and base64url JSON payload. Claims are
  readable. Lifetimes are 1–300 seconds. Clock skew defaults to zero and
  allows up to 30 seconds. Verification requires `iat <= now + skew` and
  `now < exp + skew`. Exchange also requires `now < exp`.
- Share **one guard instance** across threads. Verification and exchange
  atomically spend each identifier once. The in-memory cache denies use when
  full (10,000 entries by default). Its protection ends on restart and does
  not span processes. Use a fresh key on restart or a shared atomic replay
  store for persistent or multi-process deployments.

Run the tests with `python3 -B -m unittest -q`.

<details>
<summary>MIT License</summary>

Copyright (c) 2026 Agent IAM Guard contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

</details>
