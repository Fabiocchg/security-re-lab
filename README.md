# Security RE Lab

<!-- CI badge placeholder
[![CI](https://github.com/OWNER/security-re-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/security-re-lab/actions/workflows/ci.yml)
-->

**Inspect a binary without running it.** This zero-dependency Python CLI checks a local Rules of Engagement (RoE) grant, verifies the approved bytes, then prints one JSON receipt with header fields, SHA-256 and Shannon entropy. Authorization fails closed. A refusal reveals only a status, a stop flag and a reason.

[Inspector](sec_lab.py) · [Synthetic grant](fixtures/roe.json) · [19 tests](test_sec_lab.py) · [CI workflow](.github/workflows/ci.yml) · [MIT license](LICENSE)

## Try an approval and a refusal

Use Python 3.11+ on a local POSIX filesystem with `O_NOFOLLOW`. Run this from the repository root in a POSIX shell. The function changes directories only inside a subshell.

```sh
review_elf_fixture() (
  cd fixtures || exit 1
  python3 -IBS ../sec_lab.py \
    --case CASE-000017 --reviewer "$1" \
    --roe-sha256 7dca7593d883543a5eeab32f4d6d84a4d278200db3b6d6cab0341070e525824b \
    --sha256 449f45390407393c5a94e3670904598537b98b86b398d563479083832eea0269 \
    evidence-000001.bin
)
review_elf_fixture R-0012
```

With the grant in force, exit **0** gives `STATIC_ONLY` and `STOP=0`. The 140-byte fixture has a 32-bit little-endian ELF header and **1.294406 bits per byte** of entropy. The receipt also records both hashes and the check time.

Change only the reviewer in the same shell.

```sh
review_elf_fixture R-1111
```

Exit **2** comes before the inspector reads any artifact metadata.

```json
{"FIRST_FAIL": "SCOPE", "STOP": 1, "status": "HOLD"}
```

The sample grant covers three inert fixtures from 2026-12-15 00:00 UTC until **2027-12-15 00:00 UTC** (exclusive). Outside this window the approved example returns `WINDOW`. The offline tests use a fixed clock.

## What the inspector verifies

| Check | What must hold |
| --- | --- |
| Before artifact access | The pinned `roe.json` fits in 4 KiB, has exactly the required fields and grants this reviewer static review of this redacted copy for this case and time. |
| Before analysis | One `evidence-NNNNNN.bin` basename, a regular file with one link, at most 64 MiB, stable identity and metadata across the read, and a matching full SHA-256. |
| Before releasing results | The grant hash and UTC window still match. The same recheck runs just before reading the artifact bytes. |

String previews require both `allow_strings: true` and `--strings`. They cover the first 64 KiB and show up to 16 printable ASCII runs of at least four bytes, each clipped to 80 characters. Treat previews as sensitive, untrusted text.

## Security model and non-goals

- Get the grant and artifact hashes from independent, authenticated records. Confirm permission, reviewer identity, redaction and revocation status separately. The CLI trusts the local clock. It cannot authenticate people or check remote revocation.
- Keep real evidence and receipts outside the repository. Use a trusted local directory without concurrent writers. Metadata checks do not lock files. Stop on any nonzero exit, missing receipt or discrepancy.
- ELF, Mach-O and PE fields identify header patterns only. A universal Mach-O table is a candidate. Unknown or truncated data can still pass authorization. Neither a header nor entropy establishes safety or executability.
- The inspector never executes a sample, contacts a service or writes a report.

## Run the offline suite

```sh
python3 -IBS -m unittest discover -s . -p 'test_sec_lab.py' -v
```

The suite covers all three formats, changed grants and files, expiry during review, link refusal and preview bounds. CI targets Python 3.11 and 3.14 and checks tracked paths and bytes for private data.

## AI Agent and MCP Security Modules

Every module below is offline-first and uses only the Python standard library (plus Rust in `pre-install-gate/rust-gate` and `skill-forge-cli/rust`):

### Core gates and tooling
- `pre-install-gate/` — static Python and Rust gate for agent skills and MCP configurations
- `static-triage-v2/` — offline static binary triage helpers
- `skill-forge-cli/` — offline skill validation and packaging CLI
- `dual-gate-runner/` — two-stage offline gate runner
- `quarantine-runner/` — isolated quarantine execution helper

### MCP and LLM runtime guards
- `mcp-firewall-proxy/` — fail-closed MCP request and response guard
- `mcp-schema-fuzz-tester/` — offline MCP tool schema fuzzing harness
- `mcp-supply-chain-manifest-signer/` — integrity checks for MCP manifests
- `llm-tool-arg-schema-validator-lib/` — strict tool argument schema validation
- `local-llm-output-policy-filter/` — fail-closed local model output policy filter
- `mcp-tool-rugpull-live-diff-guard/` — SHA-256 tool pinning and live rug-pull drift guard
- `mcp-agent-iam-token-exchange-guard-lib/` — fail-closed agent IAM token-exchange policy guard

### Defensive parser and input guards
- `agent-unicode-trojan-source-scanner-lib/` — bidirectional and invisible Unicode scanner
- `agent-jwt-claims-failclosed-verifier-lib/` — fail-closed JWT claim verification
- `agent-json-depth-bomb-guard-lib/` — bounded JSON nesting depth guard
- `agent-xml-xxe-bomb-guard-lib/` — XML entity and expansion guard
- `agent-markdown-xss-link-sanitizer-lib/` — safe Markdown link and XSS sanitizer
