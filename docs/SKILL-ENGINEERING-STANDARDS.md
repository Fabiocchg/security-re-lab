# Skill Engineering Standards: Rust, Python, POSIX Shell

*2026-12-21, updated 2026-12-22 · for new skills and CLIs in `security-re-lab` and its private companion repo*

**In one breath:** this is the bar every new skill or command-line tool must clear before merge. It is taken from what the existing security tools already do, so a new tool in any of the three languages fails closed the same way.

**Labels.** **[Fact]**: the code holds this today, cited as `file:line`. **[Proposed]**: a new rule that no code holds yet. **[Inference]**: a conclusion drawn from the facts. `SRL` is `security-re-lab` (HEAD `b42da2a`). `COMPANION` is a private companion repo, cited without file names. Line numbers were read on 2026-12-20, except those for `.gitignore` and `ci.yml`, which were read on 2026-12-22. `skill-forge-cli/` was still being written on 2026-12-20, so this file cites only that tool's test contract.

1. [Standing owner rules](#1-standing-owner-rules)
2. [Invariants the code already holds](#2-invariants-the-code-already-holds)
3. [Choosing the language](#3-choosing-the-language)
4. [Paths, symlinks and environment secrets](#4-paths-symlinks-and-environment-secrets)
5. [Output contract](#5-output-contract)
6. [Offline tests](#6-offline-tests)
7. [SHA-256 pinning](#7-sha-256-pinning)
8. [Gaps found in the existing code](#8-gaps-found-in-the-existing-code)
9. [Pre-merge checklist](#9-pre-merge-checklist)
10. [Toolchain baseline](#10-toolchain-baseline)
11. [Appendix: tested reference files](#appendix-tested-reference-files)

## 1. Standing owner rules

### R1: `eval_exec` is BLOCK in every file (owner decision, 2026-12-20)

- **[Fact]** `SRL/pre-install-gate/skill_gate.py:57-58` defines the rule. Lines `:231-232` apply it to the NFKC-normalised bytes (`:139-141`) of every file, whatever its extension or execute bit. Lines `:238-239` also block Python bytecode that names `exec` or `eval`. `pre-install-gate/README.md:24` says that docs quoting the pattern block too, and `test_skill_gate_hardening.py:115` tests the rule.
- **Rule:** never propose or make a REVIEW downgrade for docs, data or non-executable files. A doc-triggered BLOCK is resolved by manual review, never by changing the rule.
- **Why:** a `.txt` file, or one without the execute bit, can still be fed to an interpreter (comment at `skill_gate.py:231`). The owner saw the false-positive cost, the hookify plugin going from REVIEW to BLOCK on the real corpus, and chose to keep BLOCK.
- **What it means for authors [Fact, checked by probe on 2026-12-20]:** a POSIX wrapper with a line that starts `exec tool "$@"` gets `eval_exec` BLOCK. Write wrappers without the `exec` builtin (§4.3).
- **This file also blocks [Fact, 2026-12-21]:** it names risky commands, so a gate scan of `docs/` gives BLOCK, from `pipe_to_shell` and `hidden_secret_read` rather than `eval_exec`. The `pipe_to_shell` hit is the "Never" row in §3: within 80 characters of the word `eval`, a Markdown backtick comes right before `curl`, and the gate reads that like shell command substitution. That BLOCK is expected and is cleared by manual review, the same way as R1.

### R2: agents never re-seal pins [Proposed]

This follows from COMPANION's rule that a new manifest or a changed auditor "needs separate review". No agent writes `pins.sha256` or a `PIN` / `PIN_SHA` constant. Agents report drift and may propose a reseal; the owner does the reseal (§7).

## 2. Invariants the code already holds

Everything in this section is **[Fact]**.

**Inputs and refusals**

| Rule | Evidence |
|---|---|
| A refusal is a fixed UPPER_SNAKE code. Untrusted input never appears in an error. | SRL `sec_lab.py:30-31`, `:268`; `static-triage-v2/re_triage.py:254-260`; COMPANION |
| Argument errors never print argparse's usage text or exit with argparse's code. | `sec_lab.py:39-41`; `skill_gate.py:318-319` maps them to 4 |
| Options can't be abbreviated, every value must fullmatch an allowlist regex, and a repeated flag is refused. | `sec_lab.py:45`, `:49-58`; COMPANION |
| JSON input with duplicate keys is refused, and the key set must be exact. | `sec_lab.py:91-94`, `:126-129`; COMPANION (also refuses floats and NaN) |
| An input value is echoed only after it passed fullmatch. | `sec_lab.py:54`, then `:254` |
| Authority is pinned, then rechecked before the read and again before release. | `sec_lab.py:117-120`, `:145-155`, `:248`, `:260` |

**Filesystem**

| Rule | Evidence |
|---|---|
| lstat first. Accept only a regular file with exactly one link, under a size cap. Open it with `O_NOFOLLOW \| O_NONBLOCK`, compare its identity before and after the read, and read `size+1` bytes to catch growth. | `sec_lab.py:67-88`; COMPANION (also refuses NUL bytes and requires UTF-8) |
| Walk directories relative to an open descriptor (`dir_fd`), opening every component with `O_NOFOLLOW`. Refuse `..`. | `re_triage.py:142-186`; COMPANION (opens from `/` one component at a time) |
| Names must match `[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}`, and a deny list refuses key and credential file names. | COMPANION |
| Entries, depth and bytes all have hard caps. | `re_triage.py:23-27` (256 entries, 12 levels, 16 MiB); `skill_gate.py:24` (512 files, 16 MiB each); COMPANION (12 levels, 256 entries, 8 MiB) |
| The gate never follows a symlink. A link that escapes the root is BLOCK, an internal link is REVIEW, and pipes, sockets and devices are BLOCK. | `skill_gate.py:153-213` |
| Archives are read in memory and never extracted. Member names may not contain `\` or `:`, and no path part may be empty, `.` or `..`. | `re_triage.py:106-139`; `test_re_triage.py:168-173` makes `extract` and `extractall` fail |
| A write is exclusive, never follows a link, is read-only and is verified: `O_CREAT \| O_EXCL \| O_NOFOLLOW`, mode `0o400`, `fsync`, read-back, folder `0o500`, and a content-addressed folder name. | COMPANION |
| Imports come only from the trusted checkout, never from the evidence directory. | `re_triage.py:17-21`; `skill_gate.py:19-22` |

**Process, environment, network**

| Rule | Evidence |
|---|---|
| Python runs isolated with `-I -B` (`-IBS` in SRL). | SRL `README.md:18`, `:63`; `.github/workflows/ci.yml:23`, `:91`; COMPANION |
| A child process gets an absolute interpreter path, `env={}`, closed stdin, a 15 s timeout and `check=False`. | COMPANION |
| No tool reads environment variables. | Searching the seven Python tools for `environ` and `getenv` on 2026-12-20 found nothing |
| The only network use is a loopback TCP connect with a 1 s timeout. | COMPANION; its policy sets `network_calls=0` |
| In the skills it scans, the gate blocks hidden reads of `~/.ssh`, `.env` files and keychains. | `skill_gate.py:59-67`, `:241-245` |

**Output**

| Rule | Evidence |
|---|---|
| A run prints one JSON object with `sort_keys=True`. | `sec_lab.py:269`; `re_triage.py:252`, `:259`; `skill_gate.py:323`, `:333`; COMPANION |
| Bytes that get hashed are canonical: sorted keys, compact separators, `allow_nan=False`. | COMPANION |
| The `exit_code` in the JSON equals the process exit code. | `skill_gate.py:292-296`; `test_skill_gate.py:163-166` |
| A tool never exits 1. Any crash, even mid-print, becomes the tool's error code. | `skill_gate.py:308-338`; `test_skill_gate_hardening.py:144-158`; `sec_lab.py:264-270` |
| A broken pipe can't turn into exit 120. | `skill_gate.py:299-305` |
| The order is deterministic: directory walks and items are sorted. | `skill_gate.py:186`, `:268`, `:291`; `re_triage.py:191`, `:217`; COMPANION |
| Triage output leaves out matched indicator text and paths. | `static-triage-v2/README.md:36` |
| The skill-forge-cli test contract, still under construction: stderr stays empty, the output is exactly one line, secret markers and home paths are rejected even inside examples, and the input is never echoed. | `skill-forge-cli/test_skill_forge.py:26-29`, `:76-93` |

**Pinning, repo hygiene, CI**

| Rule | Evidence |
|---|---|
| Each folder has a `pins.sha256` in `shasum -a 256` format with relative paths. It covers the source, tests, README/RESULT, synthetic fixtures and published samples. | COMPANION root and subfolder manifests, all OK on 2026-12-20 |
| The consumer holds the manifest's own digest, so a changed manifest selects no files. | COMPANION, with a test |
| An external tool that gets executed is pinned by source digest before it runs. | COMPANION |
| Drift is reported as a state, counts and the failed relative paths, and it forces exit 2. | COMPANION |
| The skill digest is domain-separated: `skill-v1\0`, then sorted paths, each with its file's SHA-256. | `re_triage.py:189-193` |
| Git ignores everything by default. It then allows four public folders (`pre-install-gate/`, `static-triage-v2/`, `skill-forge-cli/`, `docs/`) and named files elsewhere. Inside the allowed folders it still ignores local settings, receipts, caches, build output, internal review notes and local secrets. | SRL `.gitignore:1-2`, `:3-10`, `:12-27`, `:29-41` |
| CI uses a read-only token, keeps no credentials, and scans every tracked path and blob for home paths, account names, private IPs, secret markers and one private name stored only as a hash. Known harmless lines are allowed one by one, by exact text, file and rule. | SRL `ci.yml:4-5`, `:17`, `:21-89` |
| Time can be injected, and the tests freeze it. | `sec_lab.py:110-114`; `test_sec_lab.py:38` |

## 3. Choosing the language

**[Proposed]** Python is the default. Move to Rust only when a trigger has been measured. Shell only wraps.

| | POSIX `sh` | Python 3.11+, stdlib only | Rust, `std` only |
|---|---|---|---|
| **Use for** | A thin wrapper or glue around one tool | Every skill, gate and verifier; every current tool is Python | A measured hot path, or a single static binary |
| **Pick when all of these hold** | ≤ 40 lines. Handles arguments only, never file contents. Prints only fixed literal JSON. Calls exactly one tool. | Each input ≤ 64 MiB (`sec_lab.py:16`) and ≤ 512 files (`skill_gate.py:24`). A run on the real corpus takes ≤ 10 s. | Python measured > 10 s on the real corpus after one profiling pass; or an input > 64 MiB; or a host without a guaranteed Python 3.11+; or a long-running process |
| **Move up when** | It needs variable JSON, a regex over file contents, arrays, or a second tool | A Rust trigger has been measured, not guessed | No higher tier |
| **Never** | `eval`; `exec` at line start (R1); `source` of a downloaded file; `curl` or `wget` piped into a shell | Third-party imports, `eval`, `exec`, `pickle`, `shell=True` | Crates outside `std` without owner approval, `build.rs`, `unsafe` |
| **Build and run** | `sh file`, checked with `dash` and `shellcheck -s sh` | `python3 -IBS tool.py` | `cargo build --offline --locked` with an empty `[dependencies]` |

**[Inference]** The 64 MiB and 512-file thresholds reuse caps the code already enforces. The 40-line and 10 s thresholds are new judgement calls.

## 4. Paths, symlinks and environment secrets

**[Proposed]** These five rules generalise §2.

1. A path from outside is one relative path of at most 12 parts, and each part fullmatches `[A-Za-z0-9][A-Za-z0-9_.-]{0,95}`. Absolute paths, `..`, `.`, empty parts, dot-files and a leading `-` are refused before any filesystem call.
2. Open one part at a time with `O_NOFOLLOW`. Refuse symlinks, hard links (`nlink != 1`) and anything that isn't a regular file, and cap the size. Compare the device and inode of the open file with the lstat taken before opening, and read `limit+1` bytes.
3. A tool reads no environment variable. A value it needs comes as a validated argument or a constant. Secrets never come from the environment or the command line.
4. A child process gets an empty environment, an absolute program path, closed stdin and a timeout.
5. A refusal is a fixed code. It never contains the path, a variable or the exception text.

Inside `security-re-lab`, reuse `sec_lab.read_local` and `sec_lab.fingerprint`, as `re_triage.py` already does, instead of copying the code below.

### 4.1 Python

This is an excerpt of `safe_io.py` (full file in the [appendix](#appendix-tested-reference-files)).

```python
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")  # no '', '.', '..' or dotfiles
NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class Hold(Exception):
    """Fixed refusal code. Never put input text in it (sec_lab.py:30-31)."""


def safe_read(root, rel, limit=1 << 20):
    """Read ROOT/REL. ROOT is a trusted constant; every REL component is opened with O_NOFOLLOW."""
    parts = rel.split("/")
    if len(parts) > 12 or not all(NAME.fullmatch(p) for p in parts):
        raise Hold("PATH")
    try:
        fd = os.open(root, NOFOLLOW | os.O_DIRECTORY)
    except OSError:
        raise Hold("FILE") from None
    try:
        for part in parts[:-1]:
            child = os.open(part, NOFOLLOW | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        before = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
            raise Hold("FILE")
        with os.fdopen(os.open(parts[-1], NOFOLLOW, dir_fd=fd), "rb") as stream:
            opened = os.fstat(stream.fileno())
            data = stream.read(limit + 1)
    except OSError:
        raise Hold("FILE") from None
    finally:
        os.close(fd)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino) or len(data) != before.st_size:
        raise Hold("CHANGED")
    return data


def run_child(argv, timeout=15):
    """Absolute program, empty env, no stdin, hard timeout."""
    if not os.path.isabs(argv[0]):
        raise Hold("PROGRAM")
    return subprocess.run(argv, env={}, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout, check=False)
```

### 4.2 Rust

This is an excerpt of `safe_io.rs`. `std` has no `openat`, so each part is checked with lstat instead, and the `ponytail:` comment names the race this leaves open.

```rust
#[cfg(target_os = "macos")]
const NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004; // <sys/fcntl.h> O_NOFOLLOW | O_NONBLOCK
#[cfg(not(target_os = "macos"))]
compile_error!("set O_NOFOLLOW | O_NONBLOCK from this target's fcntl.h (x86_64 and aarch64 Linux differ)");

/// Fixed refusal code. Never carries input text.
#[derive(Debug, PartialEq)]
pub struct Hold(pub &'static str);

fn valid(part: &str) -> bool {
    let b = part.as_bytes();
    !b.is_empty() && b.len() <= 96 && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c))
}

pub fn safe_read(root: &Path, rel: &str, limit: u64) -> Result<Vec<u8>, Hold> {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() > 12 || !parts.iter().all(|p| valid(p)) {
        return Err(Hold("PATH"));
    }
    // ponytail: components are lstat-checked, not openat-pinned, so a concurrent writer can race a
    // directory swap. Run without concurrent writers (security-re-lab README.md:56) or move to openat.
    let mut path = root.to_path_buf();
    let mut last = None;
    for part in &parts {
        path.push(part);
        let meta = fs::symlink_metadata(&path).map_err(|_| Hold("FILE"))?;
        if meta.file_type().is_symlink() {
            return Err(Hold("FILE"));
        }
        last = Some(meta);
    }
    let before = last.ok_or(Hold("PATH"))?;
    if !before.is_file() || before.nlink() != 1 || before.len() > limit {
        return Err(Hold("FILE"));
    }
    let file = OpenOptions::new().read(true).custom_flags(NOFOLLOW_NONBLOCK)
        .open(&path).map_err(|_| Hold("FILE"))?;
    let opened = file.metadata().map_err(|_| Hold("FILE"))?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data).map_err(|_| Hold("FILE"))?;
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) || data.len() as u64 != before.len() {
        return Err(Hold("CHANGED"));
    }
    Ok(data)
}

/// Absolute program, empty env, no stdin. ponytail: std has no spawn timeout; add a try_wait deadline
/// loop with a reader thread per pipe when a child can hang.
pub fn run_child(program: &Path, args: &[&str]) -> Result<Output, Hold> {
    if !program.is_absolute() {
        return Err(Hold("PROGRAM"));
    }
    Command::new(program).args(args).env_clear().stdin(Stdio::null()).output().map_err(|_| Hold("PROGRAM"))
}
```

### 4.3 POSIX shell

This is the whole of `safe-io.sh`. The shell check is advisory because the shell can't open with `O_NOFOLLOW`; the Python tool checks again.

```sh
#!/bin/sh
# Thin POSIX wrapper: refuse unsafe relative paths, drop the inherited environment, run the real tool.
# ponytail: check-then-use race; safe_io.py re-checks every component with O_NOFOLLOW, so this is advisory.
# No `exec` builtin: skill_gate.py BLOCKs it at line start (eval_exec, owner decision 2026-12-20).
set -eu
hold() { printf '%s\n' '{"FIRST_FAIL":"PATH","exit_code":2,"status":"HOLD"}'; exit 2; }
[ "$#" -eq 1 ] || { printf '%s\n' '{"FIRST_FAIL":"USAGE","exit_code":4,"status":"ERROR"}'; exit 4; }
case $1 in
  ''|/*|*/|*//*|*[!A-Za-z0-9._/-]*) hold ;;
esac
path=
set -f
IFS=/
for part in $1; do
  case $part in [!A-Za-z0-9]*) hold ;; esac
  path=${path:+$path/}$part
  [ ! -L "$path" ] || hold
done
unset IFS
set +f
[ -f "$path" ] || hold
python=$(command -v python3) || { printf '%s\n' '{"FIRST_FAIL":"PYTHON","exit_code":4,"status":"ERROR"}'; exit 4; }
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
env -i LC_ALL=C "$python" -IBS "$here/safe_io.py" "$PWD" "$1"
```

## 5. Output contract

**[Proposed]** for new tools. Existing tools keep their current contracts, because changing them would break their callers and their pinned READMEs.

Each run prints one JSON object on one line to stdout:

| Key | Type | When |
|---|---|---|
| `status` | `"PASS"`, `"REVIEW"`, `"HOLD"`, `"BLOCK"` or `"ERROR"` | Always |
| `exit_code` | `0`, `2`, `3` or `4`, equal to the process exit code | Always |
| `FIRST_FAIL` | A fixed UPPER_SNAKE code | Whenever `status` is not `PASS` |
| `findings` | A list of `{"detail", "path", "rule", "severity"}`, sorted by `path` then `rule`, where `detail` is fixed text | When the tool has findings |
| Tool fields | Integers, booleans, lowercase hex digests, and relative POSIX paths that passed fullmatch | As needed |

These three lines are the exact output of `safe_io.py` for a file, for `../a.txt`, and for a call with no arguments:

```json
{"bytes":2,"exit_code":0,"path":"a.txt","sha256":"2689367b205c16ce32ed4200942b8b8b1e262dfc70d9bc9fbc77c49699a4f1df","status":"PASS"}
{"FIRST_FAIL":"PATH","exit_code":2,"status":"HOLD"}
{"FIRST_FAIL":"USAGE","exit_code":4,"status":"ERROR"}
```

**Encoding**

- **Python:** `json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)` plus a newline, as in COMPANION.
- **Rust:** a `BTreeMap` plus the `esc()` function in the appendix. For strings, the output is byte-identical to Python's, and a test checks this.
- **Shell:** print fixed literals only. Anything variable goes through the Python or Rust tool.
- Output is ASCII only, using `\uXXXX` escapes. NaN and Infinity are never written, and floats are rounded explicitly (`sec_lab.py:229` rounds entropy to 6 places).
- In JSON mode, stderr stays empty.
- Add a timestamp only when the clock is part of the decision. Write it in UTC ending in `Z`, and make the clock injectable (`sec_lab.py:110-114`, `:260`).

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | PASS |
| 2 | REVIEW or HOLD: a person decides |
| 3 | BLOCK |
| 4 | ERROR: usage, I/O or a crash |
| 1, 101, 120, 126, 127 | Never. These are Python's uncaught exception, a Rust panic, Python's failed flush at exit, and the shell's "can't execute" and "not found". Map each to 4. |

**[Fact] Exit codes the tools use today:**

- `sec_lab.py` and `re_triage.py`: 0 and 2.
- `skill_gate.py`: 0, 2, 3 and 4.
- COMPANION tools: 0 and 2.
- `skill-forge-cli` test contract: 0 PASS, 1 FAIL, 2 ERROR (`test_skill_forge.py:25`).

The proposed scale is `skill_gate.py`'s, with `sec_lab`'s HOLD added.

**Never in output**

- Absolute paths, the home directory, or temp paths such as `/private/var/folders/…`. Report paths relative to the scanned root.
- Environment values, matched secret text, or raw URLs, which can carry `user:pass@` or `?token=`. Report a URL's scheme and host only.
- Exception strings, or any input that hasn't passed fullmatch.

Each tool needs a test that plants exact strings and asserts that none of them comes out. In the appendix, `test_one_sorted_line_no_secret_no_absolute_path` does this.

## 6. Offline tests

Use the same three layers in every language:

1. **OS-level deny.** **[Proposed, tested on this Mac]** Run the whole suite under `sandbox-exec -p '(version 1)(allow default)(deny network*)'`. On 2026-12-20, a loopback connect under this profile failed with `EPERM`. Child processes inherit the sandbox. Apple's man page marks `sandbox-exec` DEPRECATED, but it still works here. On Linux, use `unshare -rn` (not tested here).
2. **In-process guard.** **[Fact, pattern from `test_re_triage.py:168-173`]** Patch `socket.socket`, `socket.create_connection`, `subprocess.Popen` and `os.system` to raise `AssertionError`, and keep one test that proves the guard works.
3. **Synthetic inputs only.** Each test builds its inputs in a temp folder and uses a fixed clock. No `~` paths, no real evidence, and every subprocess has a `timeout`.

| Language | Command | Notes |
|---|---|---|
| Python | `sandbox-exec -p '(version 1)(allow default)(deny network*)' python3 -IBS -m unittest discover -s . -p 'test_*.py' -v` | Use `discover -s .`: `-I` takes the current folder off `sys.path`, so `-m unittest test_x` fails to import (seen on 2026-12-20). |
| Rust | `cargo test --offline --locked` under the same `sandbox-exec` | Tests use `std::env::temp_dir()` and `std` only. The appendix file was checked with `rustc --test`, since no Cargo project was in scope. |
| Shell | From the Python suite, run the wrapper under `/bin/dash` and `/bin/sh` with the same cases, plus `shellcheck -s sh` | On this Mac `/bin/sh` is bash (`/private/var/select/sh -> /bin/bash`), so dash is the real POSIX check. The pattern comes from `test_skill_forge.py:95-100`. |

Every security branch gets one mutation spot-check: delete the guard, and the suite must fail. For the appendix files, removing `O_NOFOLLOW` and the symlink check failed 2 Python tests and 1 Rust test.

## 7. SHA-256 pinning

**What gets pinned.** This is **[Fact]** for COMPANION and **[Proposed]** as the general rule.

- Every file whose bytes change a security decision or a published claim: tool source, tests, rule tables, fixtures that tests assert on, README/RESULT, and published sample outputs.
- Every external program the tool executes, by a source digest held in the code.
- A manifest that another tool trusts, by its own digest held in that tool.

**Never pinned:** the manifest inside itself, caches (`__pycache__`), receipts and timestamped outputs, and anything secret, which doesn't belong in the repo at all.

**Format:** one `pins.sha256` per folder, in `shasum -a 256` output format with two spaces and relative POSIX paths. Verify it with `shasum -a 256 -c pins.sha256`.

**Who re-seals.** **[Fact]** A new manifest and a changed auditor need separate review in COMPANION. **[Proposed]**:

1. Only the owner re-seals (R2). An agent that finds drift stops and reports it. It may propose the reseal as a diff with a reason.
2. Before a reseal, the folder's offline tests pass, and `shasum -a 256 -c` on the old manifest fails on exactly the files that were meant to change.
3. The reseal is one commit holding the changed files, the new manifest and any updated `PIN` or `PIN_SHA` constant. Its message reads `reseal(<folder>): <why>; <old 12 hex> -> <new 12 hex>`.

**How drift is reported.** This is **[Fact]** in COMPANION and **[Proposed]** for every verifier. The report is `{"state": "OK" | "FAIL" | "MANIFEST_CHANGED" | "UNKNOWN", "matched": n, "expected": n, "failed": [relative paths]}`, and any state other than OK exits 2. The manifest's own digest is checked first; if it changed, no file is checked.

`shasum -c` can't see files added after the seal. At each reseal, also list the tracked files the manifest doesn't cover. This command is for bash or zsh and shows the root level:

```bash
git ls-files | grep -v / | sort | comm -13 <(cut -c67- pins.sha256 | sort) -
```

On COMPANION on 2026-12-20 it listed only `.gitignore` and `pins.sha256`.

## 8. Gaps found in the existing code

None of these was fixed as part of writing this file. G1 was updated on 2026-12-22. Severity reflects the impact if a gap is left as it is.

| # | Gap | Evidence | Suggested fix | Severity |
|---|---|---|---|---|
| G1 | The pre-install gate, static triage v2 and skill-forge-cli are in Git, but their test suites aren't in CI. | `.gitignore:3-8` allows all three. `ci.yml:91` runs only `test_sec_lab.py`. | The owner decides: add their test suites to CI, and pin them. | High |
| G2 | The gate doesn't catch secrets read from environment variables. | A probe on 2026-12-20 with `curl -d "token=$GITHUB_TOKEN" …`, `printenv AWS_SECRET_ACCESS_KEY` and `os.environ["OPENAI_API_KEY"]` got only one REVIEW, for an undeclared URL. The `.py` file got no finding at all. | **[Proposed]** Add an `env_secret_read` rule: REVIEW when an environment variable named like `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `PRIVATE_KEY` or `CREDENTIAL` is read, and BLOCK when the same file has a non-local URL. This adds a rule and leaves R1 untouched. | High |
| G3 | The gate's JSON output leaks absolute paths and raw text. | `skill_gate.py:294` writes `"target": str(target)`. Lines `:165` and `:167` include the raw symlink destination, `:330-335` print `str(exc)` (for a missing target, the full path), and `:256` and `:258` print full URLs. The probe output contained `/private/tmp/…` and `/etc/hosts`. | Report `target` as `.`, use fixed `detail` texts, report errors as fixed codes, and print only a URL's scheme and host. | Medium |
| G4 | A shell wrapper written as `exec tool "$@"` gets BLOCK from the gate (R1). | A probe got `eval_exec` BLOCK with exit 3. `skill-forge-cli/skill-forge.sh:7` contains `exec python3 -IBS …`; that file was still being written when it was read. | Drop `exec` and run the tool as the last command (§4.3). | Medium |
| G5 | One COMPANION folder has no pins. | It has tracked tools but no `*.sha256`. The other subfolders each have one. | The owner seals it. | Medium |
| G6 | Exit codes differ between tools, and skill-forge's FAIL code 1 is the same code a Python crash exits with. | The table in §5; `test_skill_forge.py:25` | The owner picks. The recommendation is 0/2/3/4 for new tools. | Low |
| G7 | The gate's tests have no guard against network or process use. | Neither `test_skill_gate.py` nor `test_skill_gate_hardening.py` patches `socket`, while `test_re_triage.py:168-173` does. | Add the guard, or run the suite under `sandbox-exec`. | Low |
| G8 | `shasum -c` can't see files added after the seal. | §7 | Run the `comm` check at each reseal. | Low |
| G9 | One COMPANION tool prints the absolute path of its review folder. | Its README relies on that printed path. | Accept this while the output stays on the Mac. | Low |
| G10 | The Python 3.11 minimum can't be tested on this Mac. | Only 3.14.7 and 3.15.2 are installed, and CI tests 3.11 only for `sec_lab`. | This is covered once G1 adds the other suites to CI. | Low |

## 9. Pre-merge checklist

- [ ] The language matches §3, and nothing outside the stdlib or `std` is used. For Rust, `[dependencies]` is empty and it builds with `--offline --locked`.
- [ ] Every path from outside passes the §4 name rule. No symlink, hard link, special file, `..` or absolute path is followed, and size, count and depth are capped.
- [ ] No environment variable is read. Child processes get an empty environment, an absolute program path, closed stdin and a timeout.
- [ ] The output is one sorted JSON line, `exit_code` equals the exit code, stderr is empty, and exit codes 1, 101, 120, 126 and 127 can't happen.
- [ ] A test plants a canary secret, the temp root and `$HOME`, and asserts that none of them appears in the output.
- [ ] The suite passes under `sandbox-exec … (deny network*)` with the in-process guard on, and a mutation spot-check shows it fails when the guard is removed.
- [ ] For shell: `shellcheck -s sh` is clean, `/bin/dash` and `/bin/sh` give the same verdicts, and there is no `eval` and no `exec` at the start of a line.
- [ ] `python3 -IB pre-install-gate/skill_gate.py <new skill>` gives PASS, or every REVIEW and BLOCK was resolved by manual review. `eval_exec` is never downgraded (R1).
- [ ] `shasum -a 256 -c pins.sha256` is all OK in every touched folder, and any reseal is the owner's own commit (§7).
- [ ] Tracked files pass the CI private-data scan (`ci.yml:21-89`).

## 10. Toolchain baseline

All checked read-only on 2026-12-20.

| Tool | Found |
|---|---|
| cargo | 1.100.1 (Homebrew, 2026-11-05) |
| rustc | 1.100.1 (Homebrew, 2026-11-25) |
| python3 | 3.15.2 at `/opt/homebrew/bin/python3`. The COMPANION wrapper uses `python3.14` (3.14.7). No 3.11 is installed. |
| sh | `/bin/sh` runs bash, through `/private/var/select/sh -> /bin/bash` |
| dash | `/bin/dash` |
| Other | `/bin/bash`, `/bin/zsh` and `/bin/ksh`; `shellcheck` 0.11.0; `sandbox-exec` at `/usr/bin/sandbox-exec`. `checkbashisms` isn't installed. |

## Appendix: tested reference files

These files were tested on 2026-12-20 and 2026-12-21 in a scratch folder outside both repos:

- **Python:** `python3 -IBS -m unittest discover -s . -p 'test_*.py'` under the network-deny sandbox ran 6 tests, all OK, on Python 3.15.2 and 3.14.7. That count includes the shellcheck test.
- **Rust:** `rustc --edition 2024 --test -D warnings safe_io.rs`, run under the sandbox, passed 3 tests. The release build exited 0, 2 and 4 for a file, for `../x`, and for a call with no arguments.
- **Gate:** `skill_gate.py` gave PASS with 0 findings on the five files.
- **Mutation:** removing `O_NOFOLLOW` and the symlink check failed 2 Python tests and 1 Rust test.
- **Not tested:** Linux. The Rust file refuses to compile outside macOS until its flag constants are set.

<details><summary><code>safe_io.py</code></summary>

```python
"""Reference pattern: bounded no-follow reads, no inherited env, one deterministic JSON line.

Usage: python3 -IBS safe_io.py ROOT RELATIVE_PATH
"""
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")  # no '', '.', '..' or dotfiles
NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class Hold(Exception):
    """Fixed refusal code. Never put input text in it (sec_lab.py:30-31)."""


def safe_read(root, rel, limit=1 << 20):
    """Read ROOT/REL. ROOT is a trusted constant; every REL component is opened with O_NOFOLLOW."""
    parts = rel.split("/")
    if len(parts) > 12 or not all(NAME.fullmatch(p) for p in parts):
        raise Hold("PATH")
    try:
        fd = os.open(root, NOFOLLOW | os.O_DIRECTORY)
    except OSError:
        raise Hold("FILE") from None
    try:
        for part in parts[:-1]:
            child = os.open(part, NOFOLLOW | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        before = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
            raise Hold("FILE")
        with os.fdopen(os.open(parts[-1], NOFOLLOW, dir_fd=fd), "rb") as stream:
            opened = os.fstat(stream.fileno())
            data = stream.read(limit + 1)
    except OSError:
        raise Hold("FILE") from None
    finally:
        os.close(fd)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino) or len(data) != before.st_size:
        raise Hold("CHANGED")
    return data


def run_child(argv, timeout=15):
    """Absolute program, empty env, no stdin, hard timeout."""
    if not os.path.isabs(argv[0]):
        raise Hold("PROGRAM")
    return subprocess.run(argv, env={}, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout, check=False)


def encode(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        report = {"FIRST_FAIL": "USAGE", "exit_code": 4, "status": "ERROR"}
    else:
        try:
            data = safe_read(*args)
            report = {"bytes": len(data), "exit_code": 0, "path": args[1],
                      "sha256": hashlib.sha256(data).hexdigest(), "status": "PASS"}
        except Hold as exc:
            report = {"FIRST_FAIL": str(exc), "exit_code": 2, "status": "HOLD"}
        except Exception:  # never exit 1, never echo the input
            report = {"FIRST_FAIL": "INTERNAL", "exit_code": 4, "status": "ERROR"}
    print(encode(report))
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
```

</details>

<details><summary><code>test_safe_io.py</code></summary>

```python
"""Offline checks. Network is denied twice: patched in-process, and by the OS sandbox around the run."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import safe_io

TOOL = [sys.executable, "-IBS", str(Path(__file__).with_name("safe_io.py"))]
CANARY = "sk-canary-" + "0" * 20


class Offline(unittest.TestCase):
    def setUp(self):
        for call in ("socket.socket", "socket.create_connection", "subprocess.Popen", "os.system"):
            self.enterContext(patch(call, side_effect=AssertionError(call)))
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        Path(self.root, "a.txt").write_bytes(b"ok")
        Path(self.root, "c.txt").write_bytes(b"x")
        os.link(Path(self.root, "c.txt"), Path(self.root, "d.txt"))
        Path(self.root, "sub").mkdir()
        os.symlink("a.txt", Path(self.root, "link"))
        os.symlink("..", Path(self.root, "sub", "up"))

    def test_reads_only_plain_relative_files(self):
        self.assertEqual(safe_io.safe_read(self.root, "a.txt"), b"ok")
        for rel in ("link", "sub/up/a.txt", "../a.txt", "/etc/hosts", ".hidden", "a.txt/",
                    "sub//a.txt", "sub", "d.txt"):
            with self.subTest(rel=rel), self.assertRaises(safe_io.Hold):
                safe_io.safe_read(self.root, rel)
        with self.assertRaises(safe_io.Hold):
            safe_io.safe_read(self.root, "a.txt", limit=1)

    def test_guard_is_live(self):
        with self.assertRaises(AssertionError):
            socket.create_connection(("127.0.0.1", 9))


class Contract(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, CANARY_TOKEN=CANARY))

    def test_one_sorted_line_no_secret_no_absolute_path(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "a.txt").write_bytes(b"ok")
            for args, code in (((root, "a.txt"), 0), ((root, "../a.txt"), 2), ((root,), 4)):
                with self.subTest(code=code):
                    out = subprocess.run([*TOOL, *args], capture_output=True, timeout=5, check=False)
                    self.assertEqual((out.returncode, out.stderr), (code, b""))
                    report = json.loads(out.stdout)
                    self.assertEqual(report["exit_code"], code)
                    self.assertEqual(out.stdout.decode(), safe_io.encode(report) + "\n")
                    for leak in (CANARY, root, os.path.realpath(root), str(Path.home())):
                        self.assertNotIn(leak.encode(), out.stdout)

    def test_child_gets_no_environment(self):
        out = safe_io.run_child([sys.executable, "-IBS", "-c", "import os; print(sorted(os.environ))"])
        self.assertEqual(out.returncode, 0)
        self.assertNotIn(CANARY.encode(), out.stdout)


if __name__ == "__main__":
    unittest.main()
```

</details>

<details><summary><code>test_wrapper.py</code> (tests <code>safe-io.sh</code> from §4.3)</summary>

```python
"""POSIX wrapper checks: the same cases under dash and the system sh, plus shellcheck in sh mode."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

WRAPPER = Path(__file__).with_name("safe-io.sh")
SHELLS = [s for s in ("/bin/dash", "/bin/sh") if os.path.exists(s)]
CASES = {("a.txt",): 0, ("link",): 2, ("../a.txt",): 2, ("/etc/hosts",): 2, (".hidden",): 2,
         ("a b",): 2, ("-x",): 2, (): 4, ("a.txt", "a.txt"): 4}


class Wrapper(unittest.TestCase):
    def test_same_verdicts_in_every_shell(self):
        env = {"PATH": os.environ["PATH"], "CANARY_TOKEN": "sk-canary-" + "0" * 20}
        with tempfile.TemporaryDirectory() as root:
            Path(root, "a.txt").write_bytes(b"ok")
            os.symlink("a.txt", Path(root, "link"))
            for shell in SHELLS:
                for args, code in CASES.items():
                    with self.subTest(shell=shell, args=args):
                        out = subprocess.run([shell, str(WRAPPER), *args], cwd=root, env=env,
                                             capture_output=True, timeout=5, check=False)
                        self.assertEqual((out.returncode, out.stderr), (code, b""))
                        self.assertEqual(json.loads(out.stdout)["exit_code"], code)
                        for leak in (env["CANARY_TOKEN"], root, os.path.realpath(root)):
                            self.assertNotIn(leak.encode(), out.stdout)

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck not installed")
    def test_shellcheck_posix(self):
        out = subprocess.run(["shellcheck", "-s", "sh", str(WRAPPER)], capture_output=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stdout.decode())


if __name__ == "__main__":
    unittest.main()
```

</details>

<details><summary><code>safe_io.rs</code></summary>

```rust
//! Reference pattern, std only: no-follow reads, no inherited env, one deterministic JSON line.
//! Usage: safe_io ROOT RELATIVE_PATH
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, ExitCode, Output, Stdio};

#[cfg(target_os = "macos")]
const NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004; // <sys/fcntl.h> O_NOFOLLOW | O_NONBLOCK
#[cfg(not(target_os = "macos"))]
compile_error!("set O_NOFOLLOW | O_NONBLOCK from this target's fcntl.h (x86_64 and aarch64 Linux differ)");

/// Fixed refusal code. Never carries input text.
#[derive(Debug, PartialEq)]
pub struct Hold(pub &'static str);

fn valid(part: &str) -> bool {
    let b = part.as_bytes();
    !b.is_empty() && b.len() <= 96 && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c))
}

pub fn safe_read(root: &Path, rel: &str, limit: u64) -> Result<Vec<u8>, Hold> {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() > 12 || !parts.iter().all(|p| valid(p)) {
        return Err(Hold("PATH"));
    }
    // ponytail: components are lstat-checked, not openat-pinned, so a concurrent writer can race a
    // directory swap. Run without concurrent writers (security-re-lab README.md:56) or move to openat.
    let mut path = root.to_path_buf();
    let mut last = None;
    for part in &parts {
        path.push(part);
        let meta = fs::symlink_metadata(&path).map_err(|_| Hold("FILE"))?;
        if meta.file_type().is_symlink() {
            return Err(Hold("FILE"));
        }
        last = Some(meta);
    }
    let before = last.ok_or(Hold("PATH"))?;
    if !before.is_file() || before.nlink() != 1 || before.len() > limit {
        return Err(Hold("FILE"));
    }
    let file = OpenOptions::new().read(true).custom_flags(NOFOLLOW_NONBLOCK)
        .open(&path).map_err(|_| Hold("FILE"))?;
    let opened = file.metadata().map_err(|_| Hold("FILE"))?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data).map_err(|_| Hold("FILE"))?;
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) || data.len() as u64 != before.len() {
        return Err(Hold("CHANGED"));
    }
    Ok(data)
}

/// Absolute program, empty env, no stdin. ponytail: std has no spawn timeout; add a try_wait deadline
/// loop with a reader thread per pipe when a child can hang.
pub fn run_child(program: &Path, args: &[&str]) -> Result<Output, Hold> {
    if !program.is_absolute() {
        return Err(Hold("PROGRAM"));
    }
    Command::new(program).args(args).env_clear().stdin(Stdio::null()).output().map_err(|_| Hold("PROGRAM"))
}

/// JSON string, ASCII only, byte-identical to Python json.dumps(ensure_ascii=True).
fn esc(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || !c.is_ascii() => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Values are pre-encoded JSON; BTreeMap gives the sorted key order.
fn to_json(report: &BTreeMap<&str, String>) -> String {
    let body: Vec<String> = report.iter().map(|(k, v)| format!("{}:{}", esc(k), v)).collect();
    format!("{{{}}}", body.join(","))
}

fn report(args: &[String]) -> (u8, BTreeMap<&'static str, String>) {
    let mut out = BTreeMap::new();
    let (code, status) = match args {
        [root, rel] => match safe_read(Path::new(root), rel, 1 << 20) {
            Ok(data) => {
                out.insert("bytes", data.len().to_string());
                out.insert("path", esc(rel));
                (0, "PASS")
            }
            Err(Hold(reason)) => {
                out.insert("FIRST_FAIL", esc(reason));
                (2, "HOLD")
            }
        },
        _ => {
            out.insert("FIRST_FAIL", esc("USAGE"));
            (4, "ERROR")
        }
    };
    out.insert("exit_code", code.to_string());
    out.insert("status", esc(status));
    (code, out)
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {})); // a panic must not print input to stderr
    let (code, out) = std::panic::catch_unwind(|| {
        let args: Vec<String> = std::env::args_os().skip(1).filter_map(|a| a.into_string().ok()).collect();
        report(&args)
    })
    .unwrap_or_else(|_| (4, BTreeMap::from([("FIRST_FAIL", esc("INTERNAL")), ("exit_code", "4".into()),
                                            ("status", esc("ERROR"))])));
    if writeln!(std::io::stdout(), "{}", to_json(&out)).is_err() {
        return ExitCode::from(4);
    }
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("safe-io-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        dir
    }

    #[test]
    fn reads_only_plain_relative_files() {
        let root = scratch("read");
        fs::write(root.join("a.txt"), b"ok").unwrap();
        fs::write(root.join("c.txt"), b"x").unwrap();
        fs::hard_link(root.join("c.txt"), root.join("d.txt")).unwrap();
        symlink("a.txt", root.join("link")).unwrap();
        symlink("..", root.join("sub/up")).unwrap();
        assert_eq!(safe_read(&root, "a.txt", 16), Ok(b"ok".to_vec()));
        for rel in ["link", "sub/up/a.txt", "../a.txt", "/etc/hosts", ".hidden", "a.txt/", "sub//a.txt", "sub", "d.txt"] {
            assert!(safe_read(&root, rel, 16).is_err(), "{rel}");
        }
        assert_eq!(safe_read(&root, "a.txt", 1), Err(Hold("FILE")));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn child_gets_no_environment() {
        let out = run_child(Path::new("/usr/bin/env"), &[]).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"");
    }

    #[test]
    fn json_is_sorted_ascii_and_never_echoes_root() {
        let (code, out) = report(&["/no/such/root".into(), "a.txt".into()]);
        assert_eq!((code, to_json(&out).as_str()), (2, r#"{"FIRST_FAIL":"FILE","exit_code":2,"status":"HOLD"}"#));
        assert_eq!(esc("é\n\u{1F600}"), r#""\u00e9\n\ud83d\ude00""#);
    }
}
```

</details>
