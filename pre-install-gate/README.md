# Pre-Install Security Gate

Offline static pre-install gate for downloaded skill folders, scripts, archives, and binary/model directories. Reuses `../static-triage-v2/re_triage.py` for binary headers, entropy, zip layout validation, and indicator scanning.

## Usage

```bash
python3 skill_gate.py <path>
python3 skill_gate.py --json <path>
```

## Exit Codes

- `0` (`PASS`): No install-time risk findings detected.
- `2` (`REVIEW`): Review required (sensitive environment read, any external URL in code, JavaScript that can run a string as code, non-HTTPS/raw-IP/numeric-host/malformed URL, compiled binary header, Python bytecode, internal symlink).
- `3` (`BLOCK`): High-risk install behavior detected (sensitive environment read with network activity, symlink escape, named pipe/socket/device node, `curl|sh` / `wget|sh` / `sh -c "$(curl …)"`, download-then-run, hidden reads of `~/.ssh`/`.env`/keychain, `eval`/`exec`/base64/hex execution, unpack-and-run JavaScript, bundled `node_modules`, unchecked-hash `.pyc`, unsafe archive).
- `4` (`ERROR`): Invalid arguments, unreadable/missing target path, or any internal/encoding error. No other exit code is used; a crash after printing a verdict still exits `4`.

## Checks Performed

- **Symlink safety**: Scans without following symlinks (`O_NOFOLLOW`); blocks any symlink resolving outside the target root (`symlink_escape`) and flags internal symlinks (`internal_symlink`). Named pipes, sockets and device nodes are blocked (`special_file`). `__pycache__/` is scanned like any other folder.
- **Pipe-to-shell**: Blocks `curl`/`wget` piped or substituted (`<(…)`, `$(…)`, backticks) into shells/interpreters, including pipelines split with `\`-newline or a trailing `|` (`pipe_to_shell`), and files written by `curl -o`/`wget -O`/`>` that are later run, sourced or `chmod +x`ed (`download_then_exec`).
- **Hidden secret reads**: Blocks reads of `~/.ssh`, `.env` (excluding `.env.example`/`.sample`/`.template`), and macOS keychains (`hidden_secret_read`).
- **Sensitive environment reads** — Flags literal sensitive names in `os.environ[...]`, `os.environ.get(...)`, `os.getenv(...)` and shell variable expansions (`sensitive_env_read`). A network indicator such as a curl command or HTTP client call in the same script raises the verdict to `BLOCK` (`sensitive_env_egress`). This static check cannot establish whether the value is sent.
- **Dynamic execution**: Blocks `base64`/`xxd -r` decode piped to execution (`base64_exec`) and `eval`/`exec`/`iex` in any file regardless of extension or execute bit, after Unicode NFKC normalization so fullwidth lookalikes match (`eval_exec`). Docs that quote `eval(` therefore block too.
- **Unpack-and-run JavaScript**: Blocks a file that both decodes or inflates a string and can run a string as code through Node's `vm`, `new Function` or `module._compile` (`unpacked_code_exec`); the runner alone is `REVIEW` (`dynamic_code_exec`), so splitting the two across files still never passes.
- **Bundled packages**: Blocks any shipped `node_modules/` folder, in any letter case and inside archives (`bundled_node_modules`).
- **Python bytecode**: `.pyc`/`.pyo` files (by suffix or magic) are flagged (`compiled_bytecode`); unchecked-hash `.pyc` files (`unchecked_pyc`) and bytecode naming `exec`/`eval` are blocked.
- **External URLs**: Collects declared URLs from `SKILL.md`, `README.md`, and manifest files; flags undeclared external URLs (`undeclared_external_url`), external URLs in code even when the skill's own docs list them (`declared_external_url`), and non-HTTPS or raw-IP URLs (`suspicious_url`) as `REVIEW`.
- **Static triage**: Reuses `re_triage.analyze` for ELF/Mach-O/PE identification (`compiled_binary` -> `REVIEW`) and byte entropy, plus `re_triage.zip_members` for ZIP streams found at any offset (`.zip`, `.pyz` behind a shebang, self-extracting stubs); the bytes before the archive are scanned too. Archives that fail the layout check block (`unsafe_archive`).

## Known Limits

Static matching only: `PASS` means nothing known was found, not that a skill is safe. Plain, unencoded code that starts a program (`child_process`), names built from string pieces, and instructions in `SKILL.md` that tell an agent to run a script are not flagged.
