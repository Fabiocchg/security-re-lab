#!/usr/bin/env python3
"""Minimal offline pre-install security gate reusing static-triage-v2/re_triage.py."""

import argparse
import ipaddress
from itertools import islice
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import SimpleNamespace
import unicodedata
from urllib.parse import urlsplit
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "static-triage-v2"))
import re_triage  # noqa: E402
from sec_lab import Hold  # noqa: E402
sys.path.pop(0)

MAX_FILES, MAX_FILE_BYTES = 512, 16 * 1024 * 1024
CODE_EXTS = {
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".py", ".js", ".ts", ".mjs", ".cjs",
    ".jsx", ".tsx", ".rb", ".pl", ".php", ".lua", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
}
MANIFEST_NAMES = {"SKILL.md", "README.md", "skill.json", "manifest.json", "package.json", "pyproject.toml"}
TRIAGE_ARGS = SimpleNamespace(strings=True, rules=[])
SEVERITY_RANK = {"PASS": 0, "REVIEW": 2, "BLOCK": 3, "ERROR": 4}

# Join `\`-newline and trailing-`|` continuations so a split pipeline reads as one line.
CONTINUATION_RE = re.compile(rb"\\\r?\n|(?<=\|)[ \t]*\r?\n")
PIPE_SHELL_RE = re.compile(
    rb"(?:(?:\b(?:(?:ba|da|z|k)?sh|python[23]?|perl|ruby|node|eval|exec|source)\b|(?<![\w./])\.(?=\s))"
    rb"[^\r\n]{0,80}(?:<\(|\$\(|`)\s*(?:curl|wget)\b|"
    rb"\b(?:curl|wget)\b[^\r\n|]{0,256}\|\s*(?:(?:sudo|env|/usr/bin/env)\s+)?"
    rb"(?:/usr/bin/|/bin/)?(?:(?:ba|da|z|k)?sh|python[23]?|perl|ruby|node)\b)", re.I)
DECODE = rb"(?:base64\s+(?:-d|--decode|-D)\b|\bxxd\b[^\r\n|]{0,40}?\s-[a-z]*r|b64decode\s*\(|atob\s*\()"
B64_EXEC_RE = re.compile(
    rb"(?:" + DECODE + rb"[^\r\n]{0,200}"
    rb"(?:\|\s*(?:/bin/|/usr/bin/)?(?:(?:ba|da|z|k)?sh|python[23]?|perl|node)|eval|exec)\b|"
    rb"(?:eval|exec)\b[^\r\n]{0,200}" + DECODE + rb")", re.I)
# curl/wget writing to a file (-o/-O/--output/>), captured so a later run of that file is caught.
DL_OUT_RE = re.compile(
    rb"\b(?:curl|wget)\b[^\r\n]{0,256}?(?:\s-[a-z]*o\s*|\s--output(?:-document)?(?:=|\s+)|>\s*)"
    rb"[\"']?([^\s\"'`;|&<>()]+)", re.I)
RUN_FILE = (rb"(?:\b(?:(?:ba|da|z|k)?sh|python[23]?|perl|ruby|node|source|exec|"
            rb"chmod\s+(?:-\w+\s+)*(?:[ugoa]*[+=][rwXst]*x[rwxXst]*|0?[1357][0-7]{2}))\s+(?:-\S+\s+)*"
            rb"|(?:^|[;&|(])\s*(?:\.\s+)?)[\"']?(?:[^\s\"';|&]*/)?")
PYC_NAME_RE = re.compile(rb"[\x5a\xda\x7a\xfa]\x04(?:exec|eval)")  # marshal short-ASCII names
ZIP_LOCAL_RE = re.compile(rb"PK\x03\x04[\x0a-\x3f]\x00..[\x00\x08\x09\x0c\x0e\x5d\x5f\x62\x63]\x00", re.S)
MAGIC = ((b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"PK\x07\x08", "zip"), (b"\x1f\x8b", "gzip"),
         (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x28\xb5\x2f\xfd", "zstd"))
NUMERIC_HOST_RE = re.compile(r"(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+))*", re.I)
EVAL_EXEC_RE = re.compile(
    rb"(?:\b(?:eval|exec|invoke-expression|iex)\s*\(|(?:^[ \t]*|[;&|]\s*)(?:eval|exec|iex)\s+(?:[\"'\$\(]|[a-z0-9_]))", re.I | re.M)
# Node ways to run a string as code. `new Function("return this")` is the usual bundler global lookup.
CODE_RUNNER_RE = re.compile(
    rb"\brunIn(?:This|New)?Context\b|\bnew\s+(?:\w+\s*\.\s*)?Script\s*\(|\.\s*_compile\s*\(|"
    rb"\bnew\s+Function\s*\((?!\s*[\"'`]return this[\"'`]\s*\))|"
    rb"\b(?:from|require\s*\(|import(?:\s*\()?)\s*[\"'`](?:node:)?vm[\"'`]")
UNPACK_RE = re.compile(
    rb"\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(|\batob\s*\(|\bDecompressionStream\b|"
    rb",\s*[\"'`](?:base64(?:url)?|hex)[\"'`]\s*\)")  # decode takes it as 2nd argument, toString('hex') does not
NODE_MODULES_RE = re.compile(r"(?:.*?(?:/|::))?node_modules(?=/)", re.I)
HIDDEN_READ_RE = re.compile(
    rb"(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s\"']+|/home/[^/\s\"']+)[/\\]\.ssh\b|"
    rb"Library[/\\]Keychains|\.keychain\b|"
    rb"\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|"
    rb"(?:^|[\s;|&(])(?:source|\.)\s+(?:[^\s;|&]*[/\\])?\.env(?:\.[\w-]+)?\b", re.I | re.M)
ENV_READ_RE = re.compile(
    rb"(?:\b(?:cat|open|readfile(?:sync)?|get-content|fopen|dotenv|load_dotenv)\b[^\r\n]{0,80}\.env\b|"
    rb"['\"](?:[^\r\n'\"]*[/\\])?\.env(?:\.[\w-]+)?['\"])", re.I)
BENIGN_ENV_RE = re.compile(rb"\.env\.(?:example|sample|template)\b", re.I)
SENSITIVE_ENV_NAME = rb"(?:\w+_)?(?:API_KEY|SERVICE_ROLE_KEY|TOKEN|ACCESS_KEY|PRIVATE_KEY|SECRET|PASSWORD|CREDENTIAL)"
SENSITIVE_ENV_READ_RE = re.compile(
    rb"\bos\s*\.\s*environ\s*\[\s*['\"]" + SENSITIVE_ENV_NAME + rb"['\"]\s*\](?!\s*=(?!=))|"
    rb"\bos\s*\.\s*(?:getenv|environ\s*\.\s*get)\s*\(\s*['\"]" + SENSITIVE_ENV_NAME + rb"['\"]\s*[,)]|"
    rb"\bprintenv\s+" + SENSITIVE_ENV_NAME + rb"\b|"
    rb"\$\{?" + SENSITIVE_ENV_NAME + rb"\b")
EGRESS_RE = re.compile(
    rb"\b(?:curl|wget|nc|ncat|netcat|scp|sftp)\b|"
    rb"\b(?:requests|httpx|aiohttp|urllib3|client|session)\s*\.\s*(?:get|head|put|patch|delete|request)\s*\(|"
    rb"\b(?:urlopen|urlretrieve|socket\s*\.\s*(?:socket|create_connection))\s*\(|"
    rb"\.\s*(?:post|send|sendall|sendto)\s*\(", re.I)


def add_finding(findings, severity, rule, path, detail):
    findings.append({"severity": severity, "rule": rule, "path": path, "detail": detail})


def extract_urls(data):
    return [m[0].decode("utf-8", errors="replace") for m in re_triage.PATTERNS["url"].finditer(data)]


def url_parts(url):
    try:
        parsed = urlsplit(url)
        return parsed.scheme.lower(), parsed.hostname or ""
    except ValueError:  # malformed host such as "https://[x" is flagged, never aborts the scan
        return "", None


def is_local_url(url):
    return url_parts(url)[1] in ("localhost", "127.0.0.1", "::1")


def is_suspicious_url(url):
    scheme, host = url_parts(url)
    if is_local_url(url):
        return False
    if host is None or scheme in ("http", "ftp", "ws") or NUMERIC_HOST_RE.fullmatch(host):
        return True  # numeric hosts cover decimal/hex/octal IPv4 forms such as https://2130706433/
    try:
        return bool(ipaddress.ip_address(host))
    except ValueError:
        return False


def read_nofollow(path, size_limit=MAX_FILE_BYTES):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(size_limit)
    finally:
        os.close(fd)


def zip_offset(data):
    """Start of a ZIP stream at any offset (.pyz shebang, self-extracting stub), else None."""
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return 0
    local = ZIP_LOCAL_RE.search(data)
    if local:
        return local.start()
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    return end if end >= 0 else None


def detect_archive_kind(data):
    kind = next((name for magic, name in MAGIC if data.startswith(magic)), None)
    if kind is None and len(data) > 262 and data[257:262] == b"ustar":
        kind = "tar"
    return kind or ("zip" if zip_offset(data) is not None else None)


def pyc_flags(rel, data):
    """PEP 552 flags word when data is CPython bytecode (by suffix or magic), else None."""
    magic = len(data) > 16 and data[2:4] == b"\r\n" and data[16] in (0x63, 0xE3)
    if magic or Path(rel).suffix.lower() in (".pyc", ".pyo"):
        return int.from_bytes(data[4:8], "little") if len(data) >= 16 else -1
    return None


def nfkc(data):
    """Python NFKC-normalizes identifiers, so fullwidth `ｅｘｅｃ` must match as `exec`."""
    return data if data.isascii() else unicodedata.normalize("NFKC", data.decode("utf-8", "replace")).encode()


def runs_download(text):
    """True when a file written by curl/wget is later run, sourced or made executable (one regex pass)."""
    # ponytail: first 256 downloads only, matched after the first one; per-name offsets if that misfires.
    found = list(islice(DL_OUT_RE.finditer(text), 256))
    names = {m[1].rstrip(b"/").rsplit(b"/", 1)[-1] for m in found} - {b"", b"-"}
    alt = b"|".join(map(re.escape, names))
    return bool(names) and bool(re.search(RUN_FILE + rb"(?:" + alt + rb")(?![\w.-])", text[found[0].end():], re.I | re.M))


def collect_target(target, findings):
    """Collect regular files without following symlinks; detect symlink escapes."""
    target_path = Path(target)
    if not os.path.lexists(target):
        raise FileNotFoundError(target)
    files, exec_paths, root_is_link = {}, set(), os.path.islink(target)
    root_real = target_path.parent.resolve() if root_is_link or os.path.isfile(target) else target_path.resolve()

    def check_symlink(link_path, rel):
        raw = os.readlink(link_path)
        dest = Path(raw).resolve() if os.path.isabs(raw) else (Path(link_path).parent.resolve() / raw).resolve()
        if not dest.is_relative_to(root_real):
            add_finding(findings, "BLOCK", "symlink_escape", rel, f"symlink points outside target root: {raw}")
        else:
            add_finding(findings, "REVIEW", "internal_symlink", rel, f"symlink not followed: {raw}")

    if root_is_link:
        check_symlink(target, target_path.name)
        return files, exec_paths
    st = os.lstat(target)
    if stat.S_ISREG(st.st_mode):
        if st.st_mode & 0o111:
            exec_paths.add(target_path.name)
        data = read_nofollow(target)
        return ({target_path.name: data} if data is not None else files), exec_paths
    if not stat.S_ISDIR(st.st_mode):
        add_finding(findings, "BLOCK", "special_file", target_path.name, "named pipe, socket or device node")
        return files, exec_paths
    count = 0

    def walk(dir_path, prefix):
        nonlocal count
        with os.scandir(dir_path) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            count += 1
            if count > MAX_FILES:
                add_finding(findings, "BLOCK", "file_limit", prefix or ".", f"stopped after {MAX_FILES} entries")
                return
            rel = f"{prefix}/{entry.name}" if prefix else entry.name
            if entry.is_symlink():
                check_symlink(entry.path, rel)
            elif entry.is_dir(follow_symlinks=False):
                walk(entry.path, rel)  # __pycache__ included: a matching .pyc runs instead of its source
            elif entry.is_file(follow_symlinks=False):
                try:
                    if entry.stat(follow_symlinks=False).st_mode & 0o111:
                        exec_paths.add(rel)
                    data = read_nofollow(entry.path)
                except OSError as exc:
                    add_finding(findings, "BLOCK", "unreadable_file", rel, f"cannot read file: {exc}")
                    continue
                if data is None:
                    add_finding(findings, "BLOCK", "special_file", rel, "file changed type during scan")
                else:
                    files[rel] = data
            else:
                add_finding(findings, "BLOCK", "special_file", rel, "named pipe, socket or device node")

    walk(target, "")
    return files, exec_paths


def scan_file(rel, data, declared_urls, findings, is_exec=False):
    triage = re_triage.analyze(data, TRIAGE_ARGS)
    hits = triage.get("indicators", {}).get("hits", {})
    name = Path(rel).name
    code_like = Path(rel).suffix.lower() in CODE_EXTS or name.startswith(".") or data.startswith(b"#!") or is_exec
    if len(data) >= MAX_FILE_BYTES:
        add_finding(findings, "REVIEW", "file_truncated", rel, f"file reached {MAX_FILE_BYTES}-byte scan cap")

    joined = CONTINUATION_RE.sub(b" ", data)
    if "download_exec" in hits or PIPE_SHELL_RE.search(joined):
        add_finding(findings, "BLOCK", "pipe_to_shell", rel, "download piped or fed directly to shell/interpreter")
    if runs_download(joined):
        add_finding(findings, "BLOCK", "download_then_exec", rel, "downloaded file is later run, sourced or chmod +x")
    if B64_EXEC_RE.search(joined):
        add_finding(findings, "BLOCK", "base64_exec", rel, "base64/hex decode combined with shell or dynamic execution")
    if EVAL_EXEC_RE.search(nfkc(data)):  # any file: a .txt or no-exec-bit file can still be run via an interpreter
        add_finding(findings, "BLOCK", "eval_exec", rel, "dynamic eval/exec invocation")
    if CODE_RUNNER_RE.search(data):
        if UNPACK_RE.search(data):
            add_finding(findings, "BLOCK", "unpacked_code_exec", rel, "unpacks an encoded string and can run it as code")
        else:
            add_finding(findings, "REVIEW", "dynamic_code_exec", rel, "can run a string as code")
    flags = pyc_flags(rel, data)
    if flags is not None:
        add_finding(findings, "REVIEW", "compiled_bytecode", rel, "Python bytecode can run instead of its source")
        if flags == 1:
            add_finding(findings, "BLOCK", "unchecked_pyc", rel, "unchecked-hash .pyc is imported without its source")
        if PYC_NAME_RE.search(data):
            add_finding(findings, "BLOCK", "eval_exec", rel, "bytecode references exec/eval")

    cleaned = BENIGN_ENV_RE.sub(b"", data)
    cred_read = re_triage.PATTERNS["credential_read"].search(cleaned) or HIDDEN_READ_RE.search(cleaned)
    cred_path = re_triage.PATTERNS["credential_path"].search(cleaned) or ENV_READ_RE.search(cleaned)
    if cred_read or (code_like and cred_path):
        add_finding(findings, "BLOCK", "hidden_secret_read", rel, "access to sensitive credentials, ~/.ssh, .env, or keychain")
    if code_like and SENSITIVE_ENV_READ_RE.search(joined):
        if EGRESS_RE.search(joined):
            add_finding(findings, "BLOCK", "sensitive_env_egress", rel,
                        "sensitive environment read and network operation in the same script")
        else:
            add_finding(findings, "REVIEW", "sensitive_env_read", rel, "sensitive environment variable read")

    fmt = triage["header"]["format"]
    if fmt != "unknown":
        add_finding(findings, "REVIEW", "compiled_binary", rel, f"compiled {fmt} ({triage['header']['state']}) binary")

    is_manifest = name in MANIFEST_NAMES
    for url in sorted(set(extract_urls(data))):
        if is_local_url(url):
            continue
        if is_suspicious_url(url):
            add_finding(findings, "REVIEW", "suspicious_url", rel, f"non-HTTPS or raw-IP URL: {url}")
        elif not is_manifest and url not in declared_urls:
            add_finding(findings, "REVIEW", "undeclared_external_url", rel, f"undeclared external URL: {url}")
        elif not is_manifest and code_like:  # the author writes the manifest too, so listing a URL proves nothing
            add_finding(findings, "REVIEW", "declared_external_url", rel, f"external URL in code: {url}")

    return {"path": rel, "bytes": triage["bytes"], "header": triage["header"], "entropy": triage["entropy_bits_per_byte"]}


def scan_target(target):
    findings = []
    raw_files, exec_paths = collect_target(target, findings)
    single_root = len(raw_files) == 1
    files = {}
    for rel, data in sorted(raw_files.items()):
        kind = detect_archive_kind(data)
        if kind == "zip":
            start = zip_offset(data)
            if start:
                files[rel] = data[:start]  # scan the shebang/stub that runs before the archive
            try:
                members = re_triage.zip_members(data)
            except (Hold, zipfile.BadZipFile, zlib.error, EOFError) as exc:
                add_finding(findings, "BLOCK", "unsafe_archive", rel, f"archive failed static layout check: {exc}")
                continue
            for member_rel, member_data in members.items():
                key = member_rel if single_root else f"{rel}::{member_rel}"
                if detect_archive_kind(member_data) is not None:
                    add_finding(findings, "BLOCK", "nested_archive", key, "nested archive inside ZIP blocked for manual inspection")
                else:
                    files[key] = member_data
        elif kind is not None:
            add_finding(findings, "BLOCK", "unsupported_archive", rel, f"compressed/archive format ({kind}) blocked for manual inspection")
        else:
            files[rel] = data

    for root in sorted({m[0] for rel in files if (m := NODE_MODULES_RE.match(rel))}):
        add_finding(findings, "BLOCK", "bundled_node_modules", root, "ships its own node_modules instead of declaring packages")

    declared_urls = {u for rel, data in files.items() if Path(rel).name in MANIFEST_NAMES for u in extract_urls(data)}
    items = [scan_file(rel, data, declared_urls, findings, is_exec=(rel in exec_paths)) for rel, data in sorted(files.items())]
    verdict = max((f["severity"] for f in findings), key=lambda s: SEVERITY_RANK[s], default="PASS")
    return {
        "verdict": verdict, "exit_code": SEVERITY_RANK[verdict], "target": str(target),
        "files_scanned": len(items), "finding_count": len(findings), "findings": findings, "items": items,
    }


def emit(text, stream):
    try:
        stream.write(text + "\n")
        stream.flush()
    except BrokenPipeError:  # keep interpreter shutdown from re-flushing and exiting 120
        os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
        raise


def main(argv=None):
    """Exit only with the documented codes 0/2/3/4; any crash, even mid-print, is 4 (ERROR)."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Offline pre-install security gate for skills, scripts, and models.")
    parser.add_argument("target", help="path to downloaded skill folder, script, archive, or binary/model directory")
    parser.add_argument("--json", action="store_true", help="emit JSON report to stdout")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse uses 2, which would read as REVIEW
        return 0 if exc.code in (0, None) else 4
    try:
        report = scan_target(args.target)
        if args.json:
            emit(json.dumps(report, sort_keys=True), sys.stdout)
        else:
            lines = [f"VERDICT: {report['verdict']} (files={report['files_scanned']}, findings={report['finding_count']})"]
            lines += [f"  [{f['severity']}] {f['rule']} ({f['path']}): {f['detail']}" for f in report["findings"]]
            emit("\n".join(lines), sys.stdout)
        return report["exit_code"]
    except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 - never exit 1 or report a partial verdict
        error = str(exc) or type(exc).__name__
        try:
            if args.json:
                emit(json.dumps({"verdict": "ERROR", "exit_code": 4, "error": error}, sort_keys=True), sys.stdout)
            else:
                emit(f"ERROR: {error}", sys.stderr)
        except OSError:
            pass
        return 4


if __name__ == "__main__":
    sys.exit(main())
