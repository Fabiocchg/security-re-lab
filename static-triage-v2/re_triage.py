"""Offline static triage of one approved redacted copy. Reports go to stdout."""

import hashlib
import heapq
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import zipfile
import zlib

# Import only from the trusted checkout, never from the evidence directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sec_lab as lab
from sec_lab import Hold, require
sys.path.pop(0)

WINDOW = 4096
MAX_ENTRIES = 256
MAX_DEPTH = 12
MAX_EXPANDED = 16 * 1024 * 1024
MAX_DIRECTORY = 256 * 1024
SHELL = rb"(?:ba|da|z|k)?sh\b|(?:pwsh|powershell|cmd)(?:\.exe)?\b"
CREDENTIAL = (rb"(?:^|[/\\\s\"'`])(?:\.aws[/\\]credentials|\.ssh[/\\]id_[\w-]+|"
              rb"\.docker[/\\]config\.json|\.kube[/\\]config|\.netrc|\.npmrc|"
              rb"\.env(?:\.[\w-]+)?|etc[/\\]shadow|\.git-credentials)\b")
PATTERNS = {
    "url": rb"\b(?:https?|ftps?|wss?)://[^\s<>\x00-\"']+",
    "domain": (rb"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,20}"
               rb"[a-z]{2,63}(?![\w-]|\.[\w-])"),
    "ipv4": rb"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
    "ipv6": rb"(?<![\w:])(?=[a-f0-9]{0,4}:)[a-f0-9:]{2,39}(?![\w:])",
    "credential_path": CREDENTIAL,
    "credential_read": (rb"\b(?:cat|open|readfile(?:sync)?|get-content|fopen)\b"
                        rb"[^\r\n\x00]{0,160}?" + CREDENTIAL),
    "shell": rb"\b(?:" + SHELL + rb")|\bshell\s*=\s*true\b|\bos\.system\s*\(",
    "eval": rb"\b(?:eval|exec|invoke-expression|iex)\b(?:\s*\(|[ \t]+)",
    "download_exec": (rb"\b(?:curl|wget|iwr|irm|invoke-webrequest)\b[^\r\n\x00|]{0,512}"
                      rb"\|[ \t]*(?:/bin/)?(?:" + SHELL + rb"|iex\b|invoke-expression\b)"),
}
PATTERNS = {key: re.compile(value, re.I) for key, value in PATTERNS.items()}


def request(argv):
    parser = lab.Parser(allow_abbrev=False, description=__doc__, usage=(
        "%(prog)s --case CASE-NNNNNN --reviewer R-NNNN --roe-sha256 HASH "
        "--sha256 HASH [--skill] [--strings [--rule TEXT] ...] "
        "[--format {json,markdown}] evidence-NNNNNN.bin"),
        epilog="Run beside roe.json. Use independently approved lowercase SHA-256 values.")
    parser.add_argument("--skill", action="store_true", help="inspect a redacted skill directory")
    parser.add_argument("--rule", action="append", default=[], help="literal ASCII, requires --strings")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    options, rest = parser.parse_known_args(argv)
    args = lab.request(rest)
    require(len(options.rule) <= 16 and (args.strings or not options.rule)
            and all(re.fullmatch(r"[ -~]{3,80}", r) and r.strip() for r in options.rule),
            "RULE")
    args.rules = [r.encode("ascii") for r in options.rule]
    args.skill = options.skill
    args.format = options.format
    return args


def indicators(data, rules):
    sample = data[:lab.SCAN_LIMIT]
    hits = {}
    checks = list(PATTERNS.items())
    checks.extend((f"rule_{i}", re.compile(re.escape(rule))) for i, rule in enumerate(rules, 1))
    for label, pattern in checks:
        count = 0
        offsets = []
        for match in pattern.finditer(sample):
            if label in ("ipv4", "ipv6"):
                try:
                    ipaddress.ip_address(match[0].decode("ascii"))
                except ValueError:
                    continue
            count += 1
            if count <= 8:
                offsets.append(match.start())
        if count:
            hits[label] = {"count": count, "offsets": offsets}
    return {"scanned_bytes": len(sample), "scan_limited": len(sample) < len(data), "hits": hits}


def analyze(data, args):
    windows = ((offset, data[offset:offset + WINDOW]) for offset in range(0, len(data), WINDOW))
    ranked = ((lab.entropy(chunk), -offset, len(chunk)) for offset, chunk in windows)
    result = {
        "bytes": len(data), "header": lab.header(data),
        "entropy_bits_per_byte": lab.entropy(data),
        "window_bytes": WINDOW, "window_count": (len(data) + WINDOW - 1) // WINDOW,
        "top_windows": [{"offset": -offset, "bytes": size, "entropy": value}
                        for value, offset, size in heapq.nlargest(8, ranked)],
    }
    if args.strings:
        result["indicators"] = indicators(data, args.rules)
    return result


def zip_members(data):
    # Bound central directory allocation before ZipFile builds its list.
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    require(end >= 0 and end + 22 <= len(data), "ZIP")
    disk, start, here, count, size, offset, comment = struct.unpack_from("<4H2LH", data, end + 4)
    require(disk == start == 0 and here == count and count <= MAX_ENTRIES
            and size <= MAX_DIRECTORY and offset + size == end and end + 22 + comment == len(data)
            and data[end - 20:end - 16] != b"PK\x06\x07", "ZIP_LAYOUT")
    files = {}
    total = 0
    seen = set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(len(archive.infolist()) == count, "ZIP_LAYOUT")
        for item in archive.infolist():
            name = item.filename
            path = name[:-1] if item.is_dir() else name
            parts = path.split("/")
            kind = stat.S_IFMT(item.external_attr >> 16)
            require(name == item.orig_filename and "\\" not in name and ":" not in name
                    and len(parts) <= MAX_DEPTH and not {"", ".", ".."}.intersection(parts)
                    and path not in seen and kind in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)
                    and not item.flag_bits & 1 and item.compress_type in (0, zipfile.ZIP_DEFLATED),
                    "ZIP_ENTRY")
            seen.add(path)
            if item.compress_type == zipfile.ZIP_STORED:
                require(item.compress_size == item.file_size, "ZIP_SIZE")
            total += item.file_size
            require(total <= MAX_EXPANDED, "ZIP_SIZE")
            require(not item.is_dir() or item.file_size == 0, "ZIP_ENTRY")
            content = archive.read(item)
            require(len(content) == item.file_size, "ZIP_SIZE")
            if not item.is_dir():
                files[name] = content
    return files


def read_skill(name, recheck):
    """Descriptor-relative traversal keeps links out of the evidence tree."""
    files = {}
    remaining = MAX_EXPANDED
    entries = MAX_ENTRIES

    def visit(parent, part, prefix, depth):
        nonlocal entries, remaining
        require(depth <= MAX_DEPTH, "SKILL_DEPTH")
        before = os.stat(part, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISDIR(before.st_mode) or
                (stat.S_ISREG(before.st_mode) and before.st_nlink == 1), "SKILL_ENTRY")
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        if stat.S_ISDIR(before.st_mode):
            flags |= os.O_DIRECTORY
        else:
            require(0 <= before.st_size <= remaining, "SKILL_SIZE")
        fd = os.open(part, flags, dir_fd=parent)
        try:
            expected = lab.fingerprint(before)
            require(lab.fingerprint(os.fstat(fd)) == expected, "SKILL_CHANGED")
            if stat.S_ISDIR(before.st_mode):
                with os.scandir(fd) as children:
                    for child in children:
                        entries -= 1
                        require(entries >= 0, "SKILL_COUNT")
                        path = prefix + "/" + child.name if prefix else child.name
                        visit(fd, child.name, path, depth + 1)
            else:
                recheck()
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    content = stream.read(before.st_size + 1)
                require(len(content) == before.st_size, "SKILL_CHANGED")
                remaining -= len(content)
                files[prefix] = content
            require(lab.fingerprint(os.fstat(fd)) == expected
                    and lab.fingerprint(os.stat(part, dir_fd=parent, follow_symlinks=False))
                    == expected, "SKILL_CHANGED")
        finally:
            os.close(fd)

    recheck()
    visit(None, name, "", 0)
    require("SKILL.md" in files, "SKILL_MANIFEST")
    return files


def skill_digest(files):
    digest = hashlib.sha256(b"skill-v1\0")
    for path in sorted(files):
        digest.update(path.encode("utf-8") + b"\0" + hashlib.sha256(files[path]).digest())
    return digest.hexdigest()


def review(args):
    recheck = lab.authorize(args)
    report = {"status": "STATIC_ONLY", "STOP": 0, "FIRST_FAIL": None,
              "sha256": args.sha256, "roe_sha256": args.roe_sha256,
              "string_checks": args.strings, "custom_rules": len(args.rules)}
    if args.skill:
        files = read_skill(args.artifact, recheck)
        require(skill_digest(files) == args.sha256, "ARTIFACT_SHA256")
        report["kind"] = "skill"
    else:
        data, _ = lab.read_local(args.artifact, lab.COPY_LIMIT, "ARTIFACT", before_read=recheck)
        require(hashlib.sha256(data).hexdigest() == args.sha256, "ARTIFACT_SHA256")
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            files = zip_members(data)
            wheel = any(re.fullmatch(r"[^/]+\.dist-info/WHEEL", path) for path in files)
            report["kind"] = "wheel candidate" if wheel else "zip"
            report["archive_bytes"] = len(data)
        else:
            files = {"": data}
            report["kind"] = "file"
    report["items"] = [dict(index=i, **analyze(files[path], args))
                       for i, path in enumerate(sorted(files), 1)]
    report["checked_utc"] = recheck().isoformat().replace("+00:00", "Z")
    return report


def markdown(report):
    lines = ["# Static triage", "", f"STATIC_ONLY · {report['kind']} · {report['checked_utc']}",
             "", f"SHA-256 `{report['sha256']}`", "", f"Grant `{report['roe_sha256']}`",
             "", f"Items {len(report['items'])} · Custom rules {report['custom_rules']}",
             "", "Indicators are possible references only. Static review cannot establish safety."]
    if not report["string_checks"]:
        lines += ["", "Text checks disabled."]
    for item in report["items"]:
        header = item["header"]
        lines += ["", f"## Item {item['index']} · {item['bytes']} bytes",
                  "", f"{header['format']} ({header['state']}) · "
                  f"{item['entropy_bits_per_byte']} bits/byte",
                  "", f"Top windows of {item['window_count']} (offset, bytes, bits/byte)"]
        for window in item["top_windows"]:
            lines.append(f"- {window['offset']}, {window['bytes']}, {window['entropy']}")
        if "indicators" in item:
            scan = item["indicators"]
            lines += ["", f"Text scan covered {scan['scanned_bytes']} bytes"
                      + (" (limited)" if scan["scan_limited"] else "") + "."]
            if not scan["hits"]:
                lines.append("No matching indicators in this range.")
            for key, hit in scan["hits"].items():
                lines.append(f"- `{key}` × {hit['count']} at {', '.join(map(str, hit['offsets']))}")
    return "\n".join(lines)


def main(argv=None):
    try:
        args = request(argv)
        report = review(args)
        print(markdown(report) if args.format == "markdown" else json.dumps(report, sort_keys=True))
        return 0
    except Hold as exc:
        reason = str(exc)
    except (OSError, ValueError, OverflowError, RuntimeError, EOFError, struct.error,
            zipfile.BadZipFile, zlib.error):
        reason = "INPUT"
    print(json.dumps({"status": "HOLD", "STOP": 1, "FIRST_FAIL": reason}, sort_keys=True))
    return 2


if __name__ == "__main__":
    sys.exit(main())
