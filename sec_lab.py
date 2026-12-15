"""Read one authorized local copy as data. No target execution, network or file output."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
import stat
import sys


ROE_LIMIT = 4096
COPY_LIMIT = 64 * 1024 * 1024
SCAN_LIMIT = 64 * 1024
MAX_STRINGS = 16
MAX_CHARS = 80
NAME = r"evidence-[0-9]{6}\.bin"
SHA = r"[0-9a-f]{64}"
CASE = r"CASE-[0-9]{6}"
REVIEWER = r"R-[0-9]{4}"
ROE_FIELDS = {
    "owner", "case", "reviewer", "action", "mode", "status", "redacted",
    "allow_strings", "start_utc", "end_utc", "artifacts",
}


class Hold(Exception):
    """Fixed refusal code. Never render untrusted input in an error."""


def require(condition, reason):
    if not condition:
        raise Hold(reason)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Hold("ARGUMENTS")


def request(argv):
    parser = Parser(allow_abbrev=False, description=__doc__, epilog=(
        "Run in a dedicated local directory containing roe.json and the copy. "
        "Both lowercase SHA-256 values must come from trusted independent records."))
    parser.add_argument("artifact", metavar="evidence-NNNNNN.bin")
    fields = {"case": CASE, "reviewer": REVIEWER, "sha256": SHA, "roe_sha256": SHA}
    for key in fields:
        parser.add_argument("--" + key.replace("_", "-"), action="append", required=True)
    parser.add_argument("--strings", action="store_true", help="include authorized ASCII previews")
    args = parser.parse_args(argv)
    require(re.fullmatch(NAME, args.artifact), "REQUEST")
    for key, pattern in fields.items():
        values = getattr(args, key)
        require(len(values) == 1 and re.fullmatch(pattern, values[0]), "REQUEST")
        setattr(args, key, values[0])
    return args


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def read_local(name, limit, label, before_read=None):
    """Only fixed or prevalidated basenames in the current directory."""
    try:
        initial = os.stat(name, follow_symlinks=False)
        require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1, label + "_FILE")
        require(0 <= initial.st_size <= limit, label + "_SIZE")
        expected = fingerprint(initial)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            require(fingerprint(os.fstat(fd)) == expected, label + "_CHANGED")
            if before_read:
                before_read()
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(initial.st_size + 1)
            require(len(data) == initial.st_size and fingerprint(os.fstat(fd)) == expected
                    and fingerprint(os.stat(name, follow_symlinks=False)) == expected,
                    label + "_CHANGED")
        finally:
            os.close(fd)
    except OSError:
        raise Hold(label + "_FILE") from None
    return data, initial.st_mtime_ns


def unique_object(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "ROE_SCHEMA")
    return result


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def utc(value):
    require(matches(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
            "WINDOW")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise Hold("WINDOW") from None


def now_utc():
    try:
        return datetime.now(timezone.utc)
    except (OSError, OverflowError, ValueError):
        raise Hold("WINDOW") from None


def pinned_grant(pin):
    raw, _ = read_local("roe.json", ROE_LIMIT, "ROE")
    require(hashlib.sha256(raw).hexdigest() == pin, "ROE_SHA256")
    return raw


def authorize(args):
    raw = pinned_grant(args.roe_sha256)
    try:
        grant = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise Hold("ROE_SCHEMA") from None
    require(isinstance(grant, dict) and grant.keys() == ROE_FIELDS, "ROE_SCHEMA")
    copies = grant["artifacts"]
    require(matches(r"[A-Z][A-Z0-9-]{1,39}", grant["owner"])
            and matches(CASE, grant["case"]) and matches(REVIEWER, grant["reviewer"])
            and isinstance(grant["allow_strings"], bool)
            and isinstance(copies, dict) and copies
            and all(matches(NAME, k) and matches(SHA, v) for k, v in copies.items()),
            "ROE_SCHEMA")
    require(grant["status"] == "granted" and grant["redacted"] is True
            and grant["action"] == "review_redacted_evidence"
            and grant["mode"] == "STATIC_ONLY", "AUTHORITY")
    require(grant["case"] == args.case and grant["reviewer"] == args.reviewer
            and copies.get(args.artifact) == args.sha256
            and (not args.strings or grant["allow_strings"]), "SCOPE")
    start, end = utc(grant["start_utc"]), utc(grant["end_utc"])

    def check_window():
        instant = now_utc()
        require(start <= instant < end, "WINDOW")
        return instant

    def recheck():
        pinned_grant(args.roe_sha256)
        return check_window()

    check_window()
    return recheck


def header(data):
    """Fixed-width identification fields only. Do not follow executable content."""
    magic = data[:4]
    size = len(data)

    def brief(fmt, state):
        return {"format": fmt, "state": state}

    def field(offset, width, order="little"):
        return int.from_bytes(data[offset:offset + width], order)

    if magic == b"\x7fELF":
        if size < 16:
            return brief("ELF", "truncated")
        if data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
            return brief("ELF", "invalid")
        bits = data[4] * 32
        order = "little" if data[5] == 1 else "big"
        length, offset = (52, 40) if bits == 32 else (64, 52)
        if size < length:
            return brief("ELF", "truncated")
        if field(offset, 2, order) != length or field(20, 4, order) != 1:
            return brief("ELF", "invalid")
        return dict(brief("ELF", "identified"), bits=bits, endian=order,
                    type=field(16, 2, order), machine=field(18, 2, order),
                    sections=field(offset + 8, 2, order))

    for order in ("little", "big"):
        tag = int.from_bytes(magic, order)
        if tag in (0xFEEDFACE, 0xFEEDFACF):
            bits = 64 if tag == 0xFEEDFACF else 32
            if size < (32 if bits == 64 else 28):
                return brief("Mach-O", "truncated")
            return dict(brief("Mach-O", "identified"), bits=bits, endian=order,
                        cpu_type=field(4, 4, order), type=field(12, 4, order),
                        commands=field(16, 4, order))
        if tag in (0xCAFEBABE, 0xCAFEBABF):
            # CAFEBABE also occurs outside Mach-O. Report only a candidate table.
            if size < 8:
                return brief("universal", "truncated")
            count = field(4, 4, order)
            width = 20 if tag == 0xCAFEBABE else 32
            if not 0 < count <= (size - 8) // width:
                return brief("unknown", "unrecognized")
            return dict(brief("Mach-O universal", "candidate"), endian=order,
                        architectures=count, entry_bytes=width)

    if data.startswith(b"MZ"):
        if size < 64:
            return brief("MZ", "truncated")
        offset = field(60, 4)
        if offset < 64 or data[offset:offset + 4] != b"PE\0\0":
            return brief("MZ", "unconfirmed")
        if offset + 24 > size:
            return brief("PE", "truncated")
        length = field(offset + 20, 2)
        if offset + 24 + length > size:
            return brief("PE", "truncated")
        code = field(offset + 24, 2)
        if code not in (0x10B, 0x20B) or length < (96 if code == 0x10B else 112):
            return brief("PE", "invalid")
        return dict(brief("PE", "identified"), bits=32 if code == 0x10B else 64,
                    endian="little", machine=field(offset + 4, 2),
                    sections=field(offset + 6, 2))
    return brief("unknown", "unrecognized")


def entropy(data):
    if not data:
        return 0.0
    probabilities = (count / len(data) for count in Counter(data).values())
    return round(math.fsum(-p * math.log2(p) for p in probabilities), 6) or 0.0


def previews(data):
    sample = data[:SCAN_LIMIT]
    items = []
    more = False
    for hit in re.finditer(rb"[ -~]{4,}", sample):
        if len(items) == MAX_STRINGS:
            more = True
            break
        items.append({"offset": hit.start(), "text": hit[0][:MAX_CHARS].decode("ascii"),
                      "clipped": len(hit[0]) > MAX_CHARS})
    return {"scanned_bytes": len(sample), "scan_limited": len(data) > len(sample),
            "more_matches": more, "items": items}


def review(args):
    recheck = authorize(args)
    data, mtime = read_local(args.artifact, COPY_LIMIT, "ARTIFACT", before_read=recheck)
    digest = hashlib.sha256(data).hexdigest()
    require(digest == args.sha256, "ARTIFACT_SHA256")
    receipt = {
        "status": "STATIC_ONLY", "STOP": 0, "FIRST_FAIL": None,
        "case": args.case, "reviewer": args.reviewer, "roe_sha256": args.roe_sha256,
        "artifact": args.artifact, "bytes": len(data), "mtime_ns": mtime,
        "sha256": digest, "expected_match": True, "header": header(data),
        "entropy_bits_per_byte": entropy(data),
    }
    if args.strings:
        receipt["strings"] = previews(data)
    receipt["checked_utc"] = recheck().isoformat().replace("+00:00", "Z")
    return receipt


def main(argv=None):
    try:
        result = review(request(argv))
    except Hold as exc:
        result = {"status": "HOLD", "STOP": 1, "FIRST_FAIL": str(exc)}
    print(json.dumps(result, sort_keys=True))
    return 2 if result["STOP"] else 0


if __name__ == "__main__":
    sys.exit(main())
