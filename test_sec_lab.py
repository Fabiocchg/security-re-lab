"""Only generated data, the pinned synthetic fixtures and a test clock."""

from contextlib import chdir, redirect_stdout
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import sec_lab as lab


FIXTURES = Path(__file__).resolve().parent / "fixtures"
DEMO_PIN = "7dca7593d883543a5eeab32f4d6d84a4d278200db3b6d6cab0341070e525824b"
DEMO = [
    ("449f45390407393c5a94e3670904598537b98b86b398d563479083832eea0269", 140, "ELF", 32, 52),
    ("9135eef904f591ce50ac2a7da7594875919eb136775e07f01be16f5fabb90fc7", 59, "Mach-O", 64, 32),
    ("43042d536a09dbd05a6c8eb6bf344ac022cfc3002716e7aa0548073f9ee6d0ed", 225, "PE", 64, 200),
]
START = datetime(2026, 12, 15, 10, tzinfo=timezone.utc)
END = START + timedelta(hours=1)
NAME = "evidence-000017.bin"
DATA = b"INERT TEST DATA ONLY\0"


def digest(data):
    return sha256(data).hexdigest()


class Review(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(TemporaryDirectory())))
        self.clock = self.enterContext(patch.object(lab, "now_utc", return_value=START))
        self.roe = Path("roe.json")
        self.copy = Path(NAME)
        self.grant = {
            "owner": "TEST-ONLY", "case": "CASE-000017", "reviewer": "R-0012",
            "status": "granted", "action": "review_redacted_evidence", "mode": "STATIC_ONLY",
            "redacted": True, "allow_strings": True, "artifacts": {NAME: digest(DATA)},
            "start_utc": "2026-12-15T10:00:00Z", "end_utc": "2026-12-15T11:00:00Z",
        }
        self.write_grant()

    def write_grant(self, raw=None, **changes):
        if raw is None:
            raw = json.dumps(self.grant | changes).encode()
        self.pin = digest(raw)
        self.roe.write_bytes(raw)

    def cli(self, *extra, name=NAME, pin=None, expected=digest(DATA),
            case="CASE-000017", reviewer="R-0012"):
        output = io.StringIO()
        with redirect_stdout(output):
            code = lab.main(["--case", case, "--reviewer", reviewer, "--roe-sha256",
                             pin or self.pin, "--sha256", expected, name, *extra])
        result = json.loads(output.getvalue())
        if code == 0:
            self.assertEqual((result["status"], result["STOP"], result["FIRST_FAIL"]),
                             ("STATIC_ONLY", 0, None))
        else:
            self.assertEqual(code, 2)
            self.assertEqual(result, {"status": "HOLD", "STOP": 1,
                                      "FIRST_FAIL": result["FIRST_FAIL"]})
        return result

    def denied_before_access(self, reason, *extra, **options):
        with patch.object(os, "stat", wraps=os.stat) as metadata, \
                patch.object(os, "open", wraps=os.open) as opened:
            self.assertEqual(self.cli(*extra, **options)["FIRST_FAIL"], reason)
        for call in metadata.call_args_list + opened.call_args_list:
            self.assertFalse(str(call.args[0]).endswith(".bin"), call)

    def denied_before_read(self, reason):
        inode = self.copy.stat().st_ino
        original = os.fdopen

        def guarded_stream(fd, *args, **kwargs):
            self.assertNotEqual(os.fstat(fd).st_ino, inode, "artifact stream reached")
            return original(fd, *args, **kwargs)

        with patch.object(os, "fdopen", side_effect=guarded_stream):
            self.assertEqual(self.cli()["FIRST_FAIL"], reason)

    def test_packaged_receipts(self):
        with chdir(FIXTURES):
            for number, (pin, size, fmt, bits, offset) in enumerate(DEMO, 1):
                with self.subTest(fmt=fmt):
                    result = self.cli("--strings", name=f"evidence-{number:06d}.bin",
                                      pin=DEMO_PIN, expected=pin)
                    self.assertEqual((result["sha256"], result["bytes"]), (pin, size))
                    self.assertEqual(result["roe_sha256"], DEMO_PIN)
                    self.assertTrue(result["expected_match"])
                    self.assertIsInstance(result["mtime_ns"], int)
                    h = result["header"]
                    self.assertEqual((h["format"], h["bits"], h["state"]), (fmt, bits, "identified"))
                    self.assertEqual(result["strings"]["items"][0]["offset"], offset)
                    if fmt == "ELF":
                        self.assertEqual(result["strings"]["items"][0]["text"], "ABCDADEF")

    def test_request_syntax_and_exact_scope(self):
        for name in ("../" + NAME, "/" + NAME, "dir/" + NAME, "evidence-１２３４５６.bin", "*.bin"):
            self.denied_before_access("REQUEST", name=name)
        self.denied_before_access("REQUEST", expected="A" * 64)
        self.denied_before_access("REQUEST", "--case", "CASE-000017")
        self.denied_before_access("ARGUMENTS", "--as-of", "2026-12-15")
        self.denied_before_access("ARGUMENTS", "--str")
        for options in ({"case": "CASE-999999"}, {"reviewer": "R-1111"},
                        {"name": "evidence-000018.bin"}, {"expected": "0" * 64}):
            self.denied_before_access("SCOPE", **options)

    def test_missing_request_fails_before_any_file(self):
        with patch.object(lab, "read_local", side_effect=AssertionError("unexpected file access")):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(lab.main([NAME]), 2)
            self.assertEqual(json.loads(output.getvalue()),
                             {"status": "HOLD", "STOP": 1, "FIRST_FAIL": "ARGUMENTS"})

    def test_absent_or_incorrect_authority(self):
        with chdir(self.enterContext(TemporaryDirectory())):
            self.denied_before_access("ROE_FILE")
        self.denied_before_access("ROE_SHA256", pin="0" * 64)
        for change in ({"status": "revoked"}, {"redacted": 1}, {"redacted": False},
                       {"action": "other"}, {"mode": "other"}):
            self.write_grant(**change)
            self.denied_before_access("AUTHORITY")

    def test_strict_schema_and_limit(self):
        raw = json.dumps(self.grant).encode()
        for bad in (b"{", b"\xff", b"[]", b"{}", b'{"status":"revoked",' + raw[1:],
                    raw.replace(b'"artifacts": {', b'"artifacts": {"evidence-000017.bin":"",')):
            self.write_grant(bad)
            self.denied_before_access("ROE_SCHEMA")
        for change in ({"allow_strings": 1}, {"owner": ""}, {"unexpected": True},
                       {"artifacts": {}}, {"artifacts": {NAME: "a" * 63}}):
            self.write_grant(**change)
            self.denied_before_access("ROE_SCHEMA")
        self.write_grant(raw.ljust(4097))
        self.denied_before_access("ROE_SIZE")

    def test_window_is_half_open_and_utc_only(self):
        self.copy.write_bytes(DATA)
        self.assertEqual(self.cli()["checked_utc"], "2026-12-15T10:00:00Z")
        for instant in (START - timedelta(microseconds=1), END):
            self.clock.return_value = instant
            self.denied_before_access("WINDOW")
        self.clock.return_value = START
        for end in ("2026-12-15T10:00:00Z", "2026-02-31T12:00:00Z",
                    "2026-12-15T11:00:00", "2026-12-15T11:00:00+01:00"):
            self.write_grant(end_utc=end)
            self.denied_before_access("WINDOW")

    def test_expiry_before_read_or_release(self):
        self.copy.write_bytes(DATA)
        self.clock.side_effect = [START, END]
        self.denied_before_read("WINDOW")
        self.clock.side_effect = [START, START, END]
        self.assertEqual(self.cli("--strings")["FIRST_FAIL"], "WINDOW")

    def test_grant_changed_before_read(self):
        self.copy.write_bytes(DATA)

        def revoke():
            self.write_grant(status="revoked")
            return START

        self.clock.side_effect = revoke
        self.denied_before_read("ROE_SHA256")

    def test_grant_changed_before_release(self):
        self.copy.write_bytes(DATA)
        with patch.object(lab, "entropy", side_effect=lambda data: self.write_grant(status="revoked")):
            self.assertEqual(self.cli("--strings")["FIRST_FAIL"], "ROE_SHA256")

    def test_unmatched_bytes_return_no_content_or_metadata(self):
        self.copy.write_bytes(b"DIFFERENT")
        with patch.object(lab, "header", side_effect=AssertionError("unexpected analysis")):
            self.assertEqual(self.cli("--strings")["FIRST_FAIL"], "ARTIFACT_SHA256")

    def test_preview_requires_both_permissions(self):
        self.copy.write_bytes(DATA)
        self.assertNotIn("strings", self.cli())
        self.write_grant(allow_strings=False)
        self.assertNotIn("strings", self.cli())
        self.denied_before_access("SCOPE", "--strings")

    def test_absent_directory_fifo_and_links(self):
        self.assertEqual(self.cli()["FIRST_FAIL"], "ARTIFACT_FILE")
        for kind in ("directory", "fifo", "symlink", "hardlink"):
            with self.subTest(kind=kind), TemporaryDirectory() as work, chdir(work):
                self.write_grant()
                Path("other").write_bytes(DATA)
                if kind == "directory":
                    self.copy.mkdir()
                elif kind == "fifo":
                    os.mkfifo(NAME)
                elif kind == "symlink":
                    self.copy.symlink_to("other")
                else:
                    self.copy.hardlink_to("other")
                self.assertEqual(self.cli()["FIRST_FAIL"], "ARTIFACT_FILE")

    def test_linked_grants(self):
        for link in ("symlink_to", "hardlink_to"):
            with TemporaryDirectory() as work, chdir(work):
                Path("other").write_bytes(json.dumps(self.grant).encode())
                getattr(self.roe, link)("other")
                self.denied_before_access("ROE_FILE")

    def test_large_copy_is_never_opened(self):
        with self.copy.open("xb") as stream:
            stream.truncate(64 * 1024 * 1024 + 1)
        with patch.object(os, "open", wraps=os.open) as opened:
            self.assertEqual(self.cli()["FIRST_FAIL"], "ARTIFACT_SIZE")
        self.assertNotIn(NAME, [call.args[0] for call in opened.call_args_list])

    def test_change_during_read(self):
        self.copy.write_bytes(DATA)
        original = os.fdopen
        inode = self.copy.stat().st_ino

        def changed(fd, *args, **kwargs):
            if os.fstat(fd).st_ino == inode:
                with self.copy.open("ab") as f:
                    f.write(b"x")
            return original(fd, *args, **kwargs)

        with patch.object(os, "fdopen", side_effect=changed):
            self.assertEqual(self.cli()["FIRST_FAIL"], "ARTIFACT_CHANGED")

    def test_entropy_reference_values(self):
        for data, expected in ((b"", 0), (b"A" * 10, 0), (b"ABAB", 1),
                               (b"AAAB", 0.811278), (bytes(range(256)), 8)):
            self.assertEqual(lab.entropy(data), expected)

    def test_preview_byte_count_length_and_count_limits(self):
        data = b"abc\0" + b"x" * 100 + b"\0abcd" * 20
        result = lab.previews(data.ljust(65536, b"\0") + b"OUTSIDE")
        self.assertEqual((result["scanned_bytes"], len(result["items"])), (65536, 16))
        self.assertTrue(result["more_matches"] and result["scan_limited"])
        self.assertEqual(result["items"][0], {"text": "x" * 80, "offset": 4, "clipped": True})
        self.assertEqual(lab.previews(bytes(65536) + b"OUTSIDE")["items"], [])

    def test_header_variants(self):
        thin = struct.pack(">7I", 0xFEEDFACE, 7, 0, 1, 0, 0, 0)
        fat = struct.pack(">7I", 0xCAFEBABE, 1, 7, 0, 28, len(thin), 0) + thin
        elf = (b"\x7fELF\x02\x02\x01" + bytes(9)
               + struct.pack(">HHIQQQI6H", 1, 21, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0))
        pe = (b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0"
              + struct.pack("<HHIIIHHH", 332, 0, 0, 0, 0, 96, 0, 0x10B) + bytes(94))
        self.assertEqual(lab.header(thin)["bits"], 32)
        self.assertEqual(lab.header(fat)["state"], "candidate")
        self.assertEqual(lab.header(elf)["machine"], 21)
        self.assertEqual(lab.header(pe)["bits"], 32)

    def test_partial_or_unrecognized_headers(self):
        for data in (b"", b"text", b"MZ", b"MZ" + bytes(58) + b"\xff" * 4,
                     b"\x7fELF", b"\x7fELF" + bytes(60), b"\xcf\xfa\xed\xfe",
                     b"\xca\xfe\xba\xbe" + bytes(4), b"MZ" + bytes(58) + b"@\0\0\0PE\0\0"):
            self.assertNotEqual(lab.header(data)["state"], "identified")


if __name__ == "__main__":
    unittest.main()
