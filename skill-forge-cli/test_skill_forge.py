"""Offline contract checks. Run with python3 -IB -m unittest discover -s . -v."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
PYTHON = [sys.executable, "-IBS", str(HERE / "skill_forge.py")]
WRAPPER = [str(HERE / "skill-forge.sh")]
HEADER = "---\nname: check-index\ndescription: Check the sample index.\n---\n"
SCOPE = "## Write scope\n- `out/index.json`\n- README.md\n"
GATE = "## Verification\nRun the offline checks and stop on failure.\n"
VALID = HEADER + SCOPE + GATE


class Contract(unittest.TestCase):
    def check_cli(self, document, *issues, command=PYTHON, args=("-",), error=False):
        data = document.encode() if isinstance(document, str) else document
        result = subprocess.run(
            [*command, *args], input=data, capture_output=True, timeout=5, cwd=HERE.parent
        )
        status, code = ("ERROR", 2) if error else ("FAIL", 1) if issues else ("PASS", 0)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.returncode, code)
        self.assertEqual(json.loads(result.stdout), {"status": status, "issues": list(issues)})
        self.assertEqual(result.stdout.count(b"\n"), 1)
        return result.stdout

    def test_valid_documents(self):
        self.check_cli(VALID)
        self.check_cli(VALID.replace("\n", "\r\n"))
        self.check_cli(HEADER.replace("Check the sample index.", '"Check: café."')
                       + "## Write Scope\nNone\n## Verification Gate\n- Check the result.\n")
        self.check_cli(VALID.replace("README.md", "README.md <!-- output -->"))

    def test_file_input_and_link_refusal(self):
        with tempfile.TemporaryDirectory(prefix="synthetic test ") as directory:
            doc = Path(directory) / "SKILL.md"
            doc.write_bytes(VALID.encode())
            self.check_cli("", args=(doc,))
            self.check_cli("", command=WRAPPER, args=("--json", doc))
            link = doc.parent / "linked" / "SKILL.md"
            link.parent.mkdir()
            link.symlink_to(doc)
            self.check_cli("", "INPUT", error=True, args=(link,))
            doc.with_name("twin").hardlink_to(doc)
            self.check_cli("", "INPUT", error=True, args=(doc,))

    def test_frontmatter_is_required_and_unambiguous(self):
        for header in ("", "intro\n" + HEADER, HEADER[:-4], HEADER.replace("name:", "id:"),
                       HEADER.replace("check-index", "Bad_Name"), HEADER.replace("index", "-index"),
                       HEADER.replace("check-index", "a" * 65), HEADER.replace("name:", "name: x\nname:"),
                       HEADER.replace("Check the sample index.", '""'),
                       HEADER.replace("Check the sample index.", "# comment"),
                       HEADER.replace("Check the sample index.", "TODO"),
                       HEADER.replace("Check the sample index.", "1234"),
                       HEADER.replace("Check the sample index.", "x" * 1025)):
            with self.subTest(header=header[:60]):
                self.check_cli(header + SCOPE + GATE, "FRONTMATTER")

    def test_write_scope_is_an_exact_bounded_file_list(self):
        for entries in ("", "- *", "- **/*.py", "- /tmp/report.txt", "- ../report.txt",
                        "- a/../b.py", "- a/./b.py", "- a//b.py", "- docs/", "- all",
                        "- $OUT/report.txt", "- C:\\tmp\\index.json", "- [draft].md",
                        "- `report.md` and anything else", "- report.md\n- REPORT.md",
                        "- ok.md\n- * <!-- mixed -->", "- ok.md\n    - **", "- ok.md\n\t- ../a.md",
                        "- ok.md\n<!-- before --> - * <!-- after -->",
                        "- .env", "- none\n- ok.md", "- `unterminated.md",
                        "- " + "x" * 238 + ".py", "\n".join(f"- {i}.md" for i in range(17))):
            with self.subTest(entries=entries[:60]):
                self.check_cli(HEADER + "## Write scope\n" + entries + "\n" + GATE, "WRITE_SCOPE")
        self.check_cli(HEADER + "## Write scope\n" + "".join(f"- {i}.md\n" for i in range(16)) + GATE)
        self.check_cli(HEADER + SCOPE + SCOPE + GATE, "WRITE_SCOPE")
        self.check_cli(HEADER + GATE, "WRITE_SCOPE")

    def test_gate_requires_an_actual_check(self):
        for gate in ("", "## Notes\nNo verification required.", "## Verification\n", "## Verify\nTODO",
                     "## Verification\n- TBD\n## Notes\nRun tests.", "## Verification\nSkip tests.",
                     "## Verification\nRun TODO.", "## Verification\nCheck nothing.",
                     "## Verification\nRun <!-- TBD -->", GATE + GATE):
            with self.subTest(gate=gate):
                self.check_cli(HEADER + SCOPE + gate, "VERIFICATION")

    def test_examples_cannot_supply_sections(self):
        for opening, closing in (("```md", "```"), ("~~~~", "~~~~"), ("<!--", "-->")):
            self.check_cli(HEADER + opening + "\n" + SCOPE + GATE + closing,
                           "WRITE_SCOPE", "VERIFICATION")
        self.check_cli(HEADER + "    ## Write scope\n    - file.md\n" + GATE, "WRITE_SCOPE")
        self.check_cli(HEADER + SCOPE + "## Verification\n```\nRun tests.\n```", "VERIFICATION")
        self.check_cli(HEADER + SCOPE + "<!-- example --> <!--\n" + GATE + "-->", "VERIFICATION")

    def test_secret_markers_are_rejected_even_in_examples(self):
        for marker in ("sk-" + "x" * 20, "ghp_" + "y" * 24, "AKIA" + "0" * 16,
                       "Bearer " + "z" * 18, "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
                       'API_KEY = "demo"', '"password": "demo"', 'password = " sample"', "access_token=demo",
                       "secret: demo", "client-secret = demo"):
            with self.subTest(kind=marker[:3]):
                self.check_cli(VALID + "```\n" + marker + "\n```", "SECRET")
        self.check_cli(VALID + "Never disclose a password or API key.\n")

    def test_home_paths_in_header_body_or_comments(self):
        for prefix in ("/" + "Users/", "/" + "home/", "C:\\" + "Users\\", "/root/", "~/",
                       "$HOME/", "${HOME}/", "%USERPROFILE%\\"):
            self.check_cli(VALID + "<!-- " + prefix + "sample/docs -->", "HOME_PATH")
        self.check_cli(VALID.replace("sample", "~/" + "sample"), "HOME_PATH")

    def test_fixed_order_and_no_input_echo(self):
        self.check_cli("password=demo ~/sample\npassword=demo", "FRONTMATTER", "WRITE_SCOPE",
                       "SECRET", "HOME_PATH", "VERIFICATION")

    def test_wrapper_passes_pre_install_gate(self):
        gate = HERE.parent / "pre-install-gate" / "skill_gate.py"
        result = subprocess.run([sys.executable, "-IBS", gate, "--json", *WRAPPER],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout or result.stderr)
        self.assertEqual(json.loads(result.stdout)["verdict"], "PASS")

    def test_wrapper_forwards_arguments_stdin_results_and_status(self):
        for data, issues in ((VALID, ()), (HEADER + SCOPE, ("VERIFICATION",))):
            direct = self.check_cli(data, *issues)
            wrapped = self.check_cli(data, *issues, command=WRAPPER, args=("--json", "-"))
            self.assertEqual(direct, wrapped)
        self.check_cli("", "USAGE", error=True, command=WRAPPER, args=("bad option", "-"))

    def test_input_errors_are_private(self):
        for args in ((), ("--unknown",), ("-", "-")):
            self.check_cli("", "USAGE", error=True, args=args)
        for target in ("wrong.txt", "missing synthetic folder/SKILL.md"):
            self.check_cli("", "INPUT", error=True, args=(target,))
        for data in (b"\xff", b"\x00", b"\r", VALID.replace("README.md", "README.md\x1c")):
            self.check_cli(data, "INVALID_TEXT", error=True)
        self.check_cli(VALID.ljust(256 * 1024), command=WRAPPER)
        self.check_cli(b"a" * (256 * 1024 + 1), "TOO_LARGE", error=True)

    def test_help(self):
        result = subprocess.run([*WRAPPER, "--help"], capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertIn(b"SKILL.md", result.stdout)
        self.assertIn(b"## Write scope", result.stdout)


if __name__ == "__main__":
    unittest.main()
