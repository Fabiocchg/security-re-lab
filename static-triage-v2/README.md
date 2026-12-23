# Static triage

Use Python 3.11+ on POSIX with the trusted [parent inspector](../sec_lab.py) in place.
Run from a dedicated local directory containing only an approved redacted copy
and its [existing grant](../README.md). Keep it free of concurrent writers.
Obtain both lowercase SHA-256 values independently from the approving party.

```sh
python3 -IBS "$REPO/static-triage-v2/re_triage.py" \
  --case CASE-000001 --reviewer R-0001 \
  --roe-sha256 "$ROE_SHA256" --sha256 "$COPY_SHA256" \
  --strings --rule 'sample-marker' --format json evidence-000001.bin
```

Set `REPO` to the absolute checkout path. Substitute the approved case, reviewer and
evidence number. Use `--format markdown` for a human-readable report. Exit 0
means static review completed. Exit 2 returns only a JSON refusal. Output goes
to stdout. Keep reports private because hashes can identify evidence.

- Binary copies, ZIPs and wheels use the same evidence basename and 64 MiB limit.
  ZIPs must start with a standard ZIP signature. Only ordinary stored or deflated
  members are inspected in memory. A top-level `*.dist-info/WHEEL` marker suggests
  a wheel. No nested expansion, signature verification or package installation.
- Add `--skill` for a directory named `evidence-000001.bin` with a root `SKILL.md`.
  The grant must cover every file. Its artifact digest is SHA-256 over
  `skill-v1` followed by a NUL byte, then for every file in Unicode path order,
  its relative UTF-8 path with slash separators, a NUL byte and the raw 32-byte
  SHA-256 of its content. Empty directories do not affect the digest.
- Both containers are limited to 256 entries, 12 levels and 16 MiB of contents.
  Links and special files are refused. ZIP central directories are capped at
  256 KiB. Item numbers follow sorted file paths, starting at 1.
- Each item includes header classification and the eight highest-entropy
  non-overlapping 4 KiB windows, including a possible short tail in the ranking.
  Text checks require both `--strings` and grant permission. They inspect the
  first 64 KiB per item for ASCII indicators, reporting counts and up to eight
  zero-based byte offsets per category. Matched text and paths are omitted.
  Up to 16 repeated `--rule` options accept case-sensitive printable ASCII literals
  of 3–80 characters. Use public markers only. Arguments may appear in shell history.
- Patterns can match documentation or filenames and miss encoded content.
  Read and download indicators reflect nearby text. They cannot establish
  execution, access, intent or safety.

Run the generated-fixture tests from this directory.

```sh
python3 -IBS -m unittest discover -s . -p 'test_re_triage.py'
```
