"""Bounded Unicode source checks with location-only findings."""

import unicodedata as ud
from typing import Iterator, NamedTuple, Tuple, Union

MAX_BYTES = 1 << 20

# Common Greek and Cyrillic lookalikes of Latin letters, in that order.
# Keep the table escaped so its contents are unambiguous in source review.
_LOOKALIKES = frozenset(
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f"
    "\u03a1\u03a4\u03a5\u03a7\u03b1\u03b9\u03ba\u03bd\u03bf\u03c1"
    "\u03c4\u03c5\u03c7\u03f2\u03f3\u03f9"
    "\u0405\u0406\u0408\u0410\u0412\u0415\u041a\u041c\u041d\u041e"
    "\u0420\u0421\u0422\u0423\u0425\u0430\u0435\u043a\u043e\u0440"
    "\u0441\u0443\u0445\u0455\u0456\u0458\u0461\u0474\u0475\u04ae"
    "\u04af\u04bb\u04c0\u04cf\u0501\u051b\u051d"
)


class Finding(NamedTuple):
    line: int
    col: int
    codepoint: str


def _hidden(ch: str) -> bool:
    # Cf covers bidi controls, joiners, zero-width spaces, BOM and tags.
    if ch in "\t\r\n":
        return False
    n = ord(ch)
    return (
        ud.category(ch) in {"Cc", "Cf", "Zl", "Zp"}
        or n in {0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0}
        or 0x180B <= n <= 0x180F  # Mongolian selectors and vowel separator
        or 0xFE00 <= n <= 0xFE0F
        or 0xE0100 <= n <= 0xE01EF
    )


def _identifier(text: str, start: int) -> Tuple[int, bool]:
    """Look ahead once so even a leading lookalike is reported in order."""
    scripts = set()
    end = start
    while end < len(text):
        ch = text[end]
        if not ("_" + ch).isidentifier():
            break
        if ch.isascii() and ch.isalpha():
            scripts.add("LATIN")
        elif ch.isalpha():
            # Normalize one character for comparison, never the source offsets.
            letter = ud.normalize("NFKC", ch)[0]
            script = ud.name(letter, "").partition(" ")[0]
            if script in {"LATIN", "GREEK", "CYRILLIC"}:
                scripts.add(script)
        end += 1
    return end, len(scripts) > 1


def _findings(text: str) -> Iterator[Finding]:
    line = col = 1
    end = mixed_end = 0
    for i, ch in enumerate(text):
        if ch in "\r\n":
            if ch == "\r" or i == 0 or text[i - 1] != "\r":
                line += 1
            col = 1
            continue
        if i >= end and ch.isidentifier():
            end, mixed = _identifier(text, i)
            if mixed:
                mixed_end = end
        if _hidden(ch) or (
            i < mixed_end
            and (ch in _LOOKALIKES or ud.normalize("NFKC", ch) in _LOOKALIKES)
        ):
            yield Finding(line, col, f"U+{ord(ch):04X}")
        col += 1


def scan(source: Union[str, bytes], *, max_bytes: int = MAX_BYTES) -> Iterator[Finding]:
    """Validate the entire input now, then yield one-based locations in order."""
    if type(max_bytes) is not int or not 0 <= max_bytes <= MAX_BYTES:
        raise ValueError("invalid byte limit")
    if type(source) not in (str, bytes):
        raise TypeError("expected str or bytes")
    # Reject large strings before allocating an encoded copy.
    if len(source) > max_bytes:
        raise ValueError("byte limit exceeded")
    try:
        if isinstance(source, bytes):
            source = source.decode("utf-8")
        elif len(source.encode("utf-8")) > max_bytes:
            raise ValueError("byte limit exceeded")
    except UnicodeError:
        # Raise outside the handler so the codec error cannot expose the input.
        pass
    else:
        return _findings(source)
    raise ValueError("invalid UTF-8")
