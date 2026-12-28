"""Reduce untrusted Markdown with inline HTML to a small HTTPS-only link subset."""

import html
import re

MAX_INPUT_BYTES = 64 * 1024

# Accept a literal scheme and a simple authority. Never try to enumerate or
# repeatedly decode spellings of forbidden schemes.
_HTTPS = re.compile(
    r"https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?"
    r"(?:[/?#][a-z0-9._~:/?#@!$%&*+,;=()-]*)?", re.I | re.ASCII
)
_RAW_TEXT = {"script", "iframe", "style"}
_DROP_BODY = _RAW_TEXT | {"object", "template", "svg", "math"}
_TAG = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9:-]*|[!?&])")
_TAIL = re.compile(r"""(?:[^<>"']|"[^"]*"|'[^']*')*>""")
_ATTR = re.compile(
    r"""\s+([^\s=/<>"']+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s<>"']+)))?"""
)


def _anchor(attributes):
    """Rebuild only a single unambiguous HTTPS href. Discard all other attributes."""
    url = None
    pos = 0
    while pos < len(attributes):
        attr = _ATTR.match(attributes, pos)
        if not attr:
            if attributes[pos:].strip() in ("", "/"):
                break
            return ""
        key, double, single, bare = attr.groups()
        if key.lower() == "href":
            if url is not None:
                return ""
            url = (double or single or bare or "").replace("&amp;", "&")
        pos = attr.end()
    if url and _HTTPS.fullmatch(url):
        return f'<a href="{html.escape(url)}">'
    return ""


def _strip_html(text):
    parts, hidden, anchors = [], [], []
    pos = 0
    while match := _TAG.search(text, pos):
        start = match.start()
        if not hidden:
            parts.append(text[pos:start])
        closing, name = match.groups()
        name = name.lower()
        if hidden and hidden[-1] in _RAW_TEXT and name != hidden[-1]:
            # A comparison like x<y in script text is not an opening tag.
            pos = match.end()
            continue
        if text.startswith("<!--", start):
            end = text.find("-->", start + 4)
            if end < 0:
                break
            pos = end + 3
            continue
        tail = _TAIL.match(text, match.end())
        if not tail:
            # An ambiguous tag may contain arbitrary attribute data.
            break
        pos = tail.end()
        if name in _DROP_BODY:
            if not closing:
                hidden.append(name)
            elif hidden and hidden[-1] == name:
                hidden.pop()
        elif not hidden and name == "a":
            if closing:
                if anchors and parts[anchors.pop()]:
                    parts.append("</a>")
            else:
                opening = _anchor(text[match.end():pos - 1])
                anchors.append(len(parts))
                parts.append(opening)
        elif not hidden and name == "https:":
            url = text[start + 1:pos - 1]
            # A slash can start an attribute in an HTML interpretation.
            if _HTTPS.fullmatch(url) and not re.search(r"/on[^/?#]*=", url, re.I):
                parts.append(text[start:pos])
    else:
        if not hidden:
            parts.append(text[pos:])
    for unclosed in anchors:
        parts[unclosed] = ""
    return "".join(parts)


_LINK = re.compile(r"(?:!?\[([^\[\]]*))?\](\s*\(|:)")
_LINE_END = re.compile(r"[\r\n]")


def _reference_start(text, link):
    """Keep inline prose like 'see [v2]: ready' outside reference definitions."""
    i = link.start() - 1
    while i >= 0 and text[i] in " \t>+*-0123456789.)":
        i -= 1
    # An escaped or nested bracket may be only part of the reference label.
    return link[1] is None or i < 0 or text[i] in "\r\n\\"


def _destination_end(text, start):
    """Find the matching parenthesis, including nested calls and quoted titles."""
    depth, quote, escaped = 1, None, False
    for pos in range(start, len(text)):
        char = text[pos]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if not depth:
                return pos
    return len(text)


def _links(text):
    parts = []
    pos = 0
    while link := _LINK.search(text, pos):
        parts.append(text[pos:link.start()])
        start = link.end()
        if link[2] == ":":
            if not _reference_start(text, link):
                parts.append(link[0])
                pos = start
                continue
            while start < len(text) and text[start].isspace():
                start += 1
            newline = _LINE_END.search(text, start)
            end = newline.start() if newline else len(text)
            pos = end
        else:
            end = _destination_end(text, start)
            pos = end + 1
        url = text[start:end].strip()
        if url.startswith("<") and url.endswith(">"):
            url = url[1:-1]
        if pos <= len(text) and _HTTPS.fullmatch(url):
            parts.append(text[link.start():pos])
        else:
            parts.append(link[1] if link[1] is not None else "&#93;")
    parts.append(text[pos:])
    return "".join(parts)


def sanitize(text: str) -> str:
    """Filter a string of at most MAX_INPUT_BYTES UTF-8 bytes."""
    if not isinstance(text, str):
        raise TypeError("expected text")
    try:
        if len(text) > MAX_INPUT_BYTES or len(text.encode("utf-8")) > MAX_INPUT_BYTES:
            raise ValueError("input too large")
    except UnicodeEncodeError:
        raise ValueError("invalid Unicode") from None
    # Check destinations after removing tags that could split Markdown syntax.
    result = _links(_strip_html(text))
    # Removing a label or tag can itself join fragments into fresh markup.
    # Reject unstable output instead of repeatedly rewriting attacker input.
    if result != text and _links(_strip_html(result)) != result:
        return ""
    return result
