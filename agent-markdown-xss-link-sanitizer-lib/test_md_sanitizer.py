import unittest

from md_sanitizer import MAX_INPUT_BYTES, sanitize


URL = "https://" + "x" * 63 + ".invalid/guide"


class SanitizerTests(unittest.TestCase):
    def test_prose(self):
        prose = "# Café & tea\n\nx < y and z > 1. See [v2]: **ready**. 🌱"
        self.assertEqual(sanitize(prose), prose)

    def test_https_with_query_and_parentheses(self):
        text = f"Read [more]({URL}_(v2)?a=1&b=2#notes)."
        self.assertEqual(sanitize(text), text)

    def test_angle_links(self):
        text = f"<{URL}> or [docs](<{URL.upper()}>)"
        self.assertEqual(sanitize(text), text)
        self.assertEqual(sanitize(f"<{URL}/OnClick=hidden()>"), "")

    def test_javascript_nested_calls(self):
        text = 'Read [this](JaVaScRiPt:outer(inner(")hidden"))).'
        self.assertEqual(sanitize(text), "Read this.")

    def test_vbscript_controls(self):
        self.assertEqual(sanitize("[x]( Vb\tScR\niPt\x00:secret )"), "x")

    def test_data_image(self):
        self.assertEqual(sanitize("![plot](DATA:image/png;base64,hidden)"), "plot")

    def test_mixed_entities(self):
        text = "[go](j&#97;va&#x53;cr&Tab;ipt&colon;hidden)"
        self.assertEqual(sanitize(text), "go")

    def test_repeated_encoding(self):
        self.assertEqual(sanitize("[go](java&amp;#115;cript%3Ahidden)"), "go")

    def test_unknown_scheme_and_relative_link(self):
        self.assertEqual(sanitize("[a](custom:secret) [b](//secret)"), "a b")

    def test_adjacent_destinations(self):
        self.assertEqual(sanitize(f"[x](data:,secret)[y]({URL})"), f"x[y]({URL})")

    def test_unclosed_destination(self):
        self.assertEqual(sanitize("A [b](javascript:call(1) secret"), "A b")

    def test_reference_definition(self):
        for nl in ("\n", "\r", "\r\n"):
            text = nl.join(["[see][id]", "", "[id]:", "  javascript:secret", "end"])
            self.assertEqual(sanitize(text), nl.join(["[see][id]", "", "id", "end"]))
        self.assertNotIn("secret", sanitize(r"[x\[y]:javascript:secret"))

    def test_https_reference(self):
        text = f"[see][id]\n\n[id]: {URL}"
        self.assertEqual(sanitize(text), text)

    def test_escaped_closer(self):
        self.assertEqual(sanitize(r"[x](data:,a\)secret) ok"), "x ok")

    def test_handler_removal_and_href_escaping(self):
        text = f"""<A OnClIcK='hidden()' HREF="{URL}?x=1&y=2" onfocus=secret>go</A>"""
        self.assertEqual(sanitize(text), f'<a href="{URL}?x=1&amp;y=2">go</a>')

    def test_entity_obfuscated_href(self):
        text = '<a href="&#x6A;ava&NewLine;script&#58;secret">go</a>'
        self.assertEqual(sanitize(text), "go")

    def test_unquoted_href(self):
        self.assertEqual(sanitize("<a href=VbScrIpt:secret>go</a>"), "go")

    def test_duplicate_href(self):
        self.assertEqual(sanitize(f"<a href='{URL}' HREF=data:,hidden>x</a>"), "x")

    def test_non_link_attributes(self):
        text = """<p onload="a > b">hi<img src=x oNeRrOr='secret()'></p>"""
        self.assertEqual(sanitize(text), "hi")

    def test_script_body(self):
        text = "a<ScRiPt type='text/plain'>\nif (x<y) secret()\n</sCrIpT>b"
        self.assertEqual(sanitize(text), "ab")

    def test_nested_objects_and_frame(self):
        text = "a<object>hidden<object>1</object><iframe>2</iframe>3</object>b"
        self.assertEqual(sanitize(text), "ab")

    def test_unclosed_frame(self):
        self.assertEqual(sanitize("ok<iframe src='data:,hidden'>more"), "ok")

    def test_malformed_tag(self):
        self.assertEqual(sanitize('ok<a href="unfinished>secret'), "ok")

    def test_comments_splitting_link(self):
        self.assertEqual(sanitize("[x]<!-- note -->(java<b>script:secret)"), "x")

    def test_tag_reassembly(self):
        self.assertEqual(sanitize("<<i>script>secret</script>"), "")

    def test_link_reassembly(self):
        self.assertEqual(sanitize("[a][](data:,b)(javascript:secret)"), "")

    def test_exact_byte_limit(self):
        text = "é" * (MAX_INPUT_BYTES // 2)
        self.assertEqual(sanitize(text), text)

    def test_multibyte_overflow(self):
        with self.assertRaisesRegex(ValueError, "^input too large$"):
            sanitize("é" * (MAX_INPUT_BYTES // 2) + "x")

    def test_large_input_never_echoed(self):
        with self.assertRaisesRegex(ValueError, "^input too large$"):
            sanitize("<script>secret</script>" + "x" * MAX_INPUT_BYTES)

    def test_reject_invalid_text(self):
        with self.assertRaisesRegex(TypeError, "^expected text$"):
            sanitize(b"secret")
        with self.assertRaisesRegex(ValueError, "^invalid Unicode$"):
            sanitize("secret\ud800")


if __name__ == "__main__":
    unittest.main()
