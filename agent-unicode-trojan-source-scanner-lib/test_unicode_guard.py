import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from unicode_guard import MAX_BYTES, scan


class UnicodeGuardTests(unittest.TestCase):
    def assert_all_flagged(self, text):
        expected = [(1, i, f"U+{ord(ch):04X}") for i, ch in enumerate(text, 1)]
        self.assertEqual(list(scan(text)), expected)

    def test_bidi_embeddings_overrides_and_pop(self):
        self.assert_all_flagged("\u202a\u202b\u202c\u202d\u202e")

    def test_bidi_isolates_even_when_balanced(self):
        self.assert_all_flagged("\u2066\u2067\u2068\u2069\u2069\u2069")

    def test_direction_marks(self):
        self.assert_all_flagged("\u061c\u200e\u200f")

    def test_zero_width_spaces_and_joiners(self):
        self.assert_all_flagged("\u200b\u200c\u200d\u2060")

    def test_utf8_bom_is_preserved(self):
        self.assertEqual(list(scan("\ufeffx\ufeff".encode())),
                         [(1, 1, "U+FEFF"), (1, 3, "U+FEFF")])

    def test_format_controls_beyond_bidi(self):
        self.assert_all_flagged("\u00ad\u2062\U000e0061\U000e007f")

    def test_invisible_joiner_and_fillers(self):
        self.assert_all_flagged("\u034f\u115f\u1160\u3164\uffa0")

    def test_variation_selectors_in_text(self):
        self.assertEqual(list(scan("x\ufe00y\ufe0f")),
                         [(1, 2, "U+FE00"), (1, 4, "U+FE0F")])

    def test_supplementary_variation_selectors(self):
        self.assert_all_flagged("\U000e0100\U000e01ef")

    def test_mongolian_variation_selectors(self):
        self.assert_all_flagged("\u180b\u180c\u180d\u180f")

    def test_c0_del_and_c1_controls(self):
        self.assert_all_flagged("\x00\x08\x0b\x0c\x1b\x1f\x7f\x80\x85\x9f")

    def test_unicode_separators_are_visible_findings(self):
        self.assert_all_flagged("\u2028\u2029")

    def test_newlines_and_tab_width(self):
        self.assertEqual(list(scan("\t\x00\r\n\x01\r\x02\n\x03")),
                         [(1, 2, "U+0000"), (2, 1, "U+0001"),
                          (3, 1, "U+0002"), (4, 1, "U+0003")])

    def test_columns_count_code_points(self):
        text = "\U0001f331e\u0301\u202e"
        for source in (text, text.encode()):
            self.assertEqual(list(scan(source)), [(1, 4, "U+202E")])

    def test_single_script_names_and_unmapped_letters(self):
        text = "caf\u00e9 \u0430\u0440\u0441 \u03b1\u03c1\u03bf \u8336 x_\u03c0"
        self.assertEqual(list(scan(text)), [])

    def test_cyrillic_lookalikes_before_and_after_latin(self):
        self.assertEqual(list(scan("\u0430b\u0441")),
                         [(1, 1, "U+0430"), (1, 3, "U+0441")])

    def test_greek_lookalikes_in_latin(self):
        self.assertEqual(list(scan("t\u03b1\u03c1\u039f")),
                         [(1, 2, "U+03B1"), (1, 3, "U+03C1"), (1, 4, "U+039F")])

    def test_greek_and_cyrillic_mix_without_latin(self):
        self.assertEqual(list(scan("\u03bf\u0430 \u0430")),
                         [(1, 1, "U+03BF"), (1, 2, "U+0430")])

    def test_compatibility_form_keeps_original_code_point(self):
        self.assertEqual(list(scan("x\U0001d6a8")), [(1, 2, "U+1D6A8")])

    def test_punctuation_and_lines_separate_names(self):
        self.assertEqual(list(scan("x.\u0430+\u03bf\nx")), [])

    def test_identifier_continuations(self):
        self.assertEqual(list(scan("_e\u0301_2\u043e")), [(1, 6, "U+043E")])

    def test_mixed_findings_stay_in_source_order(self):
        self.assertEqual(list(scan("\u202e\u0430z\ufe0f\u202c")),
                         [(1, 1, "U+202E"), (1, 2, "U+0430"),
                          (1, 4, "U+FE0F"), (1, 5, "U+202C")])

    def test_only_coordinates_and_code_point_leave_the_scanner(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            results = scan("quill\u202e")
            self.assertIs(iter(results), results)
            hit, = results
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(hit._asdict(), {"line": 1, "col": 6, "codepoint": "U+202E"})

    def test_invalid_utf8_rejected_before_iteration(self):
        with self.assertRaises(ValueError) as error:
            scan(b"\x00quill\xff")
        self.assertNotIn("quill", repr(error.exception))
        self.assertIsNone(error.exception.__context__)

    def test_unpaired_surrogate_rejected(self):
        with self.assertRaises(ValueError) as error:
            scan("quill\ud800")
        self.assertNotIn("quill", repr(error.exception))
        self.assertIsNone(error.exception.__context__)

    def test_non_text_input_is_not_coerced(self):
        with self.assertRaises(TypeError):
            scan(42)

    def test_invalid_byte_limits(self):
        for limit in (-1, True, 1.5, MAX_BYTES + 1):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                scan("", max_bytes=limit)

    def test_multibyte_limit_applies_to_text_and_bytes(self):
        for source in ("\u200b", "\u200b".encode()):
            self.assertEqual(list(scan(source, max_bytes=3)), [(1, 1, "U+200B")])
            with self.assertRaises(ValueError):
                scan(source, max_bytes=2)

    def test_zero_limit_accepts_only_empty_input(self):
        self.assertEqual(list(scan(b"", max_bytes=0)), [])
        with self.assertRaises(ValueError):
            scan("x", max_bytes=0)

    def test_default_limit_never_silently_truncates(self):
        self.assertEqual(MAX_BYTES, 1 << 20)
        data = b" " * (MAX_BYTES - 1) + b"\x00"
        self.assertEqual(list(scan(data)), [(1, MAX_BYTES, "U+0000")])
        with self.assertRaises(ValueError):
            scan(data + b"x")


if __name__ == "__main__":
    unittest.main()
