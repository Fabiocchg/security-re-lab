import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from json_guard import JSONGuardError, loads


class GuardTests(unittest.TestCase):
    def reject(self, *payloads, **limits):
        for index, payload in enumerate(payloads):
            with self.subTest(case=index), self.assertRaises(JSONGuardError):
                loads(payload, **limits)

    def test_mixed_values_and_whitespace(self):
        data = ' \t{"a":[true,false,null,{},[]],"b":-2.5e+2}\r\n'
        self.assertEqual(loads(data), {"a": [True, False, None, {}, []], "b": -250.0})

    def test_utf8_bytes_and_bytearray(self):
        data = '"雪"'.encode()
        self.assertEqual(loads(data), "雪")
        self.assertEqual(loads(bytearray(data)), "雪")

    def test_unsupported_input_types(self):
        class Text(str):
            pass

        self.reject(None, 1, {}, memoryview(b"1"), Text("1"))

    def test_invalid_encoding_and_byte_order_marks(self):
        self.reject(b'"\xff"', b'"\xc0\xaf"', b"\xef\xbb\xbf0", "\ufeff0", b"\xff\xfe0\x00")

    def test_byte_budget_includes_whitespace_and_utf8_width(self):
        for data in ('"é" ', b'"\xc3\xa9" ', bytearray(b'"\xc3\xa9" ')):
            self.assertEqual(loads(data, max_bytes=5), "é")
            self.reject(data, max_bytes=4)

    def test_invalid_limits(self):
        for name in ("max_bytes", "max_depth", "max_string_length",
                     "max_array_items", "max_object_keys"):
            for value in (True, -1, 1.5, None, "4"):
                with self.subTest(limit=name, value=value):
                    self.reject("0", **{name: value})

    def test_zero_limits(self):
        self.assertEqual(loads("0", max_depth=0), 0)
        self.reject("[]", "{}", max_depth=0)
        self.reject("0", max_bytes=0)
        self.assertEqual(loads('{"":""}', max_string_length=0), {"": ""})
        self.assertEqual(loads("[]", max_array_items=0), [])
        self.assertEqual(loads("{}", max_object_keys=0), {})

    def test_mixed_container_depth(self):
        data = '{"a":[{}]}'
        self.assertEqual(loads(data, max_depth=3), {"a": [{}]})
        self.reject(data, max_depth=2)

    def test_deep_input_is_a_guard_error(self):
        self.reject("[" * 50_000 + "]" * 50_000)

    def test_default_depth_boundary(self):
        data = "[" * 64 + "0" + "]" * 64
        value = loads(data)
        for _ in range(64):
            value, = value
        self.assertEqual(value, 0)
        self.reject("[" + data + "]")

    def test_quoted_delimiters_and_escaped_backslash(self):
        data = r'["[\"{]},\\"]'
        self.assertEqual(loads(data, max_depth=1, max_array_items=1), ['["{]},\\'])

    def test_same_key_in_different_objects(self):
        data = '{"a":{"a":1},"b":{"a":2}}'
        self.assertEqual(loads(data), {"a": {"a": 1}, "b": {"a": 2}})

    def test_duplicate_keys_even_after_null(self):
        self.reject('{"a":null,"b":0,"a":1}', '[{"":0,"":0}]')

    def test_duplicates_after_unescaping(self):
        self.reject(r'{"a":1,"\u0061":2}', r'{"🚀":1,"\ud83d\ude80":2}')

    def test_decoded_code_point_length(self):
        data = r'"\u0061\ud83d\ude80"'
        self.assertEqual(loads(data, max_string_length=2), "a🚀")
        self.reject(data, max_string_length=1)

    def test_string_budget_applies_to_keys(self):
        self.assertEqual(loads(r'{"\u0061":0}', max_string_length=1), {"a": 0})
        self.reject('{"ab":0}', max_string_length=1)

    def test_unpaired_surrogates(self):
        self.reject(r'"\ud800"', r'{"\udfff":0}', '"\ud800"', b'"\xed\xa0\x80"')

    def test_control_characters_in_decoded_keys(self):
        self.reject(r'{"a\nb":1}', r'{"\u0000":0}', r'{"\u007f":1}', '{"\x85":2}')

    def test_control_characters_in_values_must_be_escaped(self):
        self.assertEqual(loads(r'"\n\t\u0000"'), "\n\t\x00")
        self.reject('"\n"', '"\x00"')

    def test_array_item_limit_is_local(self):
        self.assertEqual(loads("[[1,2],[3,4]]", max_array_items=2), [[1, 2], [3, 4]])
        self.reject("[[1,2,3]]", max_array_items=2)

    def test_object_key_limit_is_local(self):
        self.assertEqual(loads('{"a":{"b":1}}', max_object_keys=1), {"a": {"b": 1}})
        self.reject('{"a":{"b":1,"c":2}}', max_object_keys=1)

    def test_nonfinite_literals(self):
        self.reject("NaN", "[Infinity]", '{"a":-Infinity}', "+Infinity")
        self.assertEqual(loads('"NaN"'), "NaN")

    def test_float_overflow(self):
        self.assertEqual(loads("1e308"), 1e308)
        self.reject("1e309", "[-1e309]")

    def test_oversized_integer(self):
        self.reject("9" * 1025, "-" + "8" * 5000)

    def test_number_budget_includes_sign_and_decimal_point(self):
        data = "-1." + "0" * 1021
        self.assertEqual(loads(data), -1.0)
        self.reject(data + "0")

    def test_invalid_number_grammar(self):
        self.reject("01", "+1", ".5", "1.", "1e", "1_0", "1٢")

    def test_malformed_structure(self):
        self.reject("", " \n", "[}", "[1,]", '{"a":1,}', '{"a" 0}', "{1:2}", "[1 2]", "[")

    def test_trailing_content(self):
        self.reject("null false", "[]{}", "0x", "{}\x00", "1\u00a0")

    def test_bad_string_escapes(self):
        self.reject(r'"\q"', r'"\u00xz"', r'"\u123"', '"unfinished')

    def test_rejection_does_not_echo_input(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            for data in ('{"marker":', '{"marker":0,"marker":1}', b'"marker\xff"', '"marker"'):
                with self.assertRaises(JSONGuardError) as caught:
                    loads(data, max_string_length=5 if data == '"marker"' else 20)
                error = caught.exception
                self.assertIsInstance(error, ValueError)
                self.assertIsNone(error.__context__)
                self.assertIsNone(error.__cause__)
                self.assertNotIn("marker", str(error) + repr(error) + repr(vars(error)))
        self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
