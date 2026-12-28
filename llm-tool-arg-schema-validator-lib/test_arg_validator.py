import io
import json
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout

from arg_validator import ValidationError, validate_args


def obj(**properties):
    return {"type": "object", "properties": properties, "additionalProperties": False}


TEXT = {"type": "string"}
COUNT = {"type": "integer"}
NUMBER = {"type": "number"}
SCHEMA = obj(label=TEXT, count=COUNT, active={"type": "boolean"})
SCHEMA["required"] = ["label"]


class ValidatorTests(unittest.TestCase):
    def reject(self, raw, schema, code, **limits):
        with self.assertRaises(ValidationError) as caught:
            validate_args(raw, schema, **limits)
        self.assertEqual(caught.exception.args, (code,))

    def test_clean_text_and_bytes(self):
        raw = '{"label":"oak","count":2}'
        for data in (raw, raw.encode()):
            self.assertEqual(validate_args(data, SCHEMA), {"label": "oak", "count": 2})

    def test_nested_values_keep_their_types(self):
        schema = obj(row=obj(scores={"type": "array", "items": NUMBER},
                             flag={"type": "boolean"}, note={"type": "null"}))
        value = {"row": {"scores": [2, -0.5], "flag": True, "note": None}}
        self.assertEqual(validate_args(json.dumps(value), schema), value)

    def test_root_must_be_an_object(self):
        self.reject("[]", obj(), "type_mismatch")
        self.reject('"oak"', TEXT, "invalid_schema")

    def test_preparsed_input_refused(self):
        self.reject({"label": "oak"}, SCHEMA, "invalid_input")

    def test_extra_properties_at_any_level(self):
        schema = obj(row=obj())
        for raw in ('{"x":1}', '{"row":{"x":1}}'):
            self.reject(raw, schema, "unexpected_property")

    def test_missing_required_property(self):
        self.reject('{"count":1}', SCHEMA, "missing_property")

    def test_bool_is_neither_integer_nor_number(self):
        for rule in (COUNT, NUMBER):
            self.reject('{"n":true}', obj(n=rule), "type_mismatch")

    def test_no_numeric_or_boolean_coercion(self):
        for token in ('"1"', "1.0", "1e0"):
            self.reject('{"n":' + token + '}', obj(n=COUNT), "type_mismatch")
        self.reject('{"flag":0}', obj(flag={"type": "boolean"}), "type_mismatch")

    def test_every_array_item_is_checked(self):
        schema = obj(values={"type": "array", "items": COUNT})
        self.reject('{"values":[1,2,null]}', schema, "type_mismatch")

    def test_nonfinite_constants(self):
        for token in ("NaN", "Infinity", "-Infinity"):
            self.reject('{"n":' + token + '}', obj(n=NUMBER), "non_finite")

    def test_exponent_overflow(self):
        self.reject('{"n":1e9999}', obj(n=NUMBER), "non_finite")

    def test_duplicate_keys_after_escape_decoding(self):
        raw = r'{"row":{"a":1,"\u0061":2}}'
        self.reject(raw, obj(row=obj(a=COUNT)), "duplicate_key")

    def test_utf8_only(self):
        for data in (b'{"label":"\xff"}', '{}'.encode("utf-16"), '{"label":"\ud800"}'):
            self.reject(data, SCHEMA, "invalid_json")

    def test_utf8_boundary_counts_bytes(self):
        raw = '{"label":"é"}'
        size = len(raw.encode())
        for data in (raw, raw.encode()):
            self.assertEqual(validate_args(data, SCHEMA, max_bytes=size)["label"], "é")
            self.reject(data, SCHEMA, "too_large", max_bytes=size - 1)

    def test_depth_counts_arrays_and_objects(self):
        schema = obj(rows={"type": "array", "items": obj()})
        raw = '{"rows":[{}]}'
        self.assertEqual(validate_args(raw, schema, max_depth=3), {"rows": [{}]})
        self.reject(raw, schema, "too_deep", max_depth=2)

    def test_default_limits_precede_decoding(self):
        raw = " " * 16382 + "{}"
        self.assertEqual(validate_args(raw, obj()), {})
        self.reject(raw + " ", obj(), "too_large")
        schema, data = obj(), {}
        for _ in range(15):
            schema, data = obj(row=schema), {"row": data}
        self.assertEqual(validate_args(json.dumps(data), schema), data)
        self.reject(json.dumps({"row": data}), obj(row=schema), "too_deep")
        self.reject("[" * 2000 + "]" * 2000, obj(), "too_deep")

    def test_escaped_quotes_and_brackets_do_not_change_depth(self):
        data = {"label": 'a"[[{{\\'}
        self.assertEqual(validate_args(json.dumps(data), SCHEMA, max_depth=1), data)

    def test_invalid_limits(self):
        for limits in ({"max_depth": True}, {"max_bytes": 0}, {"max_depth": 1.5}):
            self.reject("{}", obj(), "invalid_limits", **limits)

    def test_string_lengths_count_code_points(self):
        schema = obj(s=dict(TEXT, minLength=1, maxLength=2))
        for value in ("é", "éé"):
            self.assertEqual(validate_args(json.dumps({"s": value}), schema)["s"], value)
        for raw in ('{"s":""}', '{"s":"abc"}'):
            self.reject(raw, schema, "string_length")

    def test_regex_requires_full_match(self):
        schema = obj(s=dict(TEXT, pattern="[a-z]{2}"))
        self.assertEqual(validate_args('{"s":"ab"}', schema), {"s": "ab"})
        self.reject('{"s":"abc"}', schema, "pattern_mismatch")

    def test_enum_is_exact(self):
        schema = obj(s=dict(TEXT, enum=["red", "blue"]))
        self.assertEqual(validate_args('{"s":"red"}', schema), {"s": "red"})
        self.reject('{"s":"Red"}', schema, "enum_mismatch")

    def test_control_characters_in_strings(self):
        for char in ("\0", "\n", "\t", "\x1f", "\x7f", "\x85", "\x9f"):
            self.reject(json.dumps({"label": char}), SCHEMA, "invalid_string")

    def test_control_characters_in_keys(self):
        self.reject(r'{"a\u0000":1}', obj(), "invalid_string")

    def test_surrogate_pair_and_lone_surrogate(self):
        raw = r'{"label":"\ud83c\udf31"}'
        self.assertEqual(validate_args(raw, SCHEMA)["label"], "\U0001f331")
        self.reject(r'{"label":"\ud800"}', SCHEMA, "invalid_string")

    def test_all_objects_require_explicit_closure(self):
        for rule in ({"type": "object"}, dict(obj(), additionalProperties=True),
                     dict(obj(), additionalProperties=0)):
            self.reject("{}", obj(unused=rule), "invalid_schema")

    def test_required_names_must_be_declared_and_unique(self):
        for names in (["x"], ["label", "label"], "label"):
            self.reject("{}", dict(SCHEMA, required=names), "invalid_schema")

    def test_unsupported_schema_rejected_even_when_unused(self):
        for rule in ({"type": "array"}, {"type": "unknown"}, dict(COUNT, minimum=1),
                     {"type": "array", "items": dict(TEXT, typo=True)}):
            self.reject("{}", obj(unused=rule), "invalid_schema")

    def test_malformed_string_constraints(self):
        for options in ({"pattern": "["}, {"enum": []}, {"enum": ["a", 1]},
                        {"minLength": True}, {"maxLength": -1},
                        {"minLength": 2, "maxLength": 1}):
            self.reject("{}", obj(s=dict(TEXT, **options)), "invalid_schema")

    def test_no_echo_on_decode_or_validation_failure(self):
        output = io.StringIO()
        for raw in ('{"label":"CANARY"', '{"label":"CANARY"}{}', b'{"CANARY":"\xff"}',
                    '{"CANARY":1}', '{"CANARY":1,"CANARY":2}', '{"label":"CANARY"}'):
            with redirect_stdout(output), redirect_stderr(output):
                try:
                    validate_args(raw, obj(label=dict(TEXT, enum=["oak"])))
                except ValidationError as error:
                    self.assertIsNone(error.__context__)
                    self.assertIsNone(error.__cause__)
                    self.assertNotIn("CANARY", repr(error))
                    self.assertNotIn("CANARY", traceback.format_exc())
                else:
                    self.fail("expected refusal")
        self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
