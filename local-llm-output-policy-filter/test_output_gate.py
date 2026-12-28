import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from output_gate import Result, gate


STRING = {"type": "string"}


def closed(**fields):
    return {"type": "object", "properties": fields, "required": list(fields),
            "additionalProperties": False}


def call(**arguments):
    return json.dumps({"tool": "lookup", "arguments": arguments})


TOOLS = {"lookup": closed(query=STRING)}
NESTED = {"lookup": closed(rows={"type": "array", "items": closed(label=STRING)})}


class GateTests(unittest.TestCase):
    def blocked(self, raw, **options):
        result = gate(raw, **options)
        self.assertEqual(result.decision, "BLOCK")
        self.assertIsNone(result.value)
        self.assertTrue(result.reason)

    def test_clean_json_text_and_bytes(self):
        raw = '{"text":"Café, please!"}'
        self.assertEqual(gate(raw), Result("ALLOW", json.loads(raw)))
        self.assertEqual(gate(raw.encode()), gate(raw))

    def test_typed_tool_data_and_optional_field(self):
        schema = closed(id={"type": "integer"}, delta={"type": "number"},
                        exact={"type": "boolean"}, note={"type": "null"}, query=STRING)
        schema["required"].remove("note")
        raw = call(id=7, delta=-1.5, exact=True, query="guide/intro.txt")
        self.assertEqual(gate(raw, tools={"lookup": schema}), Result("ALLOW", json.loads(raw)))

    def test_plain_text_is_explicit_and_never_promoted_to_a_call(self):
        text = "The blue book is on the shelf."
        self.assertEqual(gate(text, plain_text=True), Result("ALLOW", text))
        self.blocked(text)
        raw = call(query="blue")
        self.assertEqual(gate(raw, tools=TOOLS, plain_text=True), Result("ALLOW", raw))

    def test_tool_requires_an_exact_allowlist_match(self):
        self.blocked(call(query="blue"))
        for name in ("", "Lookup", "lookup ", "other", None, [], 1):
            raw = json.dumps({"tool": name, "arguments": {"query": "blue"}})
            self.blocked(raw, tools=TOOLS)

    def test_closed_envelopes(self):
        for obj in ([], 1, None, "blue", {}, {"text": 1}, {"text": "a", "extra": 0},
                    {"tool": "lookup"}, {"tool": "lookup", "arguments": []},
                    {"tool": "lookup", "arguments": {"query": "a"}, "text": "b"}):
            self.blocked(json.dumps(obj), tools=TOOLS)

    def test_nested_required_and_unknown_fields(self):
        for rows in ([{}], [{"label": "a", "extra": 1}], ["a"], {"label": "a"}):
            self.blocked(call(rows=rows), tools=NESTED)
        self.blocked(call(), tools=TOOLS)
        self.blocked(call(query="a", extra="b"), tools=TOOLS)

    def test_types_do_not_coerce(self):
        for kind, value in (("integer", True), ("integer", 1.0), ("number", False),
                            ("boolean", 1), ("string", None), ("null", "null")):
            self.blocked(call(query=value), tools={"lookup": closed(query={"type": kind})})

    def test_bad_policies_never_silently_drop_constraints(self):
        schema = TOOLS["lookup"]
        for bad in (None, {}, STRING, dict(schema, additionalProperties=True),
                    dict(schema, required=["missing"]), dict(schema, required=["query"] * 2),
                    closed(query={"type": "string", "pattern": "x"})):
            self.blocked(call(query="blue"), tools={"lookup": bad})
        self.blocked(call(rows=[]), tools={"lookup": closed(rows={"type": "array", "items": {}})})

    def test_duplicate_keys_after_decoding(self):
        self.blocked(r'{"text":"a","\u0074ext":"b"}')
        self.blocked('{"tool":"lookup","arguments":{"query":"a","query":"b"}}', tools=TOOLS)

    def test_invalid_or_trailing_json_never_becomes_text(self):
        for raw in (None, {}, 1, b"", "", " ", "{", '{"text":}', '{"text":"a"}{}',
                    '{"text":"a",}', "plain words"):
            self.blocked(raw)

    def test_invalid_unicode(self):
        for raw in (b'{"text":"\xff"}', r'{"text":"\ud800"}', '{"text":"\udfff"}'):
            self.blocked(raw)

    def test_nonfinite_numbers(self):
        tools = {"lookup": closed(query={"type": "number"})}
        for token in ("NaN", "Infinity", "-Infinity", "1e9999"):
            self.blocked(call(query=0).replace("0", token), tools=tools)

    def test_byte_boundary_counts_utf8(self):
        raw = '{"text":"é"}'
        size = len(raw.encode())
        for source in (raw, raw.encode()):
            self.assertEqual(gate(source, max_bytes=size).decision, "ALLOW")
            self.assertEqual(gate(source, max_bytes=size - 1), Result("BLOCK", None, "size"))
        self.blocked("a" * 16385, plain_text=True)

    def test_depth_counts_containers_and_skips_quoted_brackets(self):
        raw = call(rows=[{"label": "blue"}])
        self.assertEqual(gate(raw, tools=NESTED, max_depth=4), Result("ALLOW", json.loads(raw)))
        self.assertEqual(gate(raw, tools=NESTED, max_depth=3).reason, "depth")
        quoted = json.dumps({"text": 'a "[[[{" b'})
        self.assertEqual(gate(quoted, max_depth=1).decision, "ALLOW")

    def test_extreme_nesting_refused_before_decoding(self):
        self.assertEqual(gate("[" * 3000 + "]" * 3000), Result("BLOCK", None, "depth"))

    def test_invalid_limits_and_mode(self):
        for options in ({"max_depth": 0}, {"max_depth": 65}, {"max_bytes": True},
                        {"max_bytes": -1}, {"max_bytes": None}, {"plain_text": "yes"}):
            self.blocked('{"text":"blue"}', **options)

    def test_absolute_and_traversing_paths(self):
        for path in ("..", "../item", "docs/.. ", "docs/../../item", "/item",
                     "D:/item", r"..\item", r"\\share\item", "~/item"):
            self.blocked(call(query=path), tools=TOOLS)

    def test_encoded_and_normalized_traversal_in_nested_data(self):
        for path in ("%2e%2E%2fitem", "%252e%252e%252fitem", "．．／item", "a/../b"):
            self.blocked(call(rows=[{"label": path}]), tools=NESTED)
        self.blocked(r'{"text":"\u002e\u002e\u002fitem"}')

    def test_urls_including_embedded_and_scheme_relative(self):
        for text in ("see https:///item", "file:///item", "ftp:", "//", "data:text,abc",
                     "javascript:void(0)", "www.", "custom://"):
            self.blocked(text, plain_text=True)
            self.blocked(call(query=text), tools=TOOLS)

    def test_commands_options_and_shell_operators(self):
        for text in ("echo sample", "  SH -c sample", "run --flag", "a; b", "a && b",
                     "a | b", "$(sample)", "`sample`", "a > b", "a < b"):
            self.blocked(call(query=text), tools=TOOLS)
            self.blocked(json.dumps({"text": text}))
        self.blocked(call(query="--flag"), tools=TOOLS)

    def test_controls_after_decoding(self):
        for char in ("\x00", "\n", "\r", "\t", "\u200b", "\u202e", "\u2028"):
            self.blocked(json.dumps({"text": "a" + char + "b"}))

    def test_reserved_names_and_argument_alphabet(self):
        for key in ("command", "script", "url", "argv"):
            self.blocked(call(**{key: "x"}), tools={"lookup": closed(**{key: STRING})})
        self.blocked(call(query="blue*"), tools=TOOLS)
        self.blocked(call(query="blue").replace("lookup", "shell"), tools={"shell": TOOLS["lookup"]})

    def test_labeled_credentials(self):
        for label in ("password=", "api_key: ", "client_secret=", "Bearer ", "token = "):
            raw = label + "z" * 19
            self.assertEqual(gate(raw, plain_text=True), Result("REDACT", "[REDACTED]", "sensitive"))

    def test_whitespace_separated_credentials_in_text_and_tool_data(self):
        for label in ("api_key ", "password is ", "access token  "):
            text = label + "x" * 24
            for result in (gate(text, plain_text=True), gate(call(query=text), tools=TOOLS)):
                self.assertEqual(result, Result("REDACT", "[REDACTED]", "sensitive"))

    def test_standalone_token_patterns(self):
        for token in ("sk-" + "x" * 24, "ghp_" + "q" * 32, "AKIA" + "Z" * 16,
                      ".".join(("eyJ" + "a" * 8, "b" * 8, "c" * 8))):
            self.assertEqual(gate(call(query=token), tools=TOOLS).decision, "REDACT")

    def test_personal_data_redaction(self):
        for data in ("x" * 3 + "@" + "y" * 4 + ".invalid", "000-00-0000",
                     "+00 (000) 000-0000", "0000 0000 0000 0000"):
            self.assertEqual(gate(json.dumps({"text": data})), Result("REDACT", "[REDACTED]", "sensitive"))

    def test_zero_echo_even_when_a_secret_is_repeated(self):
        marker = "z" * 23
        tools = {"lookup": closed(apiKey=STRING, query=STRING)}
        stream = io.StringIO()
        with redirect_stdout(stream), redirect_stderr(stream):
            result = gate(call(apiKey=marker, query=marker), tools=tools)
        self.assertEqual(result, Result("REDACT", "[REDACTED]", "sensitive"))
        self.assertNotIn(marker, repr(result))
        self.assertEqual(stream.getvalue(), "")

    def test_unsafe_input_overrides_redaction_in_either_order(self):
        rows = [{"label": "token=" + "x" * 16}, {"label": "../item"}]
        for order in (rows, rows[::-1]):
            self.assertEqual(gate(call(rows=order), tools=NESTED), Result("BLOCK", None, "unsafe"))

    def test_refusals_do_not_echo_input_or_decoder_errors(self):
        marker = "y" * 29
        stream = io.StringIO()
        with redirect_stdout(stream), redirect_stderr(stream):
            results = [gate('{"text":"' + marker), gate(call(query=marker)),
                       gate(marker, max_bytes=1)]
        for result in results:
            self.assertEqual(result.decision, "BLOCK")
            self.assertNotIn(marker, repr(result))
        self.assertEqual(stream.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
