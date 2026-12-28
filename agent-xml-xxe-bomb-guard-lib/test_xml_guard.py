import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from xml.etree.ElementInclude import XINCLUDE_INCLUDE
from xml.etree.ElementTree import Element

from xml_guard import MAX_BYTES, MAX_DEPTH, MAX_NAMESPACE_CHARS, XMLGuardError, parse_xml

INCLUDE_URI = XINCLUDE_INCLUDE[1:].partition("}")[0]


class XMLGuardTests(unittest.TestCase):
    def assert_forbidden(self, data):
        with self.assertRaisesRegex(XMLGuardError, "^forbidden XML construct$"):
            parse_xml(data)

    def test_mixed_content(self):
        root = parse_xml('<p>one <b id="2">two</b> three</p>')
        self.assertIsInstance(root, Element)
        self.assertEqual((root.tag, root.text, root[0].tail), ("p", "one ", " three"))
        self.assertEqual((root[0].get("id"), root[0].text), ("2", "two"))

    def test_namespaced_names_and_default_namespace_reset(self):
        root = parse_xml('<r xmlns="urn:a" xmlns:b="urn:b" b:id="7"><s xmlns=""/></r>')
        self.assertEqual(root.tag, "{urn:a}r")
        self.assertEqual(root.attrib, {"{urn:b}id": "7"})
        self.assertEqual(root[0].tag, "s")

    def test_utf8_bom_and_declaration(self):
        data = '<?xml version="1.0" encoding="UTF-8"?><r>café</r>'.encode("utf-8-sig")
        self.assertEqual(parse_xml(data).text, "café")

    def test_predefined_and_numeric_references(self):
        root = parse_xml("<r>&lt;&amp;&gt;&quot;&apos;&#x2603;</r>")
        self.assertEqual(root.text, "<&>\"'☃")

    def test_inert_declaration_text(self):
        root = parse_xml("<!-- <!DOCTYPE r> --><r><![CDATA[<!ENTITY e 'x'>]]></r>")
        self.assertEqual(root.text, "<!ENTITY e 'x'>")

    def test_plain_doctype(self):
        self.assert_forbidden(b"<!DOCTYPE r><r/>")

    def test_standalone_entity_declaration(self):
        with self.assertRaises(XMLGuardError):
            parse_xml("<!ENTITY e 'text'><r/>")

    def test_internal_entity(self):
        self.assert_forbidden("<!DOCTYPE r [<!ENTITY e 'text'>]><r>&e;</r>")

    def test_nested_entity_expansion_stopped_at_doctype(self):
        self.assert_forbidden("<!DOCTYPE r [")  # Even before the first declaration.
        # A tiny expansion tree exercises the same gate as billion laughs.
        self.assert_forbidden(
            "<!DOCTYPE r [<!ENTITY a 'ha'><!ENTITY b '&a;&a;'>"
            "<!ENTITY c '&b;&b;'>]><r>&c;&c;</r>"
        )

    def test_external_dtd_identifiers(self):
        for ident in ('SYSTEM "part.dtd"', 'PUBLIC "example" "part.dtd"'):
            with self.subTest(ident=ident):
                self.assert_forbidden(f"<!DOCTYPE r {ident}><r/>")

    def test_external_general_and_parameter_entities(self):
        self.assert_forbidden("<!DOCTYPE r [<!ENTITY e SYSTEM 'part.xml'>]><r>&e;</r>")
        self.assert_forbidden("<!DOCTYPE r [<!ENTITY % p SYSTEM 'part.dtd'>%p;]><r/>")

    def test_wide_encodings_cannot_hide_declarations(self):
        for encoding in ("utf-16", "utf-16-le", "utf-16-be", "utf-32"):
            with self.subTest(encoding=encoding), self.assertRaises(XMLGuardError):
                parse_xml("<!DOCTYPE r><r/>".encode(encoding))

    def test_undefined_reference(self):
        with self.assertRaises(XMLGuardError):
            parse_xml("<r>&missing;</r>")

    def test_xinclude_alias(self):
        self.assert_forbidden(
            f'<r xmlns:other="{INCLUDE_URI}"><other:include href="part.xml"/></r>'
        )

    def test_xinclude_default_namespace_with_character_reference(self):
        uri = INCLUDE_URI.replace("X", "&#88;")
        self.assert_forbidden(f'<include xmlns="{uri}" href="part.xml"/>')

    def test_qualified_schema_location(self):
        self.assert_forbidden('<r xmlns:s="urn:s" s:schemaLocation="urn:a part.xsd"/>')

    def test_no_namespace_schema_location(self):
        self.assert_forbidden('<r xmlns:s="urn:s" s:noNamespaceSchemaLocation="a.xsd"/>')

    def test_unqualified_schema_import_location(self):
        self.assert_forbidden('<import schemaLocation="part.xsd"/>')

    def test_processing_instructions(self):
        for target in ("xml-model", "xml-stylesheet", "custom"):
            with self.subTest(target=target):
                self.assert_forbidden(f'<?{target} href="part.xml"?><r/>')

    def test_unsupported_declarations(self):
        for decl in ('version="1.1"', 'version="1.0" encoding="other"'):
            with self.subTest(decl=decl), self.assertRaises(XMLGuardError):
                parse_xml(f"<?xml {decl}?><r/>".encode())

    def test_no_partial_result_on_malformed_xml(self):
        for data in ("", "<r>", "<r></s>", "<r/><s/>", "<r a='1' a='2'/>"):
            with self.subTest(data=data), self.assertRaises(XMLGuardError):
                parse_xml(data)

    def test_invalid_byte_sequences(self):
        for data in (b"<r>\xff</r>", b"<r>\x00</r>", b"<r>\xc3</r>"):
            with self.subTest(data=data), self.assertRaises(XMLGuardError):
                parse_xml(data)

    def test_byte_ceiling_inclusive(self):
        data = b"<r/>".ljust(MAX_BYTES)
        self.assertEqual(parse_xml(data).tag, "r")
        with self.assertRaisesRegex(XMLGuardError, "byte limit"):
            parse_xml(data + b" ")

    def test_text_counted_as_utf8_bytes(self):
        self.assertEqual(parse_xml("<r>é</r>", max_bytes=9).text, "é")
        with self.assertRaisesRegex(XMLGuardError, "byte limit"):
            parse_xml("<r>é</r>", max_bytes=8)

    def test_depth_ceiling_inclusive(self):
        data = "<r>" * MAX_DEPTH + "</r>" * MAX_DEPTH
        self.assertEqual(parse_xml(data).tag, "r")
        with self.assertRaisesRegex(XMLGuardError, "depth limit"):
            parse_xml("<r>" + data + "</r>")

    def test_depth_counts_open_elements_only(self):
        self.assertEqual(len(parse_xml("<r><a/><b/></r>", max_depth=2)), 2)
        with self.assertRaisesRegex(XMLGuardError, "depth limit"):
            parse_xml("<r><a/></r>", max_depth=1)

    def test_limits_cannot_be_disabled_or_raised(self):
        for key, cap in (("max_bytes", MAX_BYTES), ("max_depth", MAX_DEPTH)):
            for value in (0, -1, True, 2.5, None, cap + 1):
                with self.subTest(key=key, value=value), self.assertRaisesRegex(
                    XMLGuardError, "invalid XML limit"
                ):
                    parse_xml("<r/>", **{key: value})

    def test_unsupported_input_types(self):
        for data in (None, bytearray(b"<r/>"), io.BytesIO(b"<r/>")):
            with self.subTest(kind=type(data)), self.assertRaises(XMLGuardError):
                parse_xml(data)

    def test_namespace_expansion_bound(self):
        uri = "urn:".ljust(MAX_NAMESPACE_CHARS, "x")
        self.assertEqual(parse_xml(f'<r xmlns="{uri}"/>').tag, "{" + uri + "}r")
        self.assert_forbidden(f'<r xmlns="{uri}x"/>')

    def test_no_input_in_errors_or_output(self):
        for data in (
            "<marker>",
            "<r>&marker;</r>",
            "<!DOCTYPE marker><marker/>",
            "<r>marker\ud800</r>",
            b"<marker>\xff</marker>",
            "<marker/>".ljust(MAX_BYTES + 1),
        ):
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                with self.assertRaises(XMLGuardError) as caught:
                    parse_xml(data)
            error = caught.exception
            self.assertNotIn("marker", repr(error))
            self.assertNotIn("marker", str(error))
            self.assertIsNone(error.__context__)
            self.assertIsNone(error.__cause__)
            self.assertEqual(output.getvalue(), "")
