"""Parse bounded, self-contained UTF-8 XML into an ElementTree element."""

from xml.etree.ElementInclude import XINCLUDE
from xml.etree.ElementTree import Element, TreeBuilder
from xml.parsers import expat

MAX_BYTES = 256 * 1024
MAX_DEPTH = 64
MAX_NAMESPACE_CHARS = 256


class XMLGuardError(ValueError):
    """Rejection with a fixed message that contains no document content."""


def _forbidden(*_args):
    raise XMLGuardError("forbidden XML construct")


def _declaration(version, encoding, standalone):
    if version != "1.0" or (encoding and encoding.lower() not in ("utf-8", "utf8")):
        raise XMLGuardError("unsupported XML declaration")


def _namespace(prefix, uri):
    # Bound the name expansion when one namespace is reused on many attributes.
    if uri and (len(uri) > MAX_NAMESPACE_CHARS or uri == XINCLUDE[1:-1]):
        _forbidden()


def _name(name):
    # Expat supplies uri}local. ElementTree uses {uri}local.
    return "{" + name if "}" in name else name


def parse_xml(
    data: bytes | str, *, max_bytes: int = MAX_BYTES, max_depth: int = MAX_DEPTH
) -> Element:
    """Return the root or raise XMLGuardError. Callers may lower either limit."""
    for limit, ceiling in ((max_bytes, MAX_BYTES), (max_depth, MAX_DEPTH)):
        if type(limit) is not int or not 1 <= limit <= ceiling:
            raise XMLGuardError("invalid XML limit")
    if type(data) is not bytes and type(data) is not str:
        raise XMLGuardError("expected XML bytes or text")
    if len(data) > max_bytes:
        raise XMLGuardError("XML byte limit exceeded")

    tree = TreeBuilder()
    depth = 0

    def start(name, attrs):
        nonlocal depth
        depth += 1
        if depth > max_depth:
            raise XMLGuardError("XML depth limit exceeded")
        for key in attrs:
            if key.rpartition("}")[2] in ("schemaLocation", "noNamespaceSchemaLocation"):
                _forbidden()
        tree.start(_name(name), {_name(k): v for k, v in attrs.items()})

    def end(name):
        nonlocal depth
        tree.end(_name(name))
        depth -= 1

    parser = expat.ParserCreate("UTF-8", "}")
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartDoctypeDeclHandler = _forbidden
    parser.EntityDeclHandler = _forbidden
    parser.ExternalEntityRefHandler = _forbidden
    parser.SkippedEntityHandler = _forbidden
    parser.ProcessingInstructionHandler = _forbidden
    parser.XmlDeclHandler = _declaration
    parser.StartNamespaceDeclHandler = _namespace
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = tree.data
    try:
        if type(data) is str:
            data = data.encode("utf-8")
            if len(data) > max_bytes:
                raise XMLGuardError("XML byte limit exceeded")
        if b"\x00" in data:  # Expat can auto-detect UTF-16 even with an encoding set.
            raise XMLGuardError("invalid UTF-8 XML")
        parser.Parse(data, True)
        return tree.close()
    except (expat.ExpatError, UnicodeError):
        pass
    # Raise outside the handler so the original input cannot leak via __context__.
    raise XMLGuardError("malformed XML")
