"""Turn IMAP responses and mail content into plain data.

Everything here works on input written by strangers. Each step is linear in the size
of its input, has a fixed limit, and reports `partial` when it left something out.
The standard library's address and header parsers are not used for that reason.
"""

import binascii
import codecs
import encodings
import pkgutil
import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from email.utils import parsedate_to_datetime
from encodings.aliases import aliases
from ipaddress import IPv4Address, IPv6Address
from itertools import chain, islice
from typing import Any
from urllib.parse import unquote_to_bytes

from selectolax.lexbor import LexborHTMLParser

from mailcow_mcp.mail.errors import TooLarge

MAX_PARTS = 500
MAX_DEPTH = 50
MAX_HEADER_BYTES = 64 * 1024
MAX_HTML_DEPTH = 500
MAX_HTML_TAGS = 100_000  # start tags, end tags and comments; each takes memory and time
_MAX_FILENAME = 200
_MAX_PARAMETER = 4096  # bytes, before decoding
_MAX_ENCODED_WORDS = 200
_MAX_URL = 4096

# --- IMAP responses

# IMAPClient's own parser is recursive and reads byte by byte.
_TOKEN = re.compile(
    rb'\s*(?:([()])|"([^"\\]*(?:\\.[^"\\]*)*)"|\{(\d+)\}$'
    rb'|(BODY\[[^\]]*\](?:<\d+>)?|[^\s()"]+)|$)',
    re.DOTALL | re.IGNORECASE,
)


def parse_response(records: Iterable[bytes | tuple[bytes, bytes]]) -> list[Any]:
    """Parse imaplib's records into nested lists of bytes, int and None."""
    result: list[Any] = []
    stack = [result]
    for record in records:
        line, literal = record if isinstance(record, tuple) else (record, None)
        position = 0
        while position < len(line):
            match = _TOKEN.match(line, position)
            if match is None:
                raise ValueError("unexpected data in an IMAP response")
            position = match.end()
            bracket, quoted, size, atom = match.groups()
            if bracket == b"(":
                stack.append([])
            elif bracket:
                if len(stack) == 1:
                    raise ValueError("unbalanced IMAP response")
                done = stack.pop()
                stack[-1].append(done)
            elif quoted is not None:
                stack[-1].append(re.sub(rb"\\(.)", rb"\1", quoted, flags=re.DOTALL))
            elif size is not None:
                if literal is None or len(literal) != int(size):
                    raise ValueError("IMAP literal is missing")
                stack[-1].append(literal)
            elif atom is not None:
                # A folder may be called 007.
                if atom.isdigit() and len(atom) < 20 and str(int(atom)).encode() == atom:
                    stack[-1].append(int(atom))
                else:
                    stack[-1].append(None if atom.upper() == b"NIL" else atom)
    if len(stack) != 1:
        raise ValueError("unbalanced IMAP response")
    return result


# --- Text


# Invisible or misleading: controls, zero width space, line and direction controls,
# byte order mark, surrogates and tag characters (used to hide text from readers).
_UNWANTED = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff"
    "\U000e0000-\U000e0fff]"
)
# Joiners, variation selectors and fillers: scripts and emoji need one, or two in a row.
# Longer runs can only carry something that the reader does not see.
_UNWANTED_RUNS = re.compile(
    "[\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200c\u200d\u3164\ufe00-\ufe0f\uffa0]{3,}"
)


def _remove_unwanted(text: str) -> str:
    # In this order: characters that are always removed could divide a run.
    return _UNWANTED_RUNS.sub("", _UNWANTED.sub("", text))


def clean_text(text: str) -> str:
    """Normalise line ends and remove characters that a reader would not see."""
    return _remove_unwanted(text.replace("\r\n", "\n").replace("\r", "\n"))


def _clean_line(text: str) -> str:
    # Everything that some program takes for a line break becomes a space.
    text = re.sub("[\t-\r\x1c-\x1e\x85\u2028\u2029]", " ", text)
    return " ".join(_remove_unwanted(text).split())


# Python also has codecs that are no charsets or take quadratic time, such as punycode.
# And it tries to import a module for every unknown name, so names are checked here first.
_CHARSETS = re.compile(
    r"utf_(7|8|8_sig|(16|32)(_[bl]e)?)|ascii|latin_1|iso8859_\d+|cp\d+|koi8_[rtu]|mac_\w+"
    r"|tis_620|gb2312|gbk|gb18030|hz|big5|big5hkscs|euc_\w+|shift_jis\w*|iso2022_\w+|johab"
)
_CODECS = {
    module.name: module.name
    for module in pkgutil.iter_modules(encodings.__path__)
    if _CHARSETS.fullmatch(module.name)
}
_CODECS |= {alias: name for alias, name in aliases.items() if name in _CODECS}


def _codec(charset: str | None) -> str | None:
    """Return Python's name for a charset, or None if it is unknown."""
    if not charset or len(charset) > 40:
        return None
    return _CODECS.get(re.sub(r"[^a-z0-9]+", "_", charset.lower()))


def decode_text(data: bytes, charset: str | None) -> str:
    """Decode text whose charset may be missing, unknown or wrong."""
    codec = _codec(charset)
    # Often declared by mistake. UTF-8 is tried first: other text rarely looks like it.
    western = codec in ("latin_1", "iso8859_1", "cp1252")
    if western or codec == "ascii":
        codec = None
    for name in (codec, "utf_8"):
        if name:
            try:
                # Not final: a character cut off at the end is dropped, not an error.
                return codecs.getincrementaldecoder(name)().decode(data)
            except UnicodeError:
                pass
    if western or (codec and codec != "utf_8"):
        return data.decode(codec or "cp1252", "replace")
    text = data.decode("utf-8", "replace")
    if re.search("[^\x00-\x7f\ufffd]", text):  # UTF-8 with a few broken bytes
        return text
    return data.decode("cp1252", "replace")


_BASE64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_NOT_BASE64 = bytes(b for b in range(256) if b not in _BASE64)
_MAX_BASE64_BLOCKS = 10_000  # each ends with padding
_MAX_BASE64_LINE = 64 * 1024  # longer ones are decoded in pieces


class _Damaged(Exception):
    """The rest of the data cannot be decoded."""


def _base64_text(chunks: Iterable[bytes]) -> Iterator[tuple[bytes, bool]]:
    """Return base64 text without whitespace, and whether something else follows it.

    Of a line with other characters, nothing is used: it is text that somebody added.
    """
    buffer = b""
    for chunk in chain(chunks, [b"\n"]):
        buffer += chunk
        end = buffer.rfind(b"\n") + 1
        if not end:
            if len(buffer) <= _MAX_BASE64_LINE:
                continue
            end = len(buffer)
        text, buffer = buffer[:end], buffer[end:]
        clean = text.translate(None, b" \t\r\n\v\f")
        if clean.translate(None, _BASE64):
            other = re.search(rb"[^A-Za-z0-9+/=\s]", text)
            assert other
            text = text[: text.rfind(b"\n", 0, other.start()) + 1]
            yield text.translate(None, b" \t\r\n\v\f"), True
            return
        yield clean, False


def _base64_block(body: bytes, padding: bytes, first: bool) -> tuple[bytes, bool]:
    """Decode one block with its padding. Return the data and whether it is damaged."""
    if not first:
        if len(body + padding) % 4 or len(padding) > 2:
            return b"", True
        return binascii.a2b_base64(body + padding), False
    # Here the padding may be missing or wrong.
    usable = len(body) // 4 * 4
    rest = body[usable:]
    if len(rest) == 1:
        return binascii.a2b_base64(body[:usable]), True
    data = binascii.a2b_base64(body + b"=" * (-len(body) % 4))
    # If the unused bits of the last group are not zero, something is missing.
    return data, binascii.b2a_base64(data[usable // 4 * 3 :]).rstrip(b"=\n") != rest


def _base64(chunks: Iterable[bytes]) -> Iterator[bytes]:
    """Decode base64, also several padded blocks in a row, wherever the lines break.

    Mail servers fold long lines anywhere, so line breaks and spaces mean nothing. That has
    a limit: a footer of letters and digits only, below data without padding, looks like
    more data. It is decoded, too, and is damage only if the end does not fit. After
    padding, text is data only if it consists of complete groups.
    """
    rest = b""  # text that is not decoded yet
    blocks = 0  # that ended with padding
    broken = False
    for text, followed in _base64_text(chunks):
        broken = followed
        rest += text
        parts: list[bytes] = []
        if b"=" in rest:  # re.split() is slow
            *parts, rest = re.split(b"(=+)", rest, maxsplit=_MAX_BASE64_BLOCKS + 1)
        if parts and not rest:  # the padding may continue
            rest = parts.pop(-2) + parts.pop()[:3]
        for body, padding in zip(parts[::2], parts[1::2], strict=True):
            data, damaged = _base64_block(body, padding, blocks == 0)
            yield data
            blocks += 1
            if damaged or blocks > _MAX_BASE64_BLOCKS:
                raise _Damaged
        # Something long after padding is no footer, so it need not wait for its end.
        if b"=" not in rest and (blocks == 0 or len(rest) > _MAX_BASE64_LINE):
            usable = len(rest) // 4 * 4
            yield binascii.a2b_base64(rest[:usable])
            rest = rest[usable:]
    body = rest.rstrip(b"=")
    data, damaged = _base64_block(body, rest[len(body) :], blocks == 0)
    yield data
    if damaged or broken:
        raise _Damaged


def _quoted_printable(chunks: Iterable[bytes]) -> Iterator[bytes]:
    rest = b""
    for chunk in chunks:
        rest += chunk
        # Do not split an escape sequence.
        cut = rest.rfind(b"=", max(len(rest) - 2, 0))
        cut = len(rest) if cut < 0 else cut
        yield binascii.a2b_qp(rest[:cut])
        rest = rest[cut:]
    yield binascii.a2b_qp(rest)


def decode_transfer(chunks: Iterable[bytes], encoding: str, limit: int) -> tuple[bytes, bool]:
    """Undo the transfer encoding. Return the data and whether it is damaged.

    Then the rest is missing, or the encoding is unknown and the data still encoded.
    Raise TooLarge as soon as the result exceeds limit.
    """
    decoder: dict[str, Callable[[Iterable[bytes]], Iterator[bytes]]] = {
        "base64": _base64,
        "quoted-printable": _quoted_printable,
    }
    plain = encoding in ("", "7bit", "8bit", "binary")
    result = bytearray()
    try:
        for piece in decoder.get(encoding, iter)(chunks):
            result += piece
            if len(result) > limit:
                raise TooLarge
    except _Damaged:
        return bytes(result), True
    return bytes(result), encoding not in decoder and not plain


# --- Headers


def parse_headers(raw: bytes) -> dict[str, list[str]]:
    """Return unfolded, undecoded header values by lower-case name."""
    fields: list[tuple[str, list[bytes]]] = []
    # Not splitlines(): a bare CR would then start a header that the server did not see.
    for line in raw.split(b"\n"):
        line = line.removesuffix(b"\r").replace(b"\r", b" ")
        if line[:1] in (b" ", b"\t"):
            if fields:
                fields[-1][1].append(line.strip())
            continue
        name, colon, value = line.partition(b":")
        # A line that is no header ends the one before it.
        key = name.strip(b" \t").lower().decode("ascii", "replace") if colon else ""
        fields.append((key, [value.strip()]))
    headers: dict[str, list[str]] = {}
    for key, lines in fields:
        if key:
            headers.setdefault(key, []).append(decode_text(b" ".join(lines), None))
    return headers


_ENCODED_WORD = re.compile(r"=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=")


def _decode_words(text: str) -> str:
    """Decode RFC 2047 words, also inside quotes and file names as many mailers write them."""
    result: list[str] = []
    pending: list[bytes] = []  # neighbours may share a multi-byte character
    charset = ""
    position = 0

    def flush() -> None:
        if pending:
            result.append(decode_text(b"".join(pending), charset))
            pending.clear()

    for match in islice(_ENCODED_WORD.finditer(text), _MAX_ENCODED_WORDS):
        between = text[position : match.start()]
        word_charset = match[1].partition("*")[0].lower()
        if not pending or between.strip() or word_charset != charset:
            flush()
            if between.strip() or position == 0:
                result.append(between)
        charset = word_charset
        data = match[3].encode("utf-8", "replace")
        if match[2] in "bB":
            data = data.translate(None, _NOT_BASE64)
            pending.append(decode_transfer([data], "base64", len(data))[0])
        else:
            pending.append(binascii.a2b_qp(data, header=True))
        position = match.end()
    flush()
    result.append(text[position:])
    return "".join(result)


def header_text(value: str) -> str:
    """Return a header value as one clean, decoded line."""
    return _clean_line(_decode_words(value))


def message_ids(value: str) -> tuple[str, ...]:
    """Return the message IDs in a Message-ID, In-Reply-To or References header."""
    return tuple(re.findall(r"<[!-;=?-~]{1,900}>", value))


def parse_date(value: str) -> datetime | None:
    try:
        return parsedate_to_datetime(value[:100])
    except (ValueError, TypeError, OverflowError, IndexError):
        return None


@dataclass(frozen=True, slots=True)
class Address:
    """`email` is empty if the header contained only a name."""

    name: str = field(repr=False)
    email: str = field(repr=False)


def _split_addresses(value: str) -> Iterator[Address]:
    text: list[str] = []
    comment: list[str] = []
    route: list[str] | None = None  # the part in angle brackets
    quoted = angle = escaped = False
    depth = 0
    for char in value + ",":
        target = comment if depth else route if angle and route is not None else text
        if escaped:
            escaped = False
            target.append(char)
        elif char == "\\" and (quoted or depth):
            escaped = True
        elif char == '"' and not depth:
            quoted = not quoted
        elif quoted:
            target.append(char)
        elif char == "(":
            if depth:
                comment.append(char)
            depth += 1
        elif char == ")" and depth:
            depth -= 1
            if depth:
                comment.append(char)
        elif depth:
            comment.append(char)
        elif char == "<":
            route, angle = [], True
        elif char == ">":
            angle = False
        elif char == ":" and not angle:
            text.clear()  # the name of a group
        elif char in ",;" and not angle:
            name, note = "".join(text), "".join(comment)
            if route is not None:
                yield Address(header_text(name or note), _clean_line("".join(route)))
            elif "@" in name:
                yield Address(header_text(note), _clean_line(name))
            elif name.strip():
                yield Address(header_text(name), "")
            text, comment, route = [], [], None
        else:
            target.append(char)
    if quoted or angle or depth:  # broken: show what is there, but as a name
        rest = header_text("".join([*text, *(route or ()), *comment]).rstrip(","))
        if rest:
            yield Address(rest, "")


def parse_addresses(values: Iterable[str], limit: int) -> tuple[tuple[Address, ...], bool]:
    """Return up to limit addresses, and whether there were more."""
    result: list[Address] = []
    for value in values:
        for address in _split_addresses(value):
            if len(result) == limit:
                return tuple(result), True
            result.append(address)
    return tuple(result), False


# Unicode property Default_Ignorable_Code_Point: programs show nothing for these. Some are
# letters or marks by category. Taken from Unicode 16, which will hardly add to it.
_IGNORABLE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    r"\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


def ascii_domain(domain: str) -> str | None:
    """Return a domain in punycode, or None if that is not possible without doubt."""
    if domain.isascii():
        return domain
    if _IGNORABLE.search(domain):
        return None
    domain = unicodedata.normalize("NFC", domain)
    try:
        result = domain.encode("idna")
        # Python knows only the old rules. They turn "ß" into "ss", which is another
        # domain, and drop invisible characters.
        return result.decode() if result.decode("idna") == domain.lower() else None
    except UnicodeError:
        return None


# Accents and vowel signs, which \w does not contain. Domains in Indian scripts need them.
_MARKS = "".join(
    char
    for char in map(chr, range(0x300, 0x20000))
    if unicodedata.category(char) in ("Mn", "Mc") and not _IGNORABLE.match(char)
)

# One mailbox (RFC 5322, without routes) in a header simplified by _plain().
_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_ADDRESS = rf"""(?:{_ATOM}(?:\.{_ATOM})*|")@(?:[\w.{_MARKS}-]+|\[(?:IPv6:)?[0-9A-Fa-f.:]+\])"""
_MAILBOX = re.compile(rf"(?P<name>[^<>]*)<\s*(?P<route>{_ADDRESS})\s*>|(?P<bare>{_ADDRESS})")
_DOMAIN = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.(?!$)|$))+")

# Some mailers leave these characters unencoded in Q-encoded words, where they would be
# taken for separators.
_Q_WORD = re.compile(r"""(?<!\S)=\?[\w*-]{1,40}\?[qQ]\?[^?\s"<>()\\]*\?=(?=[\s<])""")
_Q_ESCAPES = {ord(char): f"={ord(char):02X}" for char in ",:;@"}


def _is_visible(text: str) -> bool:
    """Whether text looks like what it is: cleaning does not change it."""
    return (
        _clean_line(text) == text
        and not _IGNORABLE.search(text)
        and not any(unicodedata.category(char).startswith("C") for char in text)
    )


def _plain(value: str) -> str | None:
    """Replace comments by a space and quoted strings by one quote.

    Quoted strings that contain something invisible become NUL. Return None if a comment
    or string does not end.
    """
    result: list[str] = []
    string: list[str] = []
    quoted = escaped = False
    depth = 0
    for char in value:
        if escaped:
            escaped = False
            string.append(char)
        elif char == "\\" and (quoted or depth):
            escaped = True
        elif char == '"' and not depth:
            quoted = not quoted
            if not quoted:
                result.append('"' if _is_visible("".join(string)) else "\0")
            string.clear()
        elif quoted:
            string.append(char)
        elif char == "(":
            depth += 1
            result.append(" ")
        elif char == ")" and depth:
            depth -= 1
        elif not depth:
            result.append(char)
    return None if quoted or depth else "".join(result).strip()


def _lower_ascii(text: str) -> str:
    return re.sub("[A-Z]+", lambda match: match[0].lower(), text)


def _fits_dns(domain: str) -> bool:
    return len(domain) <= 253 and max(map(len, domain.split("."))) <= 63


def _is_clear(value: str, sender: Address) -> bool:
    """Whether a From header is one complete mailbox with an address that looks right."""
    plain = _plain(value)
    match = _MAILBOX.fullmatch(plain) if plain is not None else None
    if match is None:
        return False
    address = match["route"] or match["bare"]
    name = (match["name"] or "").strip()
    if re.search("[@,;:]", name) and _lower_ascii(name) != _lower_ascii(address):
        return False
    local, _, domain = address.partition("@")
    if local == '"':
        if '"' in name or sender.email.count("@") != 1 or not sender.email.endswith(f"@{domain}"):
            return False
    elif sender.email != address:
        return False
    if len(sender.email.rpartition("@")[0].encode()) > 64:
        return False
    if domain.startswith("["):
        literal = domain[1:-1]
        try:
            if literal.startswith("IPv6:"):
                IPv6Address(literal.removeprefix("IPv6:"))
            else:
                IPv4Address(literal)
        except ValueError:
            return False
        return True
    # Before the conversion, which takes quadratic time.
    if not _fits_dns(domain):
        return False
    # A mark that does not form a letter could turn a dot or "l" into something like "/".
    if re.search(rf"(?:^|[\0-\x7f])[{_MARKS}]", unicodedata.normalize("NFC", domain)):
        return False
    ascii_form = ascii_domain(domain)
    return bool(ascii_form and _fits_dns(ascii_form) and _DOMAIN.fullmatch(ascii_form))


def parse_sender(values: Sequence[str]) -> tuple[Address | None, bool]:
    """Return the first sender in the From headers, and whether it is ambiguous.

    It is clear only if there is one header that is completely one mailbox. Mail programs
    disagree about everything else, so a forger could show each of them another sender.
    """
    if not values:
        return None, False
    first = _Q_WORD.sub(lambda match: match[0].translate(_Q_ESCAPES), values[0])
    senders, _ = parse_addresses([first, *values[1:]], 1)
    if not senders:
        return None, True
    return senders[0], len(values) > 1 or not _is_clear(first, senders[0])


# --- MIME structure


@dataclass(frozen=True, slots=True)
class Part:
    """One part that is not a multipart container. `size` counts encoded bytes."""

    number: str
    content_type: str
    charset: str | None
    encoding: str
    size: int
    filename: str | None = field(repr=False)


# What makes up the body, in order: parts, and choices between equivalent plans.
type Plan = tuple[Part | tuple[Plan, ...], ...]


@dataclass(frozen=True, slots=True)
class Structure:
    parts: dict[str, Part]
    body: Plan
    attachments: tuple[Part, ...]
    partial: bool


def clean_filename(name: str) -> str | None:
    """Make a sender's file name safe to show and to use as a single path component."""
    name = _clean_line(re.sub(r"[/\\]", "_", name)).lstrip(". ")
    if len(name) > _MAX_FILENAME:
        stem, dot, extension = name.rpartition(".")
        end = dot + extension if stem and len(extension) <= 10 else ""
        name = name[: _MAX_FILENAME - len(end)] + end
    return name or None


def _string(value: Any) -> str:
    return decode_text(value, None) if isinstance(value, bytes) else ""


def _parameters(value: Any) -> dict[str, bytes]:
    if not isinstance(value, list):
        return {}
    pairs = zip(value[::2], value[1::2], strict=False)
    return {
        _string(key).lower(): item if isinstance(item, bytes) else str(item).encode()
        for key, item in pairs
        if item is not None
    }


def _parameter(parameters: dict[str, bytes], name: str) -> str | None:
    """Return a parameter in any of its forms (RFC 2231, RFC 2047, plain)."""
    extended = parameters.get(name + "*")
    if extended is None:
        joined = b""
        encoded = False
        for i in range(MAX_PARTS):
            piece = parameters.get(f"{name}*{i}*")
            if piece is not None:
                # Only the first piece carries the charset, but plain pieces may be mixed in.
                encoded = encoded or i == 0
            else:
                piece = parameters.get(f"{name}*{i}")
                if piece is None:
                    break
                piece = piece[:_MAX_PARAMETER]
                piece = piece.replace(b"%", b"%25") if encoded else piece
            joined += piece[:_MAX_PARAMETER]
            if len(joined) >= _MAX_PARAMETER:
                break
        if not joined:
            plain = parameters.get(name)
            if plain is None:
                return None
            return _decode_words(decode_text(plain[:_MAX_PARAMETER], None))
        if not encoded:
            return decode_text(joined[:_MAX_PARAMETER], None)
        extended = joined
    extended = extended[:_MAX_PARAMETER]
    charset, quote, rest = extended.partition(b"'")
    _, second, text = rest.partition(b"'")
    if not (quote and second):
        charset, text = b"", extended
    return decode_text(unquote_to_bytes(text), charset.decode("ascii", "replace"))


class _Walker:
    def __init__(self) -> None:
        self.parts: dict[str, Part] = {}
        self.attachments: list[Part] = []
        self.partial = False

    def multipart(self, node: list[Any], prefix: str, depth: int, nested: bool) -> Plan:
        children = []
        for child in node:
            if not isinstance(child, list):
                break
            children.append(child)
        subtype = _string(node[len(children)]).lower() if len(node) > len(children) else ""
        plans = []
        for i, child in enumerate(children, 1):
            if len(self.parts) >= MAX_PARTS or depth >= MAX_DEPTH:
                self.partial = True
                break
            plans.append(self.node(child, f"{prefix}{i}", depth + 1, nested))
        plans = [plan for plan in plans if plan]
        if subtype != "alternative" or len(plans) < 2:
            return tuple(item for plan in plans for item in plan)

        def is_html(plan: Plan) -> bool:
            first = plan[0]
            return not (isinstance(first, Part) and first.content_type == "text/plain")

        return (tuple(sorted(plans, key=is_html)),)

    def node(self, node: list[Any], number: str, depth: int, nested: bool) -> Plan:
        if node and isinstance(node[0], list):
            return self.multipart(node, number + ".", depth, nested)
        return self.leaf(node, number, depth, nested)

    def leaf(self, node: list[Any], number: str, depth: int, nested: bool) -> Plan:
        node = node + [None] * (12 - len(node))
        content_type = f"{_string(node[0])}/{_string(node[1])}".lower()
        if not re.fullmatch(r"[a-z0-9!#$&^_.+-]{1,100}/[a-z0-9!#$&^_.+-]{1,100}", content_type):
            content_type = "application/octet-stream"
        parameters = _parameters(node[2])
        is_message = content_type == "message/rfc822" and isinstance(node[8], list)
        extensions = 10 if is_message else 8 if content_type.startswith("text/") else 7
        disposition = node[extensions + 1] if len(node) > extensions + 1 else None
        kind, details = "", {}
        if isinstance(disposition, list) and disposition:
            kind = _string(disposition[0]).lower()
            details = _parameters(disposition[1] if len(disposition) > 1 else None)
        filename = _parameter(details, "filename") or _parameter(parameters, "name")
        part = Part(
            number=number,
            content_type=content_type,
            charset=_parameter(parameters, "charset"),
            encoding=_string(node[5]).strip().lower(),
            size=node[6] if isinstance(node[6], int) else 0,
            filename=clean_filename(filename) if filename else None,
        )
        self.parts[number] = part
        if (
            content_type in ("text/plain", "text/html")
            and kind != "attachment"
            and not part.filename
            and not nested
        ):
            return (part,)
        self.attachments.append(part)
        if is_message:
            inner = node[8]
            if len(self.parts) >= MAX_PARTS or depth >= MAX_DEPTH:
                self.partial = True
            elif inner and isinstance(inner[0], list):
                self.multipart(inner, number + ".", depth + 1, True)
            else:
                self.leaf(inner, number + ".1", depth + 1, True)
        return ()


def read_structure(body: Any) -> Structure:
    """Read a parsed BODYSTRUCTURE.

    An attached message is one attachment, followed by its parts. Its text is never
    part of the body, where it could be taken for the sender's own words.
    """
    if not isinstance(body, list):
        raise ValueError("BODYSTRUCTURE is not a list")
    walker = _Walker()
    if body and isinstance(body[0], list):
        plan = walker.multipart(body, "", 0, False)
    else:
        plan = walker.leaf(body, "1", 0, False)
    return Structure(walker.parts, plan, tuple(walker.attachments), walker.partial)


# --- HTML

_ATTRIBUTE = re.compile(
    r"""[\s/]*([^\s/>][^\s/>=]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*)))?"""
)
_TAG = re.compile(r"<(/?)([a-zA-Z][^\s/>]*)")
_RAW = {
    name: re.compile(rf"</{name}(?=[\s/>])", re.IGNORECASE)
    for name in ("script", "style", "title", "iframe", "noembed", "noframes")
}
_PARAGRAPHS = frozenset(
    {
        "p",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "ul",
        "ol",
        "dl",
        "table",
        "blockquote",
        "pre",
        "hr",
        "article",
        "section",
    }
)
_LINES = frozenset(
    {"div", "li", "tr", "dt", "dd", "header", "footer", "main", "nav", "center", "address", "form"}
)
_VOID = frozenset(
    {"area", "base", "col", "embed", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_KNOWN = _PARAGRAPHS | _LINES | {"a", "td", "th", "br", "img", "template"}
_CELL = frozenset({"td", "th", "p"})
# Start tag -> open elements it ends, because their end tags are optional.
_ENDS = dict.fromkeys(_PARAGRAPHS | _LINES, frozenset({"p"})) | {
    "li": frozenset({"li", "p"}),
    "dt": frozenset({"dt", "dd", "p"}),
    "dd": frozenset({"dt", "dd", "p"}),
    "td": _CELL,
    "th": _CELL,
    "tr": _CELL | {"tr"},
}


_ATTRIBUTES = frozenset(
    {"href", "style", "hidden", "alt", "class", "id", "color", "bgcolor", "background"}
)
_STYLED = frozenset({"a", "pre", "template"})  # have a style without any attribute
_MAX_STYLES = 1000  # that are remembered
_MAX_CLASSES = 200  # characters


def _simplify(html: str) -> tuple[str, bool, "_Rules"]:
    """Reduce HTML to well-nested neutral elements with a limited depth.

    An HTML5 parser needs quadratic time for deep or badly nested input (selectolax:
    16 s for 256 KB of "<div>"). Elements called x-... have no parsing rules, so the
    result is parsed in linear time.

    Elements with a class or an ID get the numbers of the rules that apply to them.
    """
    out: list[str] = []
    rules = _Rules()
    ruled: list[int] = []  # places in out with name, classes and ID of an element
    stack: list[str] = []
    open_count: dict[str, int] = {}

    def close() -> None:
        name = stack.pop()
        open_count[name] -= 1
        out.append(f"</x-{name if name in _KNOWN else 'other'}>")

    def result(partial: bool) -> tuple[str, bool, _Rules]:
        for place in ruled:
            numbers = rules.matching(*out[place].split("\0"))
            out[place] = f' r="{" ".join(map(str, numbers))}"' if numbers else ""
        return "".join(out), partial, rules

    position = 0
    for _ in range(MAX_HTML_TAGS):
        start = html.find("<", position)
        if start < 0:
            out.append(html[position:])
            return result(False)
        out.append(html[position:start])
        tag = _TAG.match(html, start)
        if tag is None:
            if html[start + 1 : start + 2] not in ("!", "?", "/"):
                out.append("&lt;")
                position = start + 1
                continue
            comment = html.startswith("<!--", start)
            end = html.find("-->", start + 2) if comment else html.find(">", start)
            if end < 0:
                return result(False)
            position = end + (3 if comment else 1)
            continue

        attributes: dict[str, str] = {}
        position = tag.end()
        while attribute := _ATTRIBUTE.match(html, position):
            position = attribute.end()
            key = attribute[1].lower()
            if key in _ATTRIBUTES and key not in attributes:
                attributes[key] = attribute[2] or attribute[3] or attribute[4] or ""
        position = html.find(">", position) + 1
        if not position:
            return result(False)

        name = tag[2].lower()
        if tag[1]:
            if open_count.get(name):
                while stack[-1] != name:
                    close()
                close()
            continue
        if name in _RAW:
            raw_end = _RAW[name].search(html, position)
            if raw_end is None:
                return result(False)
            if name == "style":
                rules.add(html[position : raw_end.start()])
            position = raw_end.start()
            continue
        if name in _VOID:
            continue
        ends = _ENDS.get(name, frozenset())
        while stack and stack[-1] in ends:
            close()
        if name == "a" and open_count.get("a"):  # links do not nest
            while stack[-1] != "a":
                close()
            close()
        if len(stack) >= MAX_HTML_DEPTH:
            return result(True)
        out.append(f"<x-{name if name in _KNOWN else 'other'}")
        classes, identifier = attributes.pop("class", ""), attributes.pop("id", "")
        if classes or identifier or name in rules.elements:
            ruled.append(len(out))
            chosen = (name, classes[:_MAX_CLASSES], identifier[:_MAX_CLASSES])
            out.append("\0".join(text.replace("\0", "") for text in chosen))
        for key, value in attributes.items():
            if len(value) <= _MAX_URL:
                out.append(f' {key}="{value.replace('"', "&quot;")}"')
        out.append(">")
        stack.append(name)
        open_count[name] = open_count.get(name, 0) + 1
        if name in ("br", "hr", "img"):
            close()
    rest = html[position:]
    if "<" in rest:
        return result(True)
    out.append(rest)
    return result(False)


class _TextWriter:
    """Collects text; `gap` is the number of line breaks owed before the next text."""

    def __init__(self) -> None:
        self.out: list[str] = []
        self.gap = 0

    def need(self, lines: int) -> None:
        self.gap = max(self.gap, lines)

    def write(self, text: str, verbatim: bool = False) -> None:
        if not verbatim:
            text = re.sub(r"[\s\xa0]+", " ", text)
            if self.gap or not self.out or self.out[-1].endswith((" ", "\n")):
                text = text.removeprefix(" ")
        if text:
            if self.gap and self.out:
                self.out.append("\n" * self.gap)
            self.gap = 0
            self.out.append(text)


type _Colour = tuple[int, int, int]

_CLEAR: _Colour = (-1, -1, -1)  # not visible on any background
_WHITE: _Colour = (255, 255, 255)
_COLOURS = {"white": _WHITE, "black": (0, 0, 0), "transparent": _CLEAR}
_HEX = re.compile(r"#(?:([0-9a-f]{3})[0-9a-f]?|([0-9a-f]{6})(?:[0-9a-f]{2})?)")
_RGB = re.compile(r"rgba?\((\d+)[\s,]+(\d+)[\s,]+(\d+)(?:[\s,/]+([\d.]+%?))?\s*\)")
_NUMBER = re.compile(r"(-?(?:\d+\.?\d*|\.\d+))(px|pt|em|rem|%)?")
_TINY = {None: 2.0, "px": 2.0, "pt": 1.5, "em": 0.15, "rem": 0.15, "%": 15.0}
_FAR = {None: 400.0, "px": 400.0, "pt": 300.0, "em": 30.0, "rem": 30.0, "%": 90.0}
_PROPERTIES = frozenset(
    {
        *("display", "visibility", "opacity", "mso-hide", "font-size", "color"),
        *("background", "background-color", "background-image", "overflow", "position", "clip"),
        *("height", "max-height", "width", "left", "top", "right", "text-indent"),
    }
)
_CLIPPED = re.compile(r"rect\((?:[01](?:px)?[\s,]*)+\)")
_MAX_CSS = 256 * 1024
_MAX_RULES = 2000
_MAX_RULES_PER_ELEMENT = 20
_SELECTOR = re.compile(r"([a-z][a-z0-9]*|\*)?([.#][\w-]+)?")


def _declarations(text: str) -> dict[str, str]:
    css: dict[str, str] = {}
    for declaration in text.split(";"):
        key, _, value = declaration.partition(":")
        if (key := key.strip().lower()) in _PROPERTIES and len(value) <= 200:
            css[key] = value.partition("!")[0].strip().lower()
    return css


def _colour(text: str) -> _Colour | None:
    """Return a colour, or None if it is not known."""
    if match := _HEX.fullmatch(text):
        if (len(text) == 5 and text[4] == "0") or (len(text) == 9 and int(text[7:], 16) < 10):
            return _CLEAR
        digits = match[2] or "".join(digit * 2 for digit in match[1])
        return int(digits[:2], 16), int(digits[2:4], 16), int(digits[4:], 16)
    if match := _RGB.fullmatch(text):
        if match[4] and _is_small(match[4], {None: 0.05, "%": 5.0}):
            return _CLEAR
        return int(match[1][:3]), int(match[2][:3]), int(match[3][:3])
    return _COLOURS.get(text)


def _is_small(length: str | None, limits: Mapping[str | None, float] = _TINY) -> bool:
    """Whether a length is given and is at most the limit for its unit."""
    if not (match := _NUMBER.fullmatch(length or "")) or match[2] not in limits:
        return False
    return float(match[1][:20]) <= limits[match[2]]


def _is_far(length: str | None) -> bool:
    """Whether a position is far outside."""
    match = _NUMBER.fullmatch(length or "")
    return match is not None and float(match[1][:20]) <= -_FAR[match[2]]


class _Rules:
    """Rules of <style> elements for one class, ID or element name. Others are ignored."""

    def __init__(self) -> None:
        self.known: list[dict[str, str]] = []
        self.background: _Colour | None = _WHITE
        """Of the page. None if an ignored rule can change some background."""
        self.elements: set[str] = set()
        """Names for which there are rules without a class or ID."""
        self._numbers: dict[tuple[str, str], list[int]] = {}

    def add(self, text: str) -> None:
        text = re.sub(r"<!--|-->", " ", text[:_MAX_CSS])
        depth = 0
        selector = ""
        # Comments and nested blocks such as @media, which holds only on some devices, are
        # left out, in one pass.
        pieces = re.split(r"(/\*|\*/|[{}])", text)
        comment = False
        body: list[str] = []
        for piece in pieces:
            if comment:
                comment = piece != "*/"
            elif piece == "/*":
                comment = True
            elif piece == "{":
                if depth == 0:
                    selector, body = "".join(body).rpartition(";")[2].strip().lower(), []
                depth += 1
            elif piece == "}":
                if depth == 1 and not selector.startswith("@"):
                    self._add(selector, _declarations("".join(body)))
                if depth <= 1:
                    body = []
                depth = max(depth - 1, 0)
            elif depth <= 1 and piece != "*/":
                body.append(piece)

    def _add(self, selectors: str, css: dict[str, str]) -> None:
        if not css or len(self.known) >= _MAX_RULES:
            return
        used = False
        for selector in selectors.split(",")[:_MAX_RULES]:
            match = _SELECTOR.fullmatch(selector.strip())
            element, rest = (match[1] or "", match[2] or "") if match else ("", "")
            changes_background = any(name.startswith("background") for name in css)
            if element in ("html", "body") and not rest:
                if changes_background:
                    self.background = _Style(background=self.background).behind(css, {})
            elif element == "*" or not (element or rest):
                if changes_background:
                    self.background = None
            else:
                self._numbers.setdefault((element, rest), []).append(len(self.known))
                used = True
                if not rest:
                    self.elements.add(element)
                    if changes_background:  # also of elements before this <style>
                        self.background = None
        if used:
            self.known.append(css)

    def matching(self, name: str, classes: str, identifier: str) -> list[int]:
        """Return the numbers of the rules for an element, the most important last."""
        found = self._numbers.get((name, ""), [])[-_MAX_RULES_PER_ELEMENT:]
        names = [f".{word}" for word in classes.lower().split()[:_MAX_RULES_PER_ELEMENT]]
        for keys in (names, [f"#{identifier.lower()}"] if identifier else []):
            numbers: list[int] = []
            for key in keys:
                for element in ("", name):
                    numbers += self._numbers.get((element, key), [])[-_MAX_RULES_PER_ELEMENT:]
            found += sorted(set(numbers))
        return found[-_MAX_RULES_PER_ELEMENT:]


@dataclass(frozen=True, slots=True)
class _Style:
    """`removed` holds for the whole subtree; the others can be set back inside it."""

    removed: bool = False
    invisible: bool = False
    tiny: bool = False
    pre: bool = False
    colour: _Colour | None = None
    """None if it is not known. Text is then visible."""
    background: _Colour | None = _WHITE

    @property
    def shown(self) -> bool:
        return not (self.removed or self.invisible or self.tiny or self._faded)

    @property
    def _faded(self) -> bool:
        """Whether the text has the colour of its background, or nearly."""
        if self.colour is None or self.background is None:
            return self.colour == _CLEAR
        difference = max(abs(a - b) for a, b in zip(self.colour, self.background, strict=True))
        return self.colour == _CLEAR or difference <= 8

    def behind(self, css: dict[str, str], attributes: dict[str, str | None]) -> _Colour | None:
        """Return the background of an element inside this one."""
        found = self.background
        given = [attributes.get("bgcolor"), css.get("background"), css.get("background-color")]
        for value in given:
            if not value or value in ("none", "inherit", "initial", "unset"):
                continue
            colour = _colour(value.strip().lower())
            if colour != _CLEAR:
                found = colour
        image = css.get("background-image", "none")
        return None if attributes.get("background") or image not in ("none", "") else found

    def inside(self, name: str, attributes: dict[str, str | None], rules: _Rules) -> "_Style":
        css: dict[str, str] = {}
        for number in (attributes.get("r") or "").split():
            css |= rules.known[int(number)]
        css |= _declarations(attributes.get("style") or "")
        size = css.get("font-size")
        visibility = css.get("visibility")
        colour = self.colour if name != "a" or self.colour == _CLEAR else None
        if given := css.get("color") or attributes.get("color"):
            given = given.strip().lower()
            if given not in ("inherit", "unset", "currentcolor"):
                colour = _colour(given)
        clipped = css.get("overflow", "").startswith(("hidden", "clip"))
        boxes = ("height", "max-height", "width")
        outside = css.get("position") in ("absolute", "fixed")
        return _Style(
            removed=self.removed
            or name == "template"
            or "hidden" in attributes
            or css.get("display") == "none"
            or css.get("mso-hide") == "all"
            or _is_small(css.get("opacity"), {None: 0.05, "%": 5.0})
            or _is_small(css.get("max-height"), dict.fromkeys(_TINY, 0.0))
            or (clipped and any(_is_small(css.get(box)) for box in boxes))
            or (outside and any(_is_far(css.get(side)) for side in ("left", "top", "right")))
            or (outside and bool(_CLIPPED.fullmatch(css.get("clip", ""))))
            or _is_far(css.get("text-indent")),
            invisible=visibility in ("hidden", "collapse") if visibility else self.invisible,
            tiny=_is_small(size) if size else self.tiny,
            pre=self.pre or name == "pre",
            colour=colour,
            background=self.behind(css, attributes),
        )


def _link(href: str | None) -> str:
    """Return a link target that is worth showing, or an empty string."""
    href = _remove_unwanted(re.sub(r"\s+", "", href or ""))
    if not re.match(r"(https?|mailto|tel):", href, re.IGNORECASE):
        return ""
    return href.replace("<", "%3C").replace(">", "%3E")


def html_to_text(html: str) -> tuple[str, bool]:
    """Return the visible text with link targets, and whether some was left out."""
    simple, partial, rules = _simplify(html)
    body = LexborHTMLParser(clean_text(simple)).body
    writer = _TextWriter()
    styles: dict[tuple[_Style, str, tuple[tuple[str, str | None], ...]], _Style] = {}
    # One entry per open element: name, style, link target, position in the output.
    stack: list[tuple[str, _Style, str, int]] = [("", _Style(background=rules.background), "", 0)]
    node = body.child if body is not None else None
    while node is not None:
        style = stack[-1][1]
        if node.is_text_node:
            if style.shown:
                writer.write(node.text_content or "", verbatim=style.pre)
            following = None
        else:
            name = (node.tag or "").removeprefix("x-")
            attributes = node.attributes
            if attributes or name in _STYLED:
                # Most elements of a page have the same few combinations.
                key = (style, name if name in _STYLED else "", tuple(attributes.items()))
                if (known := styles.get(key)) is None:
                    known = style.inside(name, attributes, rules)
                    if len(styles) < _MAX_STYLES and len(str(key[2])) < 1000:
                        styles[key] = known
                style = known
            if not style.removed:
                if name in _PARAGRAPHS:
                    writer.need(2)
                elif name in _LINES:
                    writer.need(1)
                elif name == "br":
                    writer.gap = min(writer.gap + 1, 2)
                elif name in ("td", "th"):
                    writer.write(" ")
                if name == "li" and style.shown:
                    writer.write("- ")
                elif name == "img" and style.shown and (attributes.get("alt") or "").strip():
                    writer.write(f"[{(attributes['alt'] or '').strip()}]")
            target = _link(attributes.get("href")) if name == "a" else ""
            stack.append((name, style, target, len(writer.out)))
            # Nothing inside a removed element can become visible again.
            following = None if style.removed else node.child
            if following is None:
                _leave(writer, *stack.pop())
        while following is None:
            following = node.next
            if following is None:
                node = node.parent
                if node is None or len(stack) == 1:
                    break
                _leave(writer, *stack.pop())
        node = following
    return "".join(writer.out).replace(" \n", "\n").strip(), partial


def _leave(writer: _TextWriter, name: str, style: _Style, target: str, start: int) -> None:
    if style.removed:
        return
    if target and style.shown:
        text = "".join(writer.out[start:]).strip()
        if text.rstrip("/") != target.removeprefix("mailto:").rstrip("/"):
            writer.write(f" <{target}>")
    if name in _PARAGRAPHS:
        writer.need(2)
    elif name in _LINES:
        writer.need(1)
