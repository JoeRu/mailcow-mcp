"""What a filter script may contain (docs/superpowers/specs/2026-12-25-sieve-filters-design.md, 5).

A filter works for every future mail and stays when the access has ended. So a script is read
here before it is stored or activated, and only what is listed below is allowed. Where Dovecot
could read a script differently, it is refused, even if RFC 5228 allows it.

Texts from a script never go into an error. An error names a word only if it is in our own list.
"""

import re
from collections.abc import Collection
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import NamedTuple, NoReturn

from mailcow_mcp.mail.errors import InvalidInput

MAX_SCRIPT = 64 * 1024  # bytes
_MAX_TOKENS = 5000
_MAX_DEPTH = 15  # blocks and tests together; Dovecot allows 32 of each
# No mail is larger. Dovecot counts :days in seconds with 64 bits, and this many still fit.
_MAX_NUMBER = 2**40
# Dovecot writes out what is repeated, when it checks a script and for every mail. With twice the
# first number, that took 190 MB and 5 s, and with four times as much, the process crashed.
_MAX_REGEX = 1000  # bytes of one regular expression, times its numbers of repetitions
_MAX_REGEXES = 5000  # the same for all of a script together

ALLOWED_EXTENSIONS = frozenset(
    {
        "body",
        "comparator-i;ascii-numeric",
        "copy",
        "date",
        "duplicate",
        "envelope",
        "fileinto",
        "imap4flags",
        "mailbox",
        "regex",
        "relational",
        "subaddress",
        "vacation",
    }
)


@dataclass(frozen=True, slots=True)
class Script:
    folders: tuple[str, ...] = field(repr=False)  # targets of fileinto, unescaped, in order
    replies: bool  # contains vacation


class ScriptRefused(InvalidInput):
    """user_message says what is not allowed and in which line."""

    default = "The filter contains something that is not allowed."


def _refuse(line: int, reason: str) -> NoReturn:
    raise ScriptRefused(f"Line {line}: {reason}")


# --- What is allowed ---


class _Value(Enum):
    STRING = auto()
    STRINGS = auto()  # one string or a list
    NUMBER = auto()
    DAYS = auto()
    FLAGS = auto()
    COMPARATOR = auto()
    RELATION = auto()


class _Tag(NamedTuple):
    group: str  # of the tags in one group, only one may be used, and only once
    value: _Value | None = None


class _Rule(NamedTuple):
    arguments: tuple[_Value, ...] = ()
    tags: dict[str, _Tag] = {}
    needs: str | None = None  # a group of which one tag must be there
    missing: str = ""  # what to say if it is not


_MATCH = {
    ":comparator": _Tag("comparator", _Value.COMPARATOR),
    ":is": _Tag("match"),
    ":contains": _Tag("match"),
    ":matches": _Tag("match"),
    ":regex": _Tag("match"),
    ":value": _Tag("match", _Value.RELATION),
    ":count": _Tag("match", _Value.RELATION),
}
_ADDRESS = _MATCH | {
    ":all": _Tag("part"),
    ":localpart": _Tag("part"),
    ":domain": _Tag("part"),
    ":user": _Tag("part"),
    ":detail": _Tag("part"),
}
_FLAGS = {":flags": _Tag("flags", _Value.FLAGS)}

# require, if, elsif and else have a grammar of their own, see _Parser.
_COMMANDS = {
    "keep": _Rule(tags=_FLAGS),
    "stop": _Rule(),
    "fileinto": _Rule((_Value.STRING,), _FLAGS | {":copy": _Tag("copy")}),
    # With two arguments, the first is the name of a variable. Variables are not allowed.
    "setflag": _Rule((_Value.FLAGS,)),
    "addflag": _Rule((_Value.FLAGS,)),
    "removeflag": _Rule((_Value.FLAGS,)),
    # :seconds, :from and :mime are missing on purpose.
    "vacation": _Rule(
        (_Value.STRING,),
        {
            ":days": _Tag("days", _Value.DAYS),
            ":subject": _Tag("subject", _Value.STRING),
            ":addresses": _Tag("addresses", _Value.STRINGS),
            ":handle": _Tag("handle", _Value.STRING),
        },
        # Without :days, mailcow answers the same sender every minute.
        "days",
        'add ":days 7" to "vacation", or another number of days between two replies.',
    ),
}

# not, allof and anyof have a grammar of their own, see _Parser.
_TESTS = {
    "true": _Rule(),
    "false": _Rule(),
    "address": _Rule((_Value.STRINGS, _Value.STRINGS), _ADDRESS),
    "envelope": _Rule((_Value.STRINGS, _Value.STRINGS), _ADDRESS),
    "header": _Rule((_Value.STRINGS, _Value.STRINGS), _MATCH),
    "exists": _Rule((_Value.STRINGS,)),
    "size": _Rule(
        (),
        {":over": _Tag("limit", _Value.NUMBER), ":under": _Tag("limit", _Value.NUMBER)},
        "limit",
        'add ":over" or ":under" to "size".',
    ),
    "body": _Rule(
        (_Value.STRINGS,),
        _MATCH
        | {
            ":raw": _Tag("transform"),
            ":text": _Tag("transform"),
            ":content": _Tag("transform", _Value.STRINGS),
        },
    ),
    "date": _Rule(
        (_Value.STRING, _Value.STRING, _Value.STRINGS),
        _MATCH | {":zone": _Tag("zone", _Value.STRING), ":originalzone": _Tag("zone")},
    ),
    "currentdate": _Rule(
        (_Value.STRING, _Value.STRINGS), _MATCH | {":zone": _Tag("zone", _Value.STRING)}
    ),
    "duplicate": _Rule(
        (),
        {
            ":handle": _Tag("handle", _Value.STRING),
            ":header": _Tag("id", _Value.STRING),
            ":uniqueid": _Tag("id", _Value.STRING),
            ":seconds": _Tag("seconds", _Value.NUMBER),
            ":last": _Tag("last"),
        },
    ),
    "hasflag": _Rule((_Value.STRINGS,), _MATCH),  # only looks, so \Deleted is fine
}

_COMPARATORS = frozenset({"i;octet", "i;ascii-casemap", "i;ascii-numeric"})
_RELATIONS = frozenset({"gt", "ge", "lt", "le", "eq", "ne"})
_SYSTEM_FLAGS = frozenset({"\\answered", "\\flagged", "\\seen", "\\draft"})
_REPEAT = re.compile(r"\{([0-9]*)(,?)([0-9]*)")
_REPEATED_AGAIN = re.compile(r"[)}*+?]\{")
_KEYWORD = re.compile(r"[A-Za-z0-9!#$&'+,./:;<=>?@^_`|}~-]+")

# Words that an error may name, in addition to those above.
_REFUSED = """
    addheader break debug_log deleteheader denotify discard ereject error execute export
    extracttext filter foreverypart global import include mark notify pipe redirect reject
    replace enclose report return set unmark
    environment ihave mailboxexists metadata metadataexists notify_method_capability
    servermetadata servermetadataexists spamtest specialuse_exists string valid_ext_list
    valid_notify_method virustest
    :anychild :contenttype :create :first :from :global :importance :index :list :message :mime
    :name :once :optional :options :param :personal :specialuse :subtype :type
"""
_OTHER_EXTENSIONS = """
    editheader enclose encoded-character enotify environment ereject extlists extracttext
    foreverypart ihave imapflags imapsieve include index mboxmetadata mime notify reject replace
    servermetadata spamtest spamtestplus special-use vacation-seconds variables virustest
    vnd.dovecot.config vnd.dovecot.debug vnd.dovecot.duplicate vnd.dovecot.environment
    vnd.dovecot.execute vnd.dovecot.filter vnd.dovecot.imapsieve vnd.dovecot.pipe
    vnd.dovecot.report
"""
_REFUSED_WORDS = frozenset(_REFUSED.split())
_REFUSED_EXTENSIONS = frozenset(_OTHER_EXTENSIONS.split())
# What a script must require for a word. The server may lack the extension.
_NEEDS = {
    "fileinto": "fileinto",
    "setflag": "imap4flags",
    "addflag": "imap4flags",
    "removeflag": "imap4flags",
    "vacation": "vacation",
    "envelope": "envelope",
    "body": "body",
    "date": "date",
    "currentdate": "date",
    "duplicate": "duplicate",
    "hasflag": "imap4flags",
}
_ALLOWED_WORDS = frozenset({"if", "elsif", "else", "not", "allof", "anyof"}).union(
    _COMMANDS, _TESTS, *(rule.tags for rule in (*_COMMANDS.values(), *_TESTS.values()))
)


# --- Tokens ---


class _Kind(Enum):
    WORD = auto()
    TAG = auto()
    STRING = auto()
    NUMBER = auto()
    MARK = auto()  # one of ; , ( ) { } [ ]
    END = auto()


class _Token(NamedTuple):
    kind: _Kind
    line: int
    text: str = ""  # words and tags in small letters, strings unescaped
    number: int = 0


# A lone CR, control characters, and what cannot be written as UTF-8
_FORBIDDEN = re.compile(r"\r(?!\n)|[\0-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff]")
_SPACE = re.compile(r"(?:[ \t\n]+|#[^\n]*|/\*.*?\*/)*", re.DOTALL)
# Written out, because \w and \d stand for more than ASCII.
_TOKEN = re.compile(
    r"(?P<word>:?[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<digits>[0-9]+)(?P<unit>[KMGkmg]?)(?![A-Za-z0-9_])"
    r'|"(?P<string>(?:[^"\\]|\\.)*+)"'
    r"|(?P<mark>[;,(){}\[\]])",
    re.DOTALL,
)
_TEXT_START = re.compile(r":[ \t]*(?:#[^\n]*)?\n")
_UNITS = {"": 1, "k": 2**10, "m": 2**20, "g": 2**30}


def _tokenize(script: str) -> list[_Token]:
    """Split a script into tokens. The last one is END."""
    # A character has at least one byte, so most of a huge text need not be encoded.
    if len(script) > MAX_SCRIPT or len(script.encode("utf-8", "surrogatepass")) > MAX_SCRIPT:
        raise ScriptRefused(f"The filter is larger than {MAX_SCRIPT // 1024} KB.")
    if forbidden := _FORBIDDEN.search(script):
        _refuse(
            script.count("\n", 0, forbidden.start()) + 1,
            "it contains a control character or a line end that is not allowed.",
        )
    script = script.replace("\r\n", "\n")  # there is no other CR any more

    tokens: list[_Token] = []
    position = 0
    line = 1

    def move(end: int) -> None:
        nonlocal position, line
        line += script.count("\n", position, end)
        position = end

    while True:
        space = _SPACE.match(script, position)
        assert space  # it matches the empty text, too
        move(space.end())
        if position == len(script):
            tokens.append(_Token(_Kind.END, line))
            return tokens
        if len(tokens) == _MAX_TOKENS:
            _refuse(line, "the filter is too long.")
        match = _TOKEN.match(script, position)
        if not match:
            _refuse(
                line, "a character that is not allowed here, or a text or comment without an end."
            )
        start = line
        move(match.end())
        if match["word"]:
            word = match["word"].lower()
            if word == "text" and script.startswith(":", position):
                opening = _TEXT_START.match(script, position)
                # The line end before the block counts, because the block can be empty.
                end = script.find("\n.\n", opening.end() - 1) if opening else -1
                if not opening or end < 0:
                    _refuse(start, 'the block after "text:" does not begin or end correctly.')
                lines = script[opening.end() : end + 1].split("\n")
                # A dot at the beginning of a line is doubled.
                text = "\r\n".join(part[1:] if part.startswith("..") else part for part in lines)
                tokens.append(_Token(_Kind.STRING, start, text))
                move(end + 3)
            else:
                kind = _Kind.TAG if word.startswith(":") else _Kind.WORD
                tokens.append(_Token(kind, start, word))
        elif match["digits"]:
            digits = match["digits"].lstrip("0") or "0"
            # Python refuses to convert very long numbers, with an error of its own.
            number = int(digits) * _UNITS[match["unit"].lower()] if len(digits) < 20 else -1
            if not 0 <= number <= _MAX_NUMBER:
                _refuse(start, "the number is too large.")
            tokens.append(_Token(_Kind.NUMBER, start, number=number))
        elif match["mark"]:
            tokens.append(_Token(_Kind.MARK, start, match["mark"]))
        else:
            text = re.sub(r"\\(.)", r"\1", match["string"], flags=re.DOTALL)
            tokens.append(_Token(_Kind.STRING, start, text.replace("\n", "\r\n")))


# --- Grammar ---


class _Parser:
    """Reads a whole script, also the parts that can never run."""

    def __init__(self, script: str) -> None:
        self._tokens = _tokenize(script)
        self._position = 0
        self.targets: list[tuple[int, str]] = []  # line and folder
        self.reply_line: int | None = None
        self._regexes = 0  # their cost, see _MAX_REGEXES
        self._read_requirements()
        self._read_commands(0)
        if self._next.kind is not _Kind.END:
            _refuse(self._next.line, "a command must begin here.")

    @property
    def _next(self) -> _Token:
        return self._tokens[self._position]

    def _take(self) -> _Token:
        token = self._next
        self._position += 1
        return token

    def _at(self, mark: str) -> bool:
        return self._next.kind is _Kind.MARK and self._next.text == mark

    def _expect(self, mark: str) -> None:
        if not self._at(mark):
            _refuse(self._next.line, f'"{mark}" is missing here, or something is not allowed here.')
        self._position += 1

    def _read_requirements(self) -> None:
        while self._next.kind is _Kind.WORD and self._next.text == "require":
            self._take()
            line = self._next.line
            for name in self._read_strings():
                if name in ALLOWED_EXTENSIONS:
                    continue
                # Dovecot distinguishes capital letters here.
                if name.lower() in _REFUSED_EXTENSIONS:
                    _refuse(line, f'the extension "{name.lower()}" is not allowed.')
                _refuse(line, "unknown extension.")
            self._expect(";")

    def _read_commands(self, depth: int) -> None:
        after_if = False
        while self._next.kind is _Kind.WORD:
            command = self._take()
            if command.text in ("if", "elsif", "else"):
                if command.text != "if" and not after_if:
                    _refuse(command.line, f'"{command.text}" must follow "if" or "elsif".')
                if command.text != "else":
                    self._read_test(depth)
                self._expect("{")
                self._read_commands(self._deeper(depth))
                self._expect("}")
                after_if = command.text != "else"
                continue
            after_if = False
            rule = _COMMANDS.get(command.text)
            if not rule:
                self._refuse_word(command, "command")
            arguments = self._read_arguments(rule, command.line)
            self._expect(";")
            if command.text == "fileinto":
                self.targets.append((command.line, arguments[0]))
            elif command.text == "vacation" and self.reply_line is None:
                self.reply_line = command.line

    def _read_test(self, depth: int) -> None:
        test = self._take()
        if test.kind is not _Kind.WORD:
            _refuse(test.line, "a test is missing here.")
        if test.text == "not":
            self._read_test(self._deeper(depth))
        elif test.text in ("allof", "anyof"):
            depth = self._deeper(depth)
            self._expect("(")
            self._read_test(depth)
            while self._at(","):
                self._take()
                self._read_test(depth)
            self._expect(")")
        elif rule := _TESTS.get(test.text):
            self._read_arguments(rule, test.line)
        else:
            self._refuse_word(test, "test")

    def _deeper(self, depth: int) -> int:
        if depth == _MAX_DEPTH:
            _refuse(self._next.line, "the filter is nested too deeply.")
        return depth + 1

    def _read_arguments(self, rule: _Rule, line: int) -> list[str]:
        """Read what follows a word in this line. Return the strings that do not belong to a tag."""
        used: set[str] = set()
        regex = False
        while self._next.kind is _Kind.TAG:
            token = self._take()
            tag = rule.tags.get(token.text)
            if not tag:
                self._refuse_word(token, "tag")
            if tag.group in used:
                _refuse(token.line, f'"{token.text}" is used twice or contradicts another tag.')
            used.add(tag.group)
            regex = regex or token.text == ":regex"
            if tag.value:
                self._read_value(tag.value)
        if rule.needs and rule.needs not in used:
            _refuse(line, rule.missing)
        values = [self._read_value(value) for value in rule.arguments]
        if regex:  # what is looked for is always last
            self._check_regexes(line, values[-1])
        return [text for value in values for text in value]

    def _check_regexes(self, line: int, texts: list[str]) -> None:
        for text in texts:
            cost = _regex_cost(text)
            self._regexes += cost
            if cost > _MAX_REGEX:
                _refuse(
                    line,
                    "a regular expression is too long or repeats too much. Use smaller numbers "
                    "in {}, * instead of {}, or :contains.",
                )
            if self._regexes > _MAX_REGEXES:
                _refuse(
                    line,
                    "the regular expressions of the filter together are too long or repeat too "
                    "much. Use :contains where that is enough.",
                )

    def _read_value(self, value: _Value) -> list[str]:
        token = self._next
        match value:
            case _Value.NUMBER | _Value.DAYS:
                if token.kind is not _Kind.NUMBER:
                    _refuse(token.line, "a number is missing here.")
                # For 0, Dovecot takes the shortest interval, which is 5 seconds in mailcow.
                if value is _Value.DAYS and token.number == 0:
                    _refuse(token.line, '":days" must be at least 1.')
                self._take()
                return []
            case _Value.STRINGS:
                return self._read_strings()
            case _Value.FLAGS:
                flags = self._read_strings()
                for text in flags:
                    _check_flags(token.line, text)
                return flags
            case _Value.STRING | _Value.COMPARATOR | _Value.RELATION:
                text = self._read_string()
                if value is _Value.COMPARATOR and text not in _COMPARATORS:
                    _refuse(token.line, "unknown comparator.")
                if value is _Value.RELATION and text not in _RELATIONS:
                    _refuse(token.line, "unknown relation. Use gt, ge, lt, le, eq or ne.")
                return [text]

    def _read_string(self) -> str:
        if self._next.kind is not _Kind.STRING:
            _refuse(self._next.line, "a text in quotation marks is missing here.")
        return self._take().text

    def _read_strings(self) -> list[str]:
        if not self._at("["):
            return [self._read_string()]
        self._take()
        strings = [self._read_string()]
        while self._at(","):
            self._take()
            strings.append(self._read_string())
        self._expect("]")
        return strings

    @staticmethod
    def _refuse_word(token: _Token, kind: str) -> NoReturn:
        word = token.text
        if word == "require":
            _refuse(token.line, '"require" is allowed only at the beginning.')
        if word == "discard":
            _refuse(
                token.line,
                '"discard" is not allowed. Use fileinto "Trash" to put mail into the trash.',
            )
        if word in _ALLOWED_WORDS:
            _refuse(token.line, f'"{word}" cannot be used here.')
        if word in _REFUSED_WORDS:
            _refuse(token.line, f'"{word}" is not allowed.')
        _refuse(token.line, f"unknown {kind}.")


def _regex_cost(text: str) -> int:
    """Return at least the length that a regular expression has without {}, up to a limit.

    Where groups begin is not looked at: finding that out differently than Dovecot would let
    something through. So this can be too much, never too little.
    """
    size = len(text.encode())
    largest = product = 1
    for least, comma, most in _REPEAT.findall(text):
        # More than three digits are not valid. "{2,}" is "{2}" and one more with "*".
        low, high = (int(n) if len(n) < 4 else _MAX_REGEX for n in (_short(least), _short(most)))
        times = max(1, low + (comma == "," and not most), high)
        largest = max(largest, times)
        product = min(product * times, _MAX_REGEX + 1)
    # Repetitions are multiplied only if a group or another repetition is repeated.
    return size * (product if _REPEATED_AGAIN.search(text) else largest)


def _short(digits: str) -> str:
    return digits.lstrip("0") or "0"


def _check_flags(line: int, text: str) -> None:
    """Check a string of flags. Dovecot splits it at spaces."""
    if "\\deleted" in text.lower():
        _refuse(line, 'the flag "\\Deleted" is not allowed.')
    for flag in text.split(" "):
        if flag and flag.lower() not in _SYSTEM_FLAGS and not _KEYWORD.fullmatch(flag):
            _refuse(line, "a flag is not valid.")


# --- Interface ---


class Available(NamedTuple):
    """What a mailbox can use, in alphabetical order."""

    extensions: list[str]
    commands: list[str]
    tests: list[str]
    refused: list[str]  # the words that an error may name


def available(offered: Collection[str], *, may_send: bool) -> Available:
    """Return what is allowed here and also offered by the server, as extensions."""
    replies = frozenset() if may_send else frozenset({"vacation"})
    extensions = ALLOWED_EXTENSIONS.intersection(offered) - replies

    def usable(*words: str) -> list[str]:
        return sorted(word for word in words if word not in _NEEDS or _NEEDS[word] in extensions)

    return Available(
        sorted(extensions),
        usable("require", "if", "elsif", "else", *_COMMANDS),
        usable("not", "allof", "anyof", *_TESTS),
        sorted(_REFUSED_WORDS | _REFUSED_EXTENSIONS | replies),
    )


def read_script(text: str) -> Script:
    """Read a script. Raise ScriptRefused if it contains anything that is not allowed."""
    parser = _Parser(text)
    folders = tuple(folder for _, folder in parser.targets)
    return Script(folders, replies=parser.reply_line is not None)


def check_script(text: str, folders: Collection[str], *, may_send: bool) -> None:
    """Raise ScriptRefused unless this mailbox may use the script. folders are the user's own."""
    parser = _Parser(text)
    if parser.reply_line is not None and not may_send:
        _refuse(
            parser.reply_line,
            '"vacation" sends automatic replies. This connection has no permission to do that '
            "(Send).",
        )
    for line, folder in parser.targets:
        # Only ASCII, because other letters can become "INBOX" in capitals.
        inbox = folder.isascii() and folder.upper() == "INBOX"
        if not inbox and folder not in folders:
            _refuse(
                line,
                "this folder does not exist, or it is not one of the user's own. "
                "Use a name exactly as list_folders returns it.",
            )
