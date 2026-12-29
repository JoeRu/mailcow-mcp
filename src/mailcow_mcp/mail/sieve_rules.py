"""What a filter script may contain (docs/superpowers/specs/2026-12-25-sieve-filters-design.md, 5).

A filter works for every future mail and stays when the access has ended. So a script is read
here before it is stored or activated, and only what is listed below is allowed. Forwarding and
deleting are allowed only with the right for it, and forwarding only to the listed addresses.
Where Dovecot could read a script differently, it is refused, even if RFC 5228 allows it.

Texts from a script never go into an error. An error names a word only if it is in our own list.
"""

import re
from collections.abc import Collection
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import NamedTuple, NoReturn

from mailcow_mcp.mail import sieve_regex
from mailcow_mcp.mail.errors import InvalidInput

MAX_SCRIPT = 64 * 1024  # bytes
_MAX_TOKENS = 5000
_MAX_DEPTH = 15  # blocks and tests together; Dovecot allows 32 of each
# No mail is larger. Dovecot counts :days in seconds with 64 bits, and this many still fit.
_MAX_NUMBER = 2**40
# What all "body" tests may look for together, in bytes, with one more for each term. Measured for
# 1 MB of text: 13 ms for a word, and up to 18 ms for each letter if the mail is made for that.
_MAX_SEARCHES = 500
# A regular expression that costs this much takes as long there as one byte of other terms.
_REGEX_PER_BYTE = 2
# What all regular expressions may cost together (see sieve_regex), counted once for each header
# in which one is looked for. Measured for a header of 9,000 characters: about 1 s.
_MAX_REGEX_COST = 10_000
# What all "header", "address", "envelope" and "hasflag" tests may compare together: the units of
# each term (see _units), counted once for each header in which it is looked for.
_MAX_COMPARED = 12_000
_MAX_NAMES = 100  # headers in one test
_MAX_PAIRS = 3000  # terms in one test, once for each header
_MAX_ALL_NAMES = 600  # headers in all tests of a script
_MAX_DIFFERENT_NAMES = 50  # headers in a script
_MAX_FLAGS = 100  # in one command or test, and different ones in a script
_MAX_FLAG = 100  # characters
_MAX_FORWARDS = 10  # redirect actions in a script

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


# Also allowed with the right to delete.
_DELETE_EXTENSIONS = frozenset({"reject", "ereject"})


@dataclass(frozen=True, slots=True)
class Script:
    folders: tuple[str, ...] = field(repr=False)  # targets of fileinto, unescaped, in order
    replies: bool  # contains a vacation that is in no known rule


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

# Refused without the right for it, see _Parser._critical_rule.
_REDIRECT = _Rule((_Value.STRING,), {":copy": _Tag("copy")})
_DELETING = {
    "discard": _Rule(),
    "reject": _Rule((_Value.STRING,)),
    "ereject": _Rule((_Value.STRING,)),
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
    foreverypart ihave imapflags imapsieve include index mboxmetadata mime notify reject
    replace servermetadata spamtest spamtestplus special-use vacation-seconds variables virustest
    vnd.dovecot.config vnd.dovecot.debug vnd.dovecot.duplicate vnd.dovecot.environment
    vnd.dovecot.execute vnd.dovecot.filter vnd.dovecot.imapsieve vnd.dovecot.pipe
    vnd.dovecot.report
"""
_REFUSED_WORDS = frozenset(_REFUSED.split())
# What an error adds.
_INSTEAD = {"discard": ' Use fileinto "Trash" to put mail into the trash.'}
_REFUSED_EXTENSIONS = frozenset(_OTHER_EXTENSIONS.split())
# Even a byte-identical known rule is refused when its content involves one of these. The meaning
# of a command can depend on other rules ("variables", "encoded-character" rewrite texts), or the
# command is never safe to let through on identity alone. See _Parser._rule_is_exempt.
_NEVER_EXCEPTION = frozenset(
    {
        "variables",
        "encoded-character",
        "include",
        "pipe",
        "execute",
        "addheader",
        "deleteheader",
        "notify",
    }
)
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
    "reject": "reject",
    "ereject": "ereject",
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


# --- What a comparison costs ---

_PIECE = re.compile(r"\\(?P<escaped>.?)|(?P<wildcard>[*?])|[^\\*?]+", re.DOTALL)


def _repetition(term: bytes) -> int:
    """Return the largest number of beginnings of a term that end at the same place.

    For example 3 for "aaa" and 2 for "abab". Found with the prefix function of Knuth, Morris and
    Pratt: a beginning, its longest border, the border of that, and so on.
    """
    term = term.lower()
    border, depth, k = [0] * (len(term) + 1), [0] * (len(term) + 1), 0
    for i in range(1, len(term) + 1):
        if i > 1:
            while k and term[i - 1] != term[k]:
                k = border[k]
            k += term[i - 1] == term[k]
            border[i] = k
        depth[i] = depth[border[i]] + 1
    return max(depth)


def _searched_parts(term: str) -> list[tuple[bytes, bool]]:
    """Return the parts of a term of :matches that count, and whether they contain ?.

    Not the part before the first *, nor the one after the last * unless it contains ?, because
    Dovecot compares these only once.
    """
    parts: list[tuple[list[str], bool]] = [([], False)]
    for piece in _PIECE.finditer(term):
        if piece["wildcard"] == "*":
            parts.append(([], False))
            continue
        texts, any_character = parts[-1]
        texts.append(piece[0] if piece["escaped"] is None else piece["escaped"])
        parts[-1] = texts, any_character or piece["wildcard"] == "?"
    searched = parts[1:] if parts[-1][1] else parts[1:-1]
    return [("".join(texts).encode(), any_character) for texts, any_character in searched]


def _ends_with_open_escape(term: str) -> bool:
    return (len(term) - len(term.rstrip("\\"))) % 2 == 1


def _units(term: str, tags: Collection[str]) -> int:
    """Return how much a term counts for _MAX_COMPARED. The weights are measured."""
    units = 1
    if ":contains" in tags:
        units = 2 + _repetition(term.encode())
    elif ":matches" in tags:
        for part, any_character in _searched_parts(term):
            if part:
                units += 6 * (len(part) + 1) if any_character else 1 + _repetition(part)
    return units if term.isascii() else 3 * units


# --- Grammar ---


class _Arguments(NamedTuple):
    tags: dict[str, list[str]]  # with the strings of each
    values: list[list[str]]  # the strings of each argument that does not belong to a tag


class _Parser:
    """Reads a whole script, also the parts that can never run.

    stored: it exists already, so the newer limits do not apply. See read_script().
    allow_delete and forward_to are the rights of the connection. any_target accepts a redirect
    to every address, only to report them. See read_forwards().
    """

    def __init__(
        self,
        script: str,
        *,
        stored: bool = False,
        allow_delete: bool = False,
        forward_to: Collection[str] = (),
        known_rules: "Collection[Rule]" = (),
        any_target: bool = False,
    ) -> None:
        self._tokens = _tokenize(script)
        self._position = 0
        # Line, folder, and whether a rule identical to a known one made this target exempt
        self.targets: list[tuple[int, str, bool]] = []
        self.reply_line: int | None = None  # the first "vacation"
        self.reply_refuse_line: int | None = None  # the first "vacation" not exempt by a known rule
        # Line, address, and whether a copy of the mail stays in the mailbox
        self.forwards: list[tuple[int, str, bool]] = []
        # For each forward, whether its rule repeats a known one, so it is not a new forwarding
        self.forward_exempt: list[bool] = []
        self._allow_delete = allow_delete
        self._forward_to = frozenset(address.lower() for address in forward_to)
        self._any_target = any_target
        # The identical-rule exception: the key of each rule a user is already running or that
        # SOGo wrote, so a rule that repeats one of them may keep a command it otherwise could not.
        self._known_keys = frozenset(rule.key for rule in known_rules)
        # token position -> the top-level rule it belongs to, only built when there is something to
        # match against. A malformed script is left to the parser below to refuse as usual.
        self._rule_at: list[Rule | None] = []
        if self._known_keys:
            try:
                start, rewriting = _require_end(self._tokens)
                self._rule_at = _rule_at_token(self._tokens, _split(self._tokens, start, rewriting))
            except ScriptRefused:
                self._rule_at = []
        self._exempt: bool = False  # whether the command now being read is in a known rule
        self._searches = 0  # see _MAX_SEARCHES
        self._regex_cost = 0  # see _MAX_REGEX_COST
        self._stored = stored
        self._compared = 0  # see _MAX_COMPARED
        self._names: list[str] = []  # of headers, in all tests
        self._flags: set[bytes] = set()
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
                if self._allow_delete and name in _DELETE_EXTENSIONS:
                    continue
                # A taken-over script may "require" reject/ereject without the delete right, but
                # only when every rule that uses the extension repeats a known one. A require whose
                # extension is used by any new rule stays refused.
                if name in _DELETE_EXTENSIONS and self._extension_only_in_exempt_rules(name):
                    continue
                # Dovecot distinguishes capital letters here.
                if (known := name.lower()) in _REFUSED_EXTENSIONS:
                    _refuse(line, f'the extension "{known}" is not allowed.')
                _refuse(line, "unknown extension.")
            self._expect(";")

    def _extension_only_in_exempt_rules(self, word: str) -> bool:
        """Whether every top-level rule that uses this word repeats a known one, so none is new.

        False if there are no known rules or the script could not be split into rules; then the
        require is left to the usual refusal. See _rule_is_exempt for what makes a rule exempt.
        """
        if not self._known_keys or not self._rule_at:
            return False
        seen: set[int] = set()
        for rule in self._rule_at:
            if rule is None or id(rule) in seen:
                continue
            seen.add(id(rule))
            if word in rule.forbidden and (
                rule.forbidden & _NEVER_EXCEPTION or rule.key not in self._known_keys
            ):
                return False
        return True

    def _read_commands(self, depth: int) -> None:
        after_if = False
        # What this block does, to say whether a forwarded mail also stays
        redirects: list[int] = []  # positions in self.forwards
        kept = cancelled = stopped = False  # cancelled: the implicit keep
        while self._next.kind is _Kind.WORD:
            # Whether the rule this command belongs to repeats a known one. The position is read
            # before the command, so it still points inside the rule's tokens.
            self._exempt = self._rule_is_exempt(self._position)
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
            rule = _COMMANDS.get(command.text) or self._critical_rule(command)
            arguments = self._read_arguments(rule, command.line)
            self._expect(";")
            if command.text == "fileinto":
                [[folder]] = arguments.values
                self.targets.append((command.line, folder, self._exempt))
            elif command.text == "vacation":
                if self.reply_line is None:
                    self.reply_line = command.line
                if self.reply_refuse_line is None and not self._exempt:
                    self.reply_refuse_line = command.line
            elif command.text == "redirect":
                [[address]] = arguments.values
                self._check_target(command.line, address)
                redirects.append(len(self.forwards))
                self.forwards.append((command.line, address, ":copy" in arguments.tags))
                self.forward_exempt.append(self._exempt)
            if not stopped:
                kept = kept or command.text in ("keep", "fileinto")
                cancelled = cancelled or command.text in _DELETING
                stopped = command.text == "stop"
        for position in redirects:
            line, address, copy = self.forwards[position]
            self.forwards[position] = line, address, kept or (copy and not cancelled)

    def _rule_is_exempt(self, position: int) -> bool:
        """Whether the top-level rule at this token position repeats a known one.

        Such a rule may keep a command that a right would otherwise be needed for, so the AI can
        reorganise what the user already runs without losing it. A rule whose content involves a
        never-exception extension (see _NEVER_EXCEPTION) is never exempt, because matching one rule
        in isolation would not be safe.
        """
        if not self._known_keys or position >= len(self._rule_at):
            return False
        rule = self._rule_at[position]
        if rule is None or rule.forbidden & _NEVER_EXCEPTION:
            return False
        return rule.key in self._known_keys

    def _critical_rule(self, command: _Token) -> _Rule:
        """Return the rule for a command that needs a right. Refuse all other words."""
        if command.text == "redirect" and (self._forward_to or self._any_target):
            return _REDIRECT
        rule = _DELETING.get(command.text)
        if rule and self._allow_delete:
            return rule
        # The identical-rule exception: a redirect or a deleting command kept from a known rule.
        if self._exempt:
            if command.text == "redirect":
                return _REDIRECT
            if rule:
                return rule
        # Without any such right, the error stays the one for a word that is never allowed.
        if rule and self._forward_to:
            _refuse(
                command.line,
                "this filter may delete or reject mail, which this connection is not allowed "
                "to do.",
            )
        self._refuse_word(command, "command")

    def _check_target(self, line: int, address: str) -> None:
        """Refuse a redirect unless its address is written out and listed, or kept from a known
        rule. A variable is refused even then, because its value lives in another rule."""
        if "${" in address:
            _refuse(line, "a forwarding address must be written out, not built from a variable.")
        # Only ASCII, because other letters can become ASCII ones in small letters.
        listed = address.isascii() and address.lower() in self._forward_to
        if not listed and not self._any_target and not self._exempt:
            _refuse(
                line,
                "this filter forwards to an address that was not allowed for this connection.",
            )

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
            self._check_terms(test, self._read_arguments(rule, test.line))
        else:
            self._refuse_word(test, "test")

    def _deeper(self, depth: int) -> int:
        if depth == _MAX_DEPTH:
            _refuse(self._next.line, "the filter is nested too deeply.")
        return depth + 1

    def _read_arguments(self, rule: _Rule, line: int) -> _Arguments:
        """Read what follows a word in this line."""
        used: set[str] = set()
        tags: dict[str, list[str]] = {}
        while self._next.kind is _Kind.TAG:
            token = self._take()
            tag = rule.tags.get(token.text)
            if not tag:
                # A rule kept from a known one may hold a tag we do not otherwise allow, such as
                # "fileinto :create". We read it as having no value, which is true of these tags.
                if self._exempt:
                    tags[token.text] = []
                    continue
                self._refuse_word(token, "tag")
            if tag.group in used:
                _refuse(token.line, f'"{token.text}" is used twice or contradicts another tag.')
            used.add(tag.group)
            tags[token.text] = self._read_value(tag.value) if tag.value else []
        if rule.needs and rule.needs not in used:
            _refuse(line, rule.missing)
        return _Arguments(tags, [self._read_value(value) for value in rule.arguments])

    def _check_terms(self, test: _Token, arguments: _Arguments) -> None:
        """Check what a test looks for, which is always its last argument."""
        # A rule kept from a known one is already running, so its cost is not weighed or limited,
        # and it does not count against the budget the rest of the script shares.
        if self._exempt:
            return
        if (
            ":matches" in arguments.tags
            and not self._stored
            and any(map(_ends_with_open_escape, arguments.values[-1]))
        ):
            _refuse(
                test.line,
                'a term of ":matches" ends with a backslash that has nothing after it. To look for '
                "a backslash, write it twice in the term, which is four times in a script in "
                "quotation marks.",
            )
        if not self._stored:
            self._check_compared(test, arguments)
        if ":regex" in arguments.tags:
            headers = len(arguments.values[0]) if len(arguments.values) == 2 else 1
            costs = [self._regex_cost_of(test.line, term) for term in arguments.values[-1]]
            self._regex_cost += headers * sum(costs)
            if self._regex_cost > _MAX_REGEX_COST:
                _refuse(
                    test.line,
                    "the regular expressions of the filter are too complex together. Each counts "
                    "once for every header in which it is looked for. Use fewer or simpler ones, "
                    'or ":contains".',
                )
            searches = sum(cost // _REGEX_PER_BYTE + 1 for cost in costs)
        elif test.text == "body":
            searches = sum(len(term.encode()) + 1 for term in arguments.values[-1])
        if test.text == "body":
            self._searches += searches
        if self._searches > _MAX_SEARCHES:
            _refuse(
                test.line,
                f"all that is looked for in the text of mails may have {_MAX_SEARCHES} bytes "
                "together, and each term counts one more. A regular expression counts more the "
                "more complex it is. Use fewer, shorter or simpler terms, or look at the subject "
                "or the sender instead.",
            )

    def _count_flags(self, line: int, texts: list[str]) -> None:
        # Dovecot splits each text at spaces and does not distinguish capital letters.
        flags = [flag for text in texts for flag in text.split(" ") if flag]
        self._flags.update(flag.encode().lower() for flag in flags)
        if self._stored:
            return
        if len(flags) > _MAX_FLAGS:
            _refuse(
                line,
                f"one command or test may have at most {_MAX_FLAGS} flags, repeated ones included.",
            )
        if any(len(flag) > _MAX_FLAG for flag in flags):
            _refuse(line, f"a flag may have at most {_MAX_FLAG} characters.")
        if len(self._flags) > _MAX_FLAGS:
            _refuse(line, f"a filter may have at most {_MAX_FLAGS} different flags.")

    def _count_names(self, line: int, names: list[str]) -> None:
        self._names += [name.lower() for name in names]
        if len(self._names) > _MAX_ALL_NAMES:
            _refuse(
                line, f"a filter may name at most {_MAX_ALL_NAMES} headers, repeated ones included."
            )
        if len(set(self._names)) > _MAX_DIFFERENT_NAMES:
            _refuse(line, f"a filter may name at most {_MAX_DIFFERENT_NAMES} different headers.")

    def _check_compared(self, test: _Token, arguments: _Arguments) -> None:
        """Check how much is compared with headers and flags."""
        names, terms = 1, arguments.values[-1] if arguments.values else []
        match test.text:
            case "header" | "address" | "envelope" | "exists":
                names = len(arguments.values[0])
                if names > _MAX_NAMES:
                    _refuse(test.line, f"a test may name at most {_MAX_NAMES} headers.")
                if test.text != "envelope":
                    self._count_names(test.line, arguments.values[0])
                if test.text == "exists":
                    return
                if names * len(terms) > _MAX_PAIRS:
                    _refuse(
                        test.line,
                        f"a test may have at most {_MAX_PAIRS:,} terms, each counted once for "
                        "every header in which it is looked for. Divide them among several tests.",
                    )
            case "date":
                self._count_names(test.line, arguments.values[0])
                return
            case "duplicate":
                # Without a tag, it reads the header Message-ID.
                if ":uniqueid" not in arguments.tags:
                    self._count_names(test.line, arguments.tags.get(":header", ["message-id"]))
                return
            case "hasflag":
                if not arguments.tags.keys() & {":matches", ":regex", ":value", ":count"}:
                    # Dovecot reads each term as a list of flags.
                    terms = [flag for term in terms for flag in term.split(" ") if flag]
                    self._count_flags(test.line, terms)
            case _:
                return
        self._compared += names * sum(_units(term, arguments.tags) for term in terms)
        if self._compared > _MAX_COMPARED:
            _refuse(
                test.line,
                "the filter compares too much in the headers and flags of each mail. Every term "
                "counts once for every header in which it is looked for, and more if it repeats "
                'itself, as in "aaaa", or has "?" after a "*". Use fewer terms or headers, or '
                '":is" for whole addresses.',
            )

    @staticmethod
    def _regex_cost_of(line: int, expression: str) -> int:
        try:
            return sieve_regex.cost(expression)
        except sieve_regex.RegexRefused as error:
            reason = str(error)
        _refuse(line, f"a regular expression {reason}.")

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
                self._count_flags(token.line, flags)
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
        if word in _ALLOWED_WORDS:
            _refuse(token.line, f'"{word}" cannot be used here.')
        if word in _REFUSED_WORDS:
            _refuse(token.line, f'"{word}" is not allowed.{_INSTEAD.get(word, "")}')
        _refuse(token.line, f"unknown {kind}.")


def _check_flags(line: int, text: str) -> None:
    """Check a string of flags. Dovecot splits it at spaces."""
    if "\\deleted" in text.lower():
        _refuse(line, 'the flag "\\Deleted" is not allowed.')
    for flag in text.split(" "):
        if flag and flag.lower() not in _SYSTEM_FLAGS and not _KEYWORD.fullmatch(flag):
            _refuse(line, "a flag is not valid.")


# --- Rules, to compare one script with another ---

# With one of these, the same text in quotation marks can mean something else.
_REWRITING_EXTENSIONS = frozenset({"encoded-character", "variables"})


@dataclass(frozen=True, slots=True)
class Rule:
    """One top-level "if" with its "elsif" and "else", or the commands between two of them.

    Two rules are equal if they have the same words and texts in the same order. Spaces, line ends
    and comments do not count, nor do capital letters in words, which Sieve does not distinguish.
    """

    key: tuple[str, ...] = field(repr=False)  # the kind and value of each token
    # The words and extensions in it that are not allowed without a further look
    forbidden: frozenset[str] = field(compare=False)

    @property
    def forwards(self) -> bool:
        return "WORD:redirect" in self.key

    @property
    def replies(self) -> bool:
        return "WORD:vacation" in self.key


def _command_end(tokens: list[_Token], position: int) -> int:
    """Return the position behind the command that begins here, with its block if it has one.

    Only the grammar that all commands share is checked, so that a command that is not allowed
    can be read, too.
    """
    opened: list[str] = []  # brackets and blocks
    begins = True  # a command must begin here
    while True:
        token = tokens[position]
        position += 1
        mark = token.text if token.kind is _Kind.MARK else ""
        inside = opened[-1] if opened else ""
        if begins and not (mark == "}" and inside == "{"):
            if token.kind is not _Kind.WORD:
                _refuse(token.line, "a command must begin here.")
            begins = False
            continue
        if token.kind is _Kind.END:
            _refuse(token.line, "the filter ends in the middle of a command.")
        if mark in ("(", "[") or (mark == "{" and inside in ("", "{")):
            opened.append(mark)
            begins = mark == "{"
        elif mark and mark in ")]}":
            if inside + mark not in ("()", "[]", "{}") or (mark == "}" and not begins):
                _refuse(token.line, f'"{mark}" is not allowed here.')
            opened.pop()
            if mark == "}":
                if not opened:
                    return position
                begins = True
        elif mark == "{" or (mark == ";" and inside in ("(", "[")):
            _refuse(token.line, f'"{mark}" is not allowed here.')
        elif mark == ";":
            if not opened:
                return position
            begins = True


def _part_end(tokens: list[_Token], position: int) -> int:
    """Like _command_end, for "if", "elsif" and "else", which need a block."""
    end = _command_end(tokens, position)
    if tokens[end - 1].text != "}" or tokens[end - 1].kind is not _Kind.MARK:
        _refuse(tokens[end - 1].line, '"{" is missing here.')
    return end


def _rule(tokens: list[_Token], rewriting: list[str]) -> Rule:
    key = [f"EXTENSION:{name}" for name in rewriting]
    key += [
        f"{token.kind.name}:{token.number if token.kind is _Kind.NUMBER else token.text}"
        for token in tokens
    ]
    words = (token.text for token in tokens if token.kind in (_Kind.WORD, _Kind.TAG))
    return Rule(tuple(key), _REFUSED_WORDS.intersection(words).union(rewriting))


def _require_strings(tokens: list[_Token], position: int) -> tuple[int, list[str]]:
    """Read the one string or list of strings after "require". Refuse anything else."""
    if tokens[position].kind is _Kind.MARK and tokens[position].text == "[":
        position += 1
        strings: list[str] = []
        while True:
            if tokens[position].kind is not _Kind.STRING:
                _refuse(tokens[position].line, "a text in quotation marks is missing here.")
            strings.append(tokens[position].text)
            position += 1
            if not (tokens[position].kind is _Kind.MARK and tokens[position].text == ","):
                break
            position += 1
        if not (tokens[position].kind is _Kind.MARK and tokens[position].text == "]"):
            _refuse(tokens[position].line, '"]" is missing here.')
        return position + 1, strings
    if tokens[position].kind is not _Kind.STRING:
        _refuse(tokens[position].line, "a text in quotation marks is missing here.")
    return position + 1, [tokens[position].text]


def _require_end(tokens: list[_Token]) -> tuple[int, list[str]]:
    """Read the leading "require" lines and return where the rules begin and which extensions
    rewrite texts. Each "require" must be a string or list of strings followed by ";"; anything
    else is refused, so a "require" cannot swallow a command that follows it out of every rule.
    """
    position = 0
    required: set[str] = set()
    while tokens[position].kind is _Kind.WORD and tokens[position].text == "require":
        position, strings = _require_strings(tokens, position + 1)
        if not (tokens[position].kind is _Kind.MARK and tokens[position].text == ";"):
            _refuse(tokens[position].line, '";" is missing here, or something is not allowed here.')
        position += 1
        required.update(strings)
    return position, sorted(required & _REWRITING_EXTENSIONS)


def _split(tokens: list[_Token], start: int, rewriting: list[str]) -> list[tuple[int, int, Rule]]:
    """Split the tokens after "require" into rules, each with the positions where it begins and
    ends. A run of top-level commands between two "if"s is one rule, as in rules()."""
    found: list[tuple[int, int, Rule]] = []
    position = start
    run_start = run_end = -1  # where the current run of top-level commands begins and ends
    run: list[_Token] = []  # commands outside any "if"
    while (first := tokens[position]).kind is not _Kind.END:
        begin = position
        word = first.text
        if word in ("elsif", "else"):
            _refuse(first.line, f'"{word}" must follow "if" or "elsif".')
        if word != "if":
            position = _command_end(tokens, position)
            if not run:
                run_start = begin
            run += tokens[begin:position]
            run_end = position
            continue
        if run:
            found.append((run_start, run_end, _rule(run, rewriting)))
            run = []
        position = _part_end(tokens, position)
        while word != "else" and tokens[position].kind is _Kind.WORD:
            word = tokens[position].text
            if word not in ("elsif", "else"):
                break
            position = _part_end(tokens, position)
        found.append((begin, position, _rule(tokens[begin:position], rewriting)))
    if run:
        found.append((run_start, run_end, _rule(run, rewriting)))
    return found


def _rule_at_token(tokens: list[_Token], spans: list[tuple[int, int, Rule]]) -> list[Rule | None]:
    """Map each token position to the rule it belongs to, or None for "require" and the end."""
    mapping: list[Rule | None] = [None] * len(tokens)
    for start, end, rule in spans:
        for position in range(start, end):
            mapping[position] = rule
    return mapping


def rules(text: str) -> tuple[Rule, ...]:
    """Split a script into its rules, in order. "require" at the beginning belongs to none.

    This says nothing about what the script may do, see check_script() for that. Raise
    ScriptRefused if the text cannot be split.
    """
    tokens = _tokenize(text)
    start, rewriting = _require_end(tokens)
    return tuple(rule for _, _, rule in _split(tokens, start, rewriting))


# Without these, a known rule could be kept, see _NEVER_EXCEPTION. These change what other rules
# mean or add them, so a script with one of them is not taken over at all.
_NOT_TAKEN = frozenset({"variables", "encoded-character", "include"})


@dataclass(frozen=True, slots=True)
class Survey:
    """What a script holds, if each of its rules is accepted as a known one."""

    rules: int = 0
    forwards: tuple[str, ...] = field(default=(), repr=False)  # in small letters, each once
    replies: bool = False  # contains vacation
    not_taken: tuple[str, ...] = ()  # of _NOT_TAKEN, what it uses; then the rest stays empty


def survey(text: str) -> Survey:
    """Report what a script holds that is to be copied, such as SOGo's.

    It is read as check_script() will read it with its own rules as the known ones. Raise
    ScriptRefused if it cannot be read, or has something that is not accepted even then.
    """
    found = rules(text)
    words = frozenset[str]().union(*(rule.forbidden for rule in found))
    if not_taken := tuple(sorted(words & _NOT_TAKEN)):
        return Survey(not_taken=not_taken)
    parser = _Parser(text, stored=True, allow_delete=True, any_target=True, known_rules=found)
    forwards = dict.fromkeys(address.lower() for _, address, _ in parser.forwards)
    return Survey(len(found), tuple(forwards), parser.reply_line is not None)


# --- Interface ---


class Available(NamedTuple):
    """What a mailbox can use, in alphabetical order."""

    extensions: list[str]
    commands: list[str]
    tests: list[str]
    refused: list[str]  # the words that an error may name


def available(
    offered: Collection[str],
    *,
    may_send: bool,
    allow_delete: bool = False,
    can_forward: bool = False,
) -> Available:
    """Return what is allowed here and also offered by the server, as extensions."""
    replies = frozenset() if may_send else frozenset({"vacation"})
    deleting = _DELETE_EXTENSIONS if allow_delete else frozenset()
    extensions = (ALLOWED_EXTENSIONS | deleting).intersection(offered) - replies
    critical = [*(_DELETING if allow_delete else ()), *(("redirect",) if can_forward else ())]

    def usable(*words: str) -> list[str]:
        return sorted(word for word in words if word not in _NEEDS or _NEEDS[word] in extensions)

    return Available(
        sorted(extensions),
        usable("require", "if", "elsif", "else", *_COMMANDS, *critical),
        usable("not", "allof", "anyof", *_TESTS),
        sorted((_REFUSED_WORDS | _REFUSED_EXTENSIONS | replies) - {*critical, *deleting}),
    )


def read_script(
    text: str,
    *,
    allow_delete: bool = False,
    forward_to: Collection[str] = (),
    known_rules: Collection[Rule] = (),
) -> Script:
    """Read a stored script. Raise ScriptRefused if it contains anything that is not allowed.

    allow_delete, forward_to and known_rules are as for check_script(). An automatic reply in a
    known rule does not count for Script.replies. The rules that came with 0.4.0 do not apply
    here, because a script that is older must remain replaceable. check_script() has them, too.
    """
    parser = _Parser(
        text,
        stored=True,
        allow_delete=allow_delete,
        forward_to=forward_to,
        known_rules=known_rules,
    )
    folders = tuple(folder for _, folder, _ in parser.targets)
    return Script(folders, replies=parser.reply_refuse_line is not None)


def read_forwards(text: str) -> list[tuple[str, bool]]:
    """Return the address of each redirect, and whether a copy of the mail stays.

    A copy stays if the same block keeps or files the mail, or the redirect has :copy and the block
    does not discard or reject it.

    The script's own rules count as known ones, as in survey(), so that what SOGo writes, such as
    "fileinto :create", can be read. This only reports: whether a script may be stored or
    activated is for check_script(). Raise ScriptRefused if it cannot be read even so.
    """
    parser = _Parser(text, stored=True, allow_delete=True, any_target=True, known_rules=rules(text))
    return [(address, copy_stays) for _, address, copy_stays in parser.forwards]


def check_script(
    text: str,
    folders: Collection[str],
    *,
    may_send: bool,
    allow_delete: bool = False,
    forward_to: Collection[str] = (),
    known_rules: Collection[Rule] = (),
) -> None:
    """Raise ScriptRefused unless this mailbox may use the script. folders are the user's own.

    allow_delete and forward_to are the rights of the connection. Without an address in
    forward_to, nothing may be forwarded. A rule identical to one in known_rules (what the user
    already runs, or SOGo's own script) may keep a command or a target it otherwise could not;
    see _Parser._rule_is_exempt.
    """
    parser = _Parser(
        text, allow_delete=allow_delete, forward_to=forward_to, known_rules=known_rules
    )
    # A forwarding kept from a known rule does not count: the AI never adds one, it only keeps
    # the user's, so a taken-over script with many forwardings can still be used.
    new_lines = [
        line
        for (line, _, _), exempt in zip(parser.forwards, parser.forward_exempt, strict=True)
        if not exempt
    ]
    if len(new_lines) > _MAX_FORWARDS:
        _refuse(
            sorted(new_lines)[_MAX_FORWARDS],
            f"at most {_MAX_FORWARDS} forwardings are allowed in one filter.",
        )
    if parser.reply_refuse_line is not None and not may_send:
        _refuse(
            parser.reply_refuse_line,
            '"vacation" sends automatic replies. This connection has no permission to do that '
            "(Send).",
        )
    for line, folder, exempt in parser.targets:
        # Only ASCII, because other letters can become "INBOX" in capitals.
        inbox = folder.isascii() and folder.upper() == "INBOX"
        if not inbox and folder not in folders and not exempt:
            _refuse(
                line,
                "this folder does not exist, or it is not one of the user's own. "
                "Use a name exactly as list_folders returns it.",
            )
