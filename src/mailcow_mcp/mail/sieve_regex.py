"""Which regular expressions a filter may use, and what they cost Dovecot.

Dovecot uses the regular expressions of musl (POSIX extended, by TRE). It writes out every
repetition, and then stores each step from one position to another that is possible. Some
expressions of 30 bytes need hundreds of MB, and the time to look through a text grows with the
steps, too. So an expression is read here, its steps are counted, and only what is listed in the
spec (docs/superpowers/specs/2026-12-25-sieve-filters-design.md, 5) is allowed.

Dovecot reads bytes and not characters: "ä" is two of them. Where this would make an expression
mean something else than it says, it is refused.

As in sieve_rules, errors never contain anything from the expression.
"""

import string
from typing import NamedTuple, NoReturn

# Of one expression, see cost(). Dovecot then needs less than 10 MB and 0.1 s to read it. It would
# need 100 MB for about 1,000,000.
MAX_COST = 5000
_MAX_REPEAT = 255  # of Dovecot
_MAX_DEPTH = 10
# How many steps to an ordinary letter take as long as one to these. Measured: 2 to 5 ns for a
# letter, 7 for ".", and 20 to 80 for a class.
_ANY = 3
_CLASS = 30
_CLASSES = {
    *("alnum", "alpha", "blank", "cntrl", "digit", "graph"),
    *("lower", "print", "punct", "space", "upper", "xdigit"),
}
_QUANTIFIERS = "*+?{"
_ADVICE = {
    "d": "[0-9]",
    "D": "[^0-9]",
    "w": "[[:alnum:]_]",
    "W": "[^[:alnum:]_]",
    "s": "[[:space:]]",
    "S": "[^[:space:]]",
    **dict.fromkeys("nrtfv", "[[:space:]]"),
    "b": "(^|[^[:alnum:]]) before a word and ([^[:alnum:]]|$) after it",
}


class RegexRefused(Exception):
    """Says what is wrong, as the end of a sentence about the expression."""


def _refuse(reason: str) -> NoReturn:
    raise RegexRefused(reason)


def _refuse_place(char: str, side: str) -> NoReturn:
    _refuse(
        f'has a "{char}" in a group {side} something else, where it never matches. Write '
        f"\\{char} for the character, or leave it out"
    )


def _refuse_cost() -> NoReturn:
    _refuse(
        "is too complex for Dovecot. Use + or * instead of large numbers in {n,m}, fewer "
        'repetitions, above all of something that is optional, or ":contains"'
    )


class _Size(NamedTuple):
    """Of a part of an expression, after all repetitions are written out.

    It is counted as if nothing were found twice, so it is never too small.
    """

    positions: int
    first: int  # positions that can match the first letter, each counted as often as it costs
    last: int  # positions that can match the last letter
    empty: bool  # whether it matches the empty text
    steps: int  # from one position to a next one
    begin: bool = False  # whether it contains "^"
    end: bool = False  # whether it contains "$"
    empty_anchor: bool = False  # whether one of them can match alone

    def then(self, other: "_Size") -> "_Size":
        return _Size(
            self.positions + other.positions,
            self.first + (other.first if self.empty else 0),
            other.last + (self.last if other.empty else 0),
            self.empty and other.empty,
            self.steps + other.steps + self.last * other.first,
            self.begin or other.begin,
            self.end or other.end,
            self.empty and other.empty and (self.empty_anchor or other.empty_anchor),
        )

    def or_(self, other: "_Size") -> "_Size":
        return _Size(
            self.positions + other.positions,
            self.first + other.first,
            self.last + other.last,
            self.empty or other.empty,
            self.steps + other.steps,
            self.begin or other.begin,
            self.end or other.end,
            self.empty_anchor or other.empty_anchor,
        )

    def optional(self) -> "_Size":
        return self._replace(empty=True)

    def repeated(self) -> "_Size":
        return self._replace(steps=self.steps + self.last * self.first)


_NOTHING = _Size(0, 0, 0, True, 0)
# What matches no letter, such as "^" or an empty group. When repeated, it takes memory, too.
_EMPTY = _Size(1, 0, 0, True, 0)
_BEGIN = _EMPTY._replace(begin=True, empty_anchor=True)
_END = _EMPTY._replace(end=True, empty_anchor=True)


def _letter(ranges: int, cost: int = 1) -> _Size:
    """One byte, which can be in so many ranges."""
    return _Size(ranges, ranges * cost, ranges, False, 0)


def _literal(char: str) -> _Size:
    size = _letter(2 if char.isascii() and char.isalpha() else 1)  # the case is ignored
    for _ in char.encode()[1:]:
        size = size.then(_letter(1))
    return size


class _Brackets(NamedTuple):
    size: _Size
    is_ascii: bool


class _Reader:
    def __init__(self, text: str) -> None:
        self._text = text
        self._position = 0
        self._written = 0  # how often something was written out; each costs at least 1

    def read(self) -> _Size:
        size = self._read_choice(0)
        if self._position < len(self._text):
            _refuse('has a ")" without a "(". Write \\) for the character')
        return size

    def _at(self, text: str) -> bool:
        return self._text.startswith(text, self._position)

    def _take(self) -> str:
        """Return the next character, or "" at the end."""
        taken = self._text[self._position : self._position + 1]
        self._position += len(taken)
        return taken

    def _read_choice(self, depth: int) -> _Size:
        size = self._read_sequence(depth)
        while self._at("|"):
            self._take()
            other = self._read_sequence(depth)
            # The library then asks for "^" in (^|)a, too.
            if size.empty and other.empty and (size.empty_anchor or other.empty_anchor):
                _refuse(
                    'has "^" or "$" as an alternative to nothing. Leave the character out there, '
                    "because it has no effect"
                )
            size = size.or_(other)
        return size

    def _read_sequence(self, depth: int) -> _Size:
        size = _EMPTY
        begin = self._position
        while not self._at_end():
            item = self._read_repeated(depth, self._position == begin)
            # What can be empty only at "$" is not enough before "^", and the other way round.
            if item.begin and (size.end or not size.empty):
                _refuse_place("^", "after")
            if size.end and not item.empty:
                _refuse_place("$", "before")
            size = size.then(item)
        return size

    def _at_end(self) -> bool:
        """Whether a sequence ends here."""
        return self._position == len(self._text) or self._at("|") or self._at(")")

    def _read_repeated(self, depth: int, first: bool) -> _Size:
        char = self._take()
        is_ascii = char.isascii()
        if char in _QUANTIFIERS:
            _refuse(f'has a "{char}" with nothing before it. Write \\{char} for the character')
        if char in "^$":
            if self._at_quantifier():
                _refuse(f'repeats "{char}". Write \\{char} for the character')
            is_right = first if char == "^" else self._at_end()
            if not is_right:
                place = "beginning" if char == "^" else "end"
                _refuse(
                    f'has a "{char}" that is not at the {place}, where it never matches. '
                    f"Write \\{char} for the character"
                )
            return _BEGIN if char == "^" else _END
        if char == "(":
            if self._at("?i"):
                _refuse('has "(?i". Leave it out: the case of ASCII letters is ignored already')
            if self._at("?"):
                _refuse('has "(?", which Dovecot does not know. Use a group without it')
            if depth == _MAX_DEPTH:
                _refuse("has too many groups in each other")
            size = self._read_choice(depth + 1)
            if self._take() != ")":
                _refuse('has a "(" without a ")". Write \\( for the character')
        elif char == "[":
            size, is_ascii = self._read_brackets()
            if not is_ascii and not self._at("*") and not self._at("+"):
                _refuse(
                    "has a letter that is not ASCII in brackets without * or + after them. "
                    "Dovecot would not find it correctly. Use a group, for example (u|ü)"
                )
            is_ascii = True
        elif char == ".":
            size = _letter(1, _ANY)
        elif char == "\\":
            size = self._read_escaped()
        else:
            size = _literal(char)
        if not self._at_quantifier():
            return size
        if not is_ascii:
            _refuse(
                "repeats a letter that is not ASCII. Dovecot would repeat only a part of it. "
                "Use a group, for example (ü)?"
            )
        size = self._repeat(size)
        if self._at_quantifier():
            _refuse(
                'repeats a repetition, such as "a+?" or "a{2}{3}". Use only one of * + ? {n,m} '
                "after a character or group"
            )
        return size

    def _at_quantifier(self) -> bool:
        return self._text[self._position : self._position + 1] in tuple(_QUANTIFIERS)

    def _read_escaped(self) -> _Size:
        char = self._take()
        if advice := _ADVICE.get(char):
            _refuse(f'has "\\{char}", which is not allowed. Use {advice}')
        if char in tuple(string.digits):
            _refuse("has a backslash before a digit. References to a group are not allowed")
        if char not in tuple(string.punctuation):
            _refuse("has a backslash that is not before a punctuation character")
        if char in "<>":  # the beginning and the end of a word
            _refuse(f'has "\\{char}", which is not allowed. Use {char} without a backslash')
        return _letter(1)

    def _repeat(self, size: _Size) -> _Size:
        # The library then asks for "^" in (^)?a, too, but not every time in (^a|b*)+.
        if size.begin or size.end:
            _refuse(
                'has "^" or "$" in a group that is repeated or optional. Dovecot does not find it '
                "correctly. Put the character outside the group, or leave it out"
            )
        match self._take():
            case "*":
                return size.repeated().optional()
            case "+":
                return size.repeated()
            case "?":
                return size.optional()
        end = self._text.find("}", self._position)
        least, comma, most = self._text[self._position : max(end, 0)].partition(",")
        if end < 0 or not _is_number(least) or not (_is_number(most) or not most):
            _refuse('has a "{" that does not begin {n}, {n,} or {n,m}. Write \\{ for the character')
        self._position = end + 1
        low = int(least)
        high = int(most) if most else low
        if not low <= high <= _MAX_REPEAT or high == 0:
            _refuse(f"repeats something 0 or more than {_MAX_REPEAT} times, or {{n,m}} is reversed")
        self._written += high
        if self._written > MAX_COST:
            _refuse_cost()
        whole = _NOTHING
        for number in range(1, high + 1):
            whole = whole.then(size if number <= low else size.optional())
        if comma and not most:
            whole = whole.then(size.repeated().optional())
        return whole

    def _read_brackets(self) -> _Brackets:
        begin = self._position
        negated = self._at("^")
        if negated:
            self._take()
        ranges = classes = 0
        first = True
        while first or not self._at("]"):
            if self._at("[.") or self._at("[="):
                _refuse("has [. or [= in brackets, which is not allowed")
            if self._at("[:"):
                end = self._text.find(":]", self._position + 2)
                if end < 0 or self._text[self._position + 2 : end] not in _CLASSES:
                    _refuse(
                        "has an unknown class of characters in brackets. Allowed are, for "
                        "example, [[:alpha:]], [[:digit:]] and [[:space:]]"
                    )
                self._position = end + 2
                classes += 1
                if self._at("-") and not self._at("-]"):
                    _refuse("has a class of characters as the beginning of a range")
            else:
                ranges += self._read_range(first)
            first = False
        is_ascii = self._text[begin : self._position].isascii()
        self._take()
        if not negated:
            size = _letter(ranges).or_(_letter(classes, _CLASS)) if classes else _letter(ranges)
            return _Brackets(size, is_ascii)
        if not is_ascii:
            _refuse(
                "has a letter that is not ASCII in [^...]. Dovecot would leave out other letters, "
                "too"
            )
        # What is left out divides the others into one range more. Each looks at all classes.
        return _Brackets(_letter(ranges + 1, 1 + classes * _CLASS), is_ascii)

    def _read_range(self, first: bool) -> int:
        """Return how many ranges of bytes Dovecot makes of a character or range, at most."""
        start = self._take()
        if not start:
            _refuse('has a "[" without a "]". Write \\[ for the character')
        if start == "\\":
            # In POSIX, it is an ordinary character here. An AI usually means something else.
            _refuse(
                "has a backslash in brackets, where it is not special. Write the characters "
                'without it: "]" as the first, "-" as the last, and "^" not as the first. '
                "Write [:alnum:], [:digit:] or [:space:] there for a class"
            )
        if start == "-" and not first and not self._at("]"):
            _refuse('has a "-" in the middle of brackets. Put it at the end')
        if not self._at("-") or self._at("-]"):
            return 2 if start.isascii() and start.isalpha() else len(start.encode())
        self._take()
        end = self._take()
        if not end:
            _refuse('has a "[" without a "]". Write \\[ for the character')
        if end in "[\\" or start == "-":
            _refuse('has a range in brackets that is not clear. Put "-" at the end')
        if not (start + end).isascii():
            _refuse(
                "has a range in brackets with an end that is not ASCII. Write such letters one "
                "by one, for example [a-zäöüß]+"
            )
        if start > end:
            _refuse("has a range in brackets that is reversed")
        return 3  # itself, and its letters in capitals and in small letters


def _is_number(text: str) -> bool:
    return 0 < len(text) <= 3 and text.isascii() and text.isdigit()


def cost(expression: str) -> int:
    """Return the number of positions and steps. Raise RegexRefused if it is not allowed."""
    size = _Reader(expression).read()
    total = size.positions + size.steps
    if total > MAX_COST:
        _refuse_cost()
    return total
