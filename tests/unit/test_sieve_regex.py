"""sieve_regex: which regular expressions a filter may use, and what they cost."""

import itertools
import random
import re
import time

import pytest

from mailcow_mcp.mail.sieve_regex import MAX_COST, RegexRefused, cost

LONGEST = 5  # of all expressions that are tried; 6 was tried once, too
UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
EVERYDAY = [
    r"^\[?(invoice|rechnung)[ #:-]*[0-9]{4,10}",
    UUID,
    "[A-Z]{2}[0-9]{2}( ?[0-9A-Z]{4}){2,7}( ?[0-9A-Z]{1,3})?",  # IBAN
    r"^[a-z0-9._%+-]+@example\.org$",
    "[A-Za-zÄÖÜäöüß]+",
    r"^(re|aw|fwd?|wg): *(.*)$",
    r"([0-9]{1,3}\.){3}[0-9]{1,3}",
    r"(^|[^[:alnum:]])(urgent|dringend)([^[:alnum:]]|$)",
    r"[[:alnum:]_.-]+@([[:alnum:]-]+\.)+[[:alpha:]]{2,}",
    r"[0-9]{1,3}(\.[0-9]{3})*,[0-9]{2} ?(€|EUR)",
    "(invoice|receipt|order|rechnung|quittung|bestellung|lieferschein|mahnung|angebot|auftrag)",
]


def refusal(expression: str) -> str:
    with pytest.raises(RegexRefused) as caught:
        cost(expression)
    return str(caught.value)


@pytest.mark.parametrize("expression", EVERYDAY)
def test_everyday_expressions(expression: str) -> None:
    assert cost(expression) < MAX_COST / 2


@pytest.mark.parametrize(
    "expression",
    [
        *("", "a", "Größe", "€", "()", "(a|)", "(|a)", "a||b", "^$", "(^)a", ".*", ".+"),
        *("a?", "a{3}", "a{3,}", "a{0,3}", "a{255}", "(a+)*", "((a?){2}){3}", "(ü)?", "gr(ü|u)n"),
        *("[]a]", "[^]a]", "[a-]", "[-a]", "[+--]", "[a^]", "[[:alpha:]-]", "[^[:space:]]", "[.]"),
        *("[ä]+", "[äöü]*", "[a[]", "[$*+?(){}|.]", "a}", "a]", "-", "/", "[^-a]"),
        *(f"\\{char}" for char in "!\"#$%&'()*+,-./:;=?@[\\]^_`{|}~"),
        "(((((((((( a ))))))))))",
    ],
)
def test_allowed(expression: str) -> None:
    assert cost(expression) >= 1


@pytest.mark.parametrize(
    ("expression", "part"),
    [
        (r"\d+", "Use [0-9]"),
        (r"\D", "Use [^0-9]"),
        (r"\w+", "Use [[:alnum:]_]"),
        (r"\W", "Use [^[:alnum:]_]"),
        (r"a\sb", "Use [[:space:]]"),
        (r"\S", "Use [^[:space:]]"),
        (r"\binvoice\b", "(^|[^[:alnum:]])"),
        (r"(a)\1", "References"),
        (r"\0", "References"),
        *((f"\\{char}", "Use [[:space:]]") for char in "ntrfv"),
        (r"\a", "punctuation"),
        (r"\x41", "punctuation"),
        ("\\ä", "punctuation"),
        ("\\ ", "punctuation"),
        ("\\", "punctuation"),
        (r"\<a", "Use < "),
        (r"a\>", "Use > "),
        ("[[=a=]]", "[="),
        ("[[.a.]]", "[."),
        ("[[:foo:]]", "class"),
        ("[[:ALPHA:]]", "class"),
        ("[[:alpha", "class"),
        ("[[:alpha:]-z]", "beginning of a range"),
        ("[a-[:digit:]]", "range"),
        ("[a-ÿ]", "[a-zäöüß]"),
        ("[ä-ü]+", "[a-zäöüß]"),
        ("[A-ü]+ [A-ü]+ [A-ü]+", "[a-zäöüß]"),
        ("[z-a]", "reversed"),
        ("[--/]", "not clear"),
        ("[a-c-e]", '"-" in the middle'),
        ("[0-9-_]", '"-" in the middle'),
        (r"[\w.-]", "backslash in brackets"),
        (r"[\]]", "backslash in brackets"),
        ("[]", '"[" without a "]"'),
        ("[^]", '"[" without a "]"'),
        ("[a", '"[" without a "]"'),
        ("[a-", '"[" without a "]"'),
        ("[", '"[" without a "]"'),
        # Dovecot reads bytes, and the letter has two of them.
        ("gr[uü]n", "(u|ü)"),
        ("[ä]?", "(u|ü)"),
        ("[ä]{2}", "(u|ü)"),
        ("[^ä]*", "[^...]"),
        ("ü?", "(ü)?"),
        ("Größ*", "(ü)?"),
        ("ä{2}", "(ü)?"),
        ("a+?", "repeats a repetition"),
        ("a**", "repeats a repetition"),
        ("a{2}{3}", "repeats a repetition"),
        ("(a?)+*", "repeats a repetition"),
        ("[a]*+", "repeats a repetition"),
        *((f"{char}a", "nothing before it") for char in ("*", "+", "?", "{2}")),
        ("a|*b", "nothing before it"),
        ("(+a)", "nothing before it"),
        ("^*a", 'repeats "^"'),
        # They would never match, and mean an amount of money, for example.
        ("$[0-9]+", "Write \\$ for"),
        ("a$b", "Write \\$ for"),
        ("(a$b|c)", "Write \\$ for"),
        ("$(a)", "Write \\$ for"),
        ("$$", "Write \\$ for"),
        ("a^b", "Write \\^ for"),
        ("^^", "Write \\^ for"),
        ("(a|b^)", "Write \\^ for"),
        ("a${2}", 'repeats "$"'),
        # Dovecot would ask for the beginning or the end even if the part is left out.
        ("(^|)a", "alternative to nothing"),
        ("(|^)a", "alternative to nothing"),
        ("(^|x?)a", "alternative to nothing"),
        ("(x*|b|^)a", "alternative to nothing"),
        ("a($|)", "alternative to nothing"),
        ("(^)*a", "repeated or optional"),
        ("(^|b)?a", "repeated or optional"),
        ("a($|b){0,2}", "repeated or optional"),
        ("((^)|b)?a", "repeated or optional"),
        ("(^b?)?a", "repeated or optional"),
        ("(^a|b*)+", "repeated or optional"),
        ("(c(a$|b))*", "repeated or optional"),
        ("(?:a)", '"(?"'),
        ("(?i)a", "is ignored already"),
        ("(?i:a)", "is ignored already"),
        ("(a", '"(" without a ")"'),
        ("a)", '")" without a "("'),
        ("(" * 11 + ")" * 11, "too many groups"),
        *((f"a{text}", '"{"') for text in ("{", "{}", "{,3}", "{a}", "{1", "{1;2}", "{1,2,3}")),
        *((f"a{text}", '"{"') for text in ("{ 1}", "{-1}", "{1000}", "{²}", "{+1}")),
        ("a{0}", "0 or more than 255"),
        ("a{256}", "0 or more than 255"),
        ("a{1,256}", "0 or more than 255"),
        ("a{3,2}", "reversed"),
    ],
)
def test_refused(expression: str, part: str) -> None:
    message = refusal(expression)
    assert part in message and "complex" not in message
    assert "geheim" not in refusal(f"geheim|{expression}")


@pytest.mark.parametrize(
    "expression",
    [
        # Dovecot needs up to 300 MB or crashes.
        *("(a{1,255}){1,255}", "((a{1,20}){1,20}){1,20}", "(a{1,50}){1,50}", "a?" * 1000),
        *("(a?){200}", "(a?)" * 100, "(a*)" * 100, "a{1,100}", "(a|b|)*" * 100),
        *("[acegikmoq]*" * 20, "([acegikmoq]+ ?){40}", "(" + "|".join("a" * 100) + ")*"),
        *("[[:alnum:]]?" * 40, "[^[:upper:][:lower:]]*" * 20, ".?" * 100),
        # Nothing but groups or assertions takes memory, too.
        *("(((){255}){255}){255}", "((|){255}){255}"),
        *("a" * (MAX_COST + 1), "(((" + "a{255}" * 8 + "){255}){255}){255}"),
    ],
)
def test_too_complex(expression: str) -> None:
    message = refusal(expression)
    assert "too complex" in message and "+ or * instead of large numbers" in message


@pytest.mark.parametrize(
    ("expression", "part"),
    [
        *((text, "Write \\$ for") for text in ("($|€) ?[0-9]+", "USD ($|€)100", "($)100")),
        *((text, "Write \\$ for") for text in ("(a$)b", "((a|b$))c", "(a$|b)c?d")),
        *(
            (text, "Write \\^ for")
            for text in ("a(^b)", "a?b(c|(^d))", "(a|b)(^)", "(a|$)(^|b)", "(^a|b)(^|c)")
        ),
    ],
)
def test_groups_where_they_never_match(expression: str, part: str) -> None:
    message = refusal(expression)
    assert part in message and "group" in message


@pytest.mark.parametrize(
    "expression",
    [
        *("^Re:", "(^|[^a-z])word", "word$", "^(Re|Fwd):", "(^| )word( |$)", "(^Re:|^Fwd:)"),
        *("^((Re|Fwd): ?)*Invoice", "^$", r"US\$ ?[0-9]+", "a?(^b)", "(a$)b?", "(^|a)(b|$)"),
        *("^", "$", "^a$", "(^a$)", "(^|a)b", "a(b|$)", "^a$|^b$", "a|$", "(a$|b)", "(a|^)"),
        *("(^a|)b", "a(b$|)", "(^|a)b?", "((^|x)y|z)", r"\$1\^"),
    ],
)
def test_beginning_and_end(expression: str) -> None:
    assert cost(expression) >= 1


type Variant = tuple[str, frozenset[int]]


def variants(text: str) -> list[Variant]:
    """Every way through the alternatives of an accepted expression, as an expression without
    alternatives and the places of the anchors in it. Without a group that is repeated."""

    def choice(at: int) -> tuple[list[Variant], int]:
        found: list[Variant] = []
        while True:
            ways: list[Variant] = [("", frozenset())]
            while at < len(text) and text[at] not in "|)":
                begin, items = at, [(text[at], frozenset({at} if text[at] in "^$" else ()))]
                at += 1
                if text[begin] == "(":
                    items, at = choice(at)
                    at += 1
                if text[at : at + 1] == "?":
                    at += 1
                    items = [(text[begin:at], frozenset())]  # contains no anchor
                ways = [(a + b, m | n) for a, m in ways for b, n in items]
            found += ways
            if text[at : at + 1] != "|":
                return found, at
            at += 1

    return choice(0)[0]


def test_no_anchor_without_effect() -> None:
    """All short expressions: each ^ and $ in an accepted one can be part of a match."""
    lengths = range(LONGEST + 1)
    texts = ["".join(each) for size in lengths for each in itertools.product("ab", repeat=size)]
    accepted = 0
    for length in range(1, LONGEST + 1):
        for chars in itertools.product("ab^$()|?", repeat=length):
            text = "".join(chars)
            try:
                cost(text)
            except RegexRefused:
                continue
            unused = {at for at, char in enumerate(text) if char in "^$"}
            if not unused:
                continue
            accepted += 1
            for way, used in variants(text):
                if not used & unused:
                    continue
                pattern = re.compile(way.replace("$", r"\Z"))
                if any(pattern.search(each) for each in texts):
                    unused -= used
            assert not unused, text
    assert accepted > 300


def test_cost_is_what_dovecot_writes_out() -> None:
    """Letters count twice because the case is ignored. Each sequence counts one more."""
    assert cost("1") == 2
    assert cost("11") == 1 + 2 + 1
    assert cost("a") == 1 + 2
    assert cost("ab") == 1 + 4 + 2 * 2
    assert cost("ü") == 1 + 2 + 1
    assert cost("1*") == 1 + 1 + 1
    assert cost("1?1?1?") == 1 + 3 + 3
    assert cost("1{1,3}") == cost("11?1?")
    assert cost("1{2,}") == cost("111*")
    assert cost("1[[:alpha:]]") == 1 + 2 + 30
    assert cost("1.") == 1 + 2 + 3


def test_reading_takes_no_time() -> None:
    started = time.monotonic()
    for expression in ("a{255}" * 9000, "|".join(["1{255}"] * 9000), "(" * 60000, "1?" * 30000):
        refusal(expression)
    refusal("[" + "a" * 60000)
    assert time.monotonic() - started < 3


def test_random_texts_end_in_an_answer() -> None:
    chars = [*"ab1.^$()[]{}|*+?\\-,:=äß ", "[:alpha:]", "{2,3}", "[a-z]", "(a", ")", "\\d"]
    chance = random.Random(3)
    accepted = 0
    for _ in range(20000):
        try:
            accepted += cost("".join(chance.choices(chars, k=chance.randint(1, 8)))) > 0
        except RegexRefused:
            continue
    assert accepted > 1000
