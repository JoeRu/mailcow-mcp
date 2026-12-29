"""sieve_rules: what a filter script may contain. Dovecot must not see more than we do."""

import random
import re
import time
from contextlib import suppress

import pytest

from mailcow_mcp.mail.errors import InvalidInput
from mailcow_mcp.mail.sieve_rules import (
    ALLOWED_EXTENSIONS,
    MAX_SCRIPT,
    Script,
    ScriptRefused,
    available,
    check_script,
    read_forwards,
    read_script,
    rules,
)

OK = 'require ["fileinto", "imap4flags"];\n'
SECRET = "geheim"


def refusal(text: str) -> str:
    with pytest.raises(ScriptRefused) as caught:
        read_script(text)
    assert caught.value.__context__ is None
    return caught.value.user_message


@pytest.mark.parametrize(
    ("text", "folders"),
    [
        ("", ()),
        ("keep;", ()),
        (
            OK + 'if header :contains "Subject" "Rechnung" { fileinto "Größe/2026"; stop; }',
            ("Größe/2026",),
        ),
        (
            OK + 'IF anyof (not exists "x", size :over 1M) '
            '{ FileInto :copy "a\\"b"; } else { keep; }',
            ('a"b',),
        ),
        (
            OK + '/* redirect "x"; */ # discard;\nfileinto text:\nA\n..b\n.\n;',
            ("A\r\n.b\r\n",),
        ),
        (
            OK + 'if address :domain :is "from" ["a.example", "b.example"] '
            '{ addflag "\\\\Flagged"; }',
            (),
        ),
    ],
)
def test_allowed(text: str, folders: tuple[str, ...]) -> None:
    assert read_script(text).folders == folders


@pytest.mark.parametrize(
    ("text", "named"),
    [
        ('redirect "a@x.example";', "redirect"),
        ('ReDiReCt "a@x.example";', "redirect"),
        ('if true { if true { redirect "a@x.example"; } }', "redirect"),
        ("/* a */ /* b */ discard;", "discard"),
        ('require "reject"; reject "x";', "reject"),
        ('require "ereject"; ereject "x";', "ereject"),
        ('require "enotify"; notify "mailto:a@x.example";', "enotify"),
        ('require "include"; include "sogo";', "include"),
        ('require "variables"; set "a" "b";', "variables"),
        ('require "encoded-character"; keep;', "encoded-character"),
        ('require "editheader"; addheader "a" "b";', "editheader"),
        ('require "vnd.dovecot.pipe"; pipe "x";', "vnd.dovecot.pipe"),
        ('require ["fileinto", "mailbox"]; fileinto :create "a";', ":create"),
        ('require "imap4flags"; addflag "\\\\deleted";', "Deleted"),
        ('require "imap4flags"; setflag ["\\\\Seen \\\\DELETED"];', "Deleted"),
        ('require ["fileinto", "imap4flags"]; fileinto :flags "\\\\Deleted" "a";', "Deleted"),
        ('require "vacation"; vacation :mime "x";', ":mime"),
        ('require "vacation"; vacation :from "b@x.example" "x";', ":from"),
        ('keep; require "fileinto";', "require"),
        # The same without a declaration, and in places that only look harmless.
        ('reject "x";', "reject"),
        ('ereject "x";', "ereject"),
        ('notify "mailto:a@x.example";', "notify"),
        ('include "sogo";', "include"),
        ('set "a" "b";', "set"),
        ('addheader "a" "b";', "addheader"),
        ('deleteheader "a";', "deleteheader"),
        ('pipe "x";', "pipe"),
        ('execute "x";', "execute"),
        ('report "abuse" "x" "a@x.example";', "report"),
        ('if false { redirect "a@x.example"; }', "redirect"),
        ('if true { stop; } else { redirect "a@x.example"; }', "redirect"),
        ('stop; redirect "a@x.example";', "redirect"),
        ("if discard { keep; }", "discard"),
        ('require "vnd.dovecot.execute";', "vnd.dovecot.execute"),
        ('require "imapflags"; mark;', "imapflags"),
        ('require "vacation-seconds";', "vacation-seconds"),
        ('require "Variables";', "variables"),
        ('require ["fileinto", "copy", "var\\iables"];', "variables"),
        ('vacation :seconds 1 "x";', ":seconds"),
        ('fileinto :CREATE "a";', ":create"),
        ('fileinto :specialuse "\\\\Trash" "a";', ":specialuse"),
        ('if header :mime "a" "b" { keep; }', ":mime"),
        ('if header :index 1 "a" "b" { keep; }', ":index"),
        ('if true { require "fileinto"; }', "require"),
        # The flag is "\Deleted" for Dovecot, however it is written.
        ('keep :flags ["a", "\\\\Deleted"];', "Deleted"),
        ('removeflag "\\\\Deleted";', "Deleted"),
        ('addflag "  \\\\Deleted  ";', "Deleted"),
        ('addflag "\\\\\\D\\eleted";', "Deleted"),
        ('addflag "\\\\Seen\t\\\\Deleted";', "Deleted"),
        ("addflag text:\n\\Seen \\Deleted \n.\n;", "Deleted"),
    ],
)
def test_forbidden(text: str, named: str) -> None:
    with pytest.raises(ScriptRefused, match=re.escape(named)):
        read_script(text)


@pytest.mark.parametrize(
    "text",
    [
        "keep",
        "{",
        "if true {",
        'fileinto "a',
        "text:\nx",
        "/* x",
        "keep;;",
        "kеep;",  # Cyrillic e  # noqa: RUF001
        "keep\x00;",
        "keep;\rredirect;",
        '"x";',
        "if { keep; }",
        "if true keep;",
        "else { keep; }",
        "if true " + "{ if true " * 20 + "{ keep; }" + "}" * 20,
        "keep;" * 6000,
        "#" + "x" * MAX_SCRIPT,
    ],
)
def test_broken_or_too_large(text: str) -> None:
    with pytest.raises(ScriptRefused):
        read_script(text)


@pytest.mark.parametrize(
    "text",
    [
        # Comments
        '/* /* */ */ redirect "x";',
        "/*/ keep;",
        "keep; /* *",
        "/ keep;",
        "// keep;",
        "keep; */",
        # Characters
        "\ufeffkeep;",
        "keep\u00a0;",
        "keep\x0b;",
        "keep\x0c;",
        "# a\x00\nkeep;",
        "/* \x1b */ keep;",
        "/* \x7f */ keep;",
        'fileinto "a\x85b";',
        'fileinto "a\x00";',
        'fileinto "a\rb";',
        'fileinto "a\\\rb";',
        "# a\rredirect;\nkeep;",
        "keep;\r\r\n",
        'fileinto "\ud800";',
        # Strings
        'fileinto "a\\";',
        'fileinto "a\\\\"b";',
        "fileinto 'a';",
        'fileinto "a" "b";',
        'fileinto ["a"];',
        "fileinto [];",
        "fileinto 1;",
        "fileinto;",
        "fileinto a;",
        "fileinto :copy;",
        'fileinto "a" :copy;',
        'fileinto :copy :COPY "a";',
        ': "a";',
        'fileinto : copy "a";',
        'fileinto :1copy "a";',
        'if header "a" ["b",] { keep; }',
        'if header "a" [,"b"] { keep; }',
        'if header "a" ["b" "c"] { keep; }',
        'if header "a" [["b"]] { keep; }',
        'if header "a" ["b"; } keep;',
        'if header "a" [1] { keep; }',
        'if header "a" [] { keep; }',
        'if header ("a") "b" { keep; }',
        # Text blocks
        "fileinto text:a\n.\n;",
        "fileinto text: /* a */\nb\n.\n;",
        "fileinto text :\nb\n.\n;",
        "fileinto text:",
        "fileinto text:\n.",
        "fileinto text:\n.;",
        "fileinto text:\na\n. \n;",
        "fileinto text:\na\n..\n;",
        "fileinto text:\n\n;",
        "fileinto xtext:\na\n.\n;",
        # Numbers
        "if size :over 1T { keep; }",
        "if size :over 1KK { keep; }",
        "if size :over 1Ka { keep; }",
        "if size :over 1a { keep; }",
        "if size :over 1_ { keep; }",
        "if size :over -1 { keep; }",
        "if size :over 1.5M { keep; }",
        "if size :over 18446744073709551617 { keep; }",
        "if size :over " + "9" * 5000 + " { keep; }",
        'if size :over "1" { keep; }',
        "if size 1 { keep; }",
        "if size :over :under 1 { keep; }",
        "if size :over 1 :under 2 { keep; }",
        # Tests and blocks
        "if (true) { keep; }",
        "if true, false { keep; }",
        "if true false { keep; }",
        "if not { keep; }",
        "if not (true) { keep; }",
        "if anyof true { keep; }",
        "if anyof () { keep; }",
        "if anyof (true,) { keep; }",
        "if anyof (true { keep; }",
        "if anyof (true); { keep; }",
        "if allof (true) (false) { keep; }",
        "if true (false) { keep; }",
        "if true { keep; };",
        "if true { keep }",
        "if true { keep; ",
        "if true { keep; ]",
        "if true { keep; }}",
        "if true { { keep; } }",
        "{ keep; }",
        "keep { stop; }",
        "keep true;",
        "keep (true);",
        'keep "a";',
        "stop :copy;",
        "true;",
        "if keep { stop; }",
        "if if true { stop; } { stop; }",
        "if true { keep; } keep; else { stop; }",
        "if true { keep; } else { stop; } else { stop; }",
        "if true { keep; } else { stop; } elsif true { stop; }",
        "if true { keep; } else true { stop; }",
        "if true { else { stop; } }",
        "elsif true { keep; }",
        "if not " + "not " * 20 + "true { keep; }",
        "if " + "anyof (" * 20 + "true" + ")" * 20 + " { keep; }",
        "if " + "not " * 50_000 + "true { keep; }",
        "keep" + "a" * 60 + ";",
        # Arguments
        "require;",
        "require [];",
        'require "fileinto" "copy";',
        'require "unknown";',
        'require "fileinto ";',
        'require "FileInto";',
        'require "@fileinto";',
        "require text:\nfileinto\n.\n;",
        "require fileinto;",
        'if header :is :contains "a" "b" { keep; }',
        'if header :value "xx" "a" "b" { keep; }',
        'if header :value "GT" "a" "b" { keep; }',
        'if header :value "a" "b" { keep; }',
        'if header :comparator "i;other" "a" "b" { keep; }',
        'if header :comparator ["i;octet"] "a" "b" { keep; }',
        'if header :domain "a" "b" { keep; }',
        'if header "a" { keep; }',
        'if header "a" "b" "c" { keep; }',
        'if address :domain :user "a" "b" { keep; }',
        'if exists :is "a" { keep; }',
        'if body :raw :text "a" { keep; }',
        'if date :zone "+0100" :originalzone "a" "b" "c" { keep; }',
        'if currentdate :originalzone "a" "b" { keep; }',
        'if currentdate ["hour"] "09" { keep; }',
        'if duplicate :header "a" :uniqueid "b" { keep; }',
        'if duplicate :value "a" { keep; }',
        'if duplicate "a" { keep; }',
        # Flags. With a variable name in front, the extension "variables" is needed.
        "addflag;",
        "addflag :flags;",
        'addflag "x" "\\\\Seen";',
        'setflag "x" ["\\\\Seen"];',
        'removeflag "x" "\\\\Seen";',
        'if hasflag "x" "\\\\Seen" { keep; }',
        'if hasflag ["x", "y"] ["\\\\Seen"] { keep; }',
        'addflag "\\\\Recent";',
        'addflag "\\\\*";',
        'addflag "a\\\\Seen";',
        'addflag "a\nb";',
        'addflag "größe";',
        'addflag "${a}";',
        # Automatic replies. mailcow allows 5 seconds between two of them.
        "vacation;",
        'vacation :days 0 "x";',
        'vacation :days "1" "x";',
        'vacation :days 213503982334602 "x";',  # 2**64 seconds and a little
        'vacation :days 1 :days 2 "x";',
        'vacation :subject ["a"] "x";',
    ],
)
def test_refused_where_dovecot_could_read_something_else(text: str) -> None:
    message = refusal(text)
    assert message
    assert len(message) < 300


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('vacation :days 1 ["x"];', "a text in quotation marks is missing"),
        ("if size :over ٣ { keep; }", "a character that is not allowed here"),
        ("if size :over { keep; }", "a number is missing"),
        ('fileinto ["a"];', "a text in quotation marks is missing"),
    ],
)
def test_refused_for_the_right_reason(text: str, reason: str) -> None:
    assert reason in refusal(text)


@pytest.mark.parametrize(
    ("text", "folders"),
    [
        ('fileinto "#a";', ("#a",)),
        ('fileinto "/* a";# */', ("/* a",)),
        ('fileinto "a;} redirect \\"b";', ('a;} redirect "b',)),
        ('# "\nfileinto "a"; # "', ("a",)),
        ('/* " */ fileinto "a"; /* " */', ("a",)),
        ('/***/fileinto/**/"a"/* * / **/;', ("a",)),
        ('/*/*/ fileinto "a";', ("a",)),
        ('# /*\nfileinto "a"; # */', ("a",)),
        ('/* # */ fileinto "a";', ("a",)),
        ('fileinto "a\\b\\\\c\\nd";', ("ab\\cnd",)),
        ('fileinto "a\\\\";', ("a\\",)),
        ('fileinto "a\nb\r\nc\\\nd\\\r\ne";', ("a\r\nb\r\nc\r\nd\r\ne",)),
        ('fileinto "";', ("",)),
        ('fileinto "${a}";', ("${a}",)),  # without "variables" this is only text
        ("fileinto TeXt: \t# a\r\n#b\r\n/* c\r\n.\r\n;", ("#b\r\n/* c\r\n",)),
        ("fileinto text:#\n.\n;", ("",)),
        ("fileinto text:\n\n.\n;", ("\r\n",)),
        ('fileinto text:\n"\n...\n.a\n .\n.\n;', ('"\r\n..\r\n.a\r\n .\r\n',)),
        ('fileinto text:\n"\\a\n.\n;', ('"\\a\r\n',)),
        ('fileinto:copy"a";', ("a",)),
        ('fileinto "a"; if true { fileinto "b"; } elsif false { fileinto "c"; }', ("a", "b", "c")),
        ('if anyof(true){fileinto"a";}else{fileinto"b";}', ("a", "b")),
    ],
)
def test_strings_and_comments_as_dovecot_reads_them(text: str, folders: tuple[str, ...]) -> None:
    assert read_script(text) == Script(folders, replies=False)


@pytest.mark.parametrize(
    "text",
    [
        'require "fileinto"; require ["copy", "fileinto"];',
        "require [" + ",".join(f'"{name}"' for name in sorted(ALLOWED_EXTENSIONS)) + "];",
        'keep :flags "\\\\Seen $Label1";',
        'setflag "";',
        'setflag ["\\\\SEEN", "\\\\answered \\\\draft", "Work"]; removeflag "Work";',
        'if hasflag :contains ["Work", "\\\\Deleted"] { stop; }',
        'if header :comparator "i;ascii-numeric" :value "ge" ["x", "y"] "5" { stop; }',
        'if header :count "eq" "x" "1" { stop; }',
        'if header :matches :comparator "i;octet" "subject" "a*" { stop; }',
        'if address :all :comparator "i;ascii-casemap" "from" "a@x.example" { stop; }',
        'if address :localpart "from" "a" { stop; }',
        'if address :user "from" "a" { stop; }',
        'if envelope :detail :is ["from", "to"] "a" { stop; }',
        'if exists ["a", "b"] { stop; }',
        'if body "a" { stop; }',
        'if body :content ["text", "image/png"] :contains "a" { stop; }',
        'if body :raw :contains "a" { stop; }',
        'if date :originalzone :value "ge" "date" "hour" "09" { stop; }',
        'if date :zone "+0100" "date" "weekday" ["0", "6"] { stop; }',
        'if currentdate :zone "+0100" "hour" "09" { stop; }',
        "if duplicate { stop; }",
        'if duplicate :header "x" :handle "a" :seconds 60 :last { stop; }',
        'if duplicate :uniqueid "x" { stop; }',
        "if size :under 5G { stop; }",
        "if size :over 0010k { stop; }",
        "if allof (true, not false, anyof (true, allof (false))) { stop; }",
        "if true {} elsif false {} elsif true {} else {} if true {}",
        "if " + "not " * 15 + "true { stop; }",
        "if true { " * 15 + "stop; " + "}" * 15,
    ],
)
def test_everything_the_spec_allows(text: str) -> None:
    assert read_script(text) == Script((), replies=False)


@pytest.mark.parametrize(
    "text",
    [
        'require "regex"; if header :regex "subject" "^a.*b$" { stop; }',
        'if header :comparator "i;octet" :regex ["to", "cc"] ["a+", "b+"] { stop; }',
        'if address :domain :Regex "from" "^(a|b)\\\\.example$" { stop; }',
        'if envelope :regex "from" "a+" { stop; }',
        'if body :content "text" :regex "a+" { stop; }',
        'if hasflag :regex "a+" { stop; }',
        'if currentdate :regex "hour" "^0[1-9]" { stop; }',
        'if date :regex "date" "hour" "^0[1-9]" { stop; }',
    ],
)
def test_regular_expressions(text: str) -> None:
    assert read_script(text) == Script((), replies=False)


@pytest.mark.parametrize(
    "test",
    [
        *('header :regex "subject"', 'header :comparator "i;octet" :regex "subject"'),
        *('header :regex :comparator "i;octet" "subject"', 'address :all :regex "from"'),
        *("body :regex", 'body :regex :content "text"', 'date :regex "date" "hour"'),
        *('envelope :regex "from"', "hasflag :regex", 'currentdate :regex "hour"'),
    ],
)
def test_every_regular_expression_is_checked(test: str) -> None:
    for terms in (r'"\\d"', r'["a", "\\d"]'):
        message = refusal(f"keep;\nif false {{ if not {test} {terms} {{ stop; }} }}")
        assert message.startswith(r'Line 2: a regular expression has "\d", which is not allowed.')
        assert message.endswith("Use [0-9].")
    refusal(f'if {test} "{"a?" * 200}" {{ stop; }}')
    read_script(f'if {test.replace(":regex", ":contains")} "\\\\d" {{ stop; }}')


def test_regular_expressions_have_a_limit_together() -> None:
    one = '"' + "1?" * 80 + '"'  # costs about 3,300
    read_script(f'if header :regex "a" [{one}, {one}, {one}] {{ stop; }}')
    read_script(f'if header :regex ["a", "b", "c"] {one} {{ stop; }}')
    for text in (
        f'if header :regex "a" [{one}, {one}, {one}, {one}] {{ stop; }}',
        f'if header :regex ["a", "b", "c", "d"] {one} {{ stop; }}',
        f'if header :regex "a" {one} {{ stop; }}\n' * 4,
    ):
        assert "together" in refusal(text)


def test_regular_expressions_in_the_body_have_a_lower_limit() -> None:
    usual = '"^(invoice|rechnung)[ #:-]*[0-9]{4,10}"'
    read_script(f"if body :regex {usual} {{ stop; }}")
    read_script(f'if body :regex [{usual}, "[a-z0-9._%+-]+@example[.]org"] {{ stop; }}')
    complex_ = "1?" * 50
    read_script(f'if header :regex "a" "{complex_}" {{ stop; }}')
    assert "text of mails" in refusal(f'if body :regex "{complex_}" {{ stop; }}')
    # Together with the other searches
    read_script(f"if body :regex {usual} {{ stop; }}" + body("x" * 200))
    assert "text of mails" in refusal(f"if body :regex {usual} {{ stop; }}" + body("x" * 400))


def body(*terms: str, test: str = "body :contains") -> str:
    return f"if {test} [" + ", ".join(f'"{term}"' for term in terms) + "] { stop; }\n"


@pytest.mark.parametrize(
    "text",
    [
        body("x" * 500),
        body("ä" * 250),
        body(*["x"] * 251),
        body(*["x" * 9] * 51),
        body(*["x" * 9] * 25) + body(*["x" * 9] * 26, test='not body :content "text" :matches'),
        body(*["x"] * 251, test="body"),
        'if body "" { stop; }\n' * 501,
    ],
)
def test_a_search_in_the_body_that_takes_too_long(text: str) -> None:
    """Measured: 1,000 letters or 1,000 words need 7 to 18 s for a mail of 1 MB."""
    message = refusal(text)
    assert "500 bytes" in message and "text of mails" in message


def test_usual_searches() -> None:
    read_script(body("x" * 499))
    read_script(body(*["x" * 9] * 50))
    read_script(body(*["unsubscribe", "Newsletter abbestellen", "Größe"] * 10))
    # Headers are short, so lists of senders may be long.
    senders = ", ".join(f'"somebody-{n}@example.org"' for n in range(1000))
    check(f'if address "from" [{senders}] {{ stop; }}')
    check('if header :matches "subject" "' + "*a" * 100 + '" { stop; }')


def test_the_extensions_are_those_of_the_spec() -> None:
    expected = {
        "fileinto", "copy", "mailbox", "imap4flags", "envelope", "body", "date", "relational",
        "subaddress", "regex", "duplicate", "vacation", "comparator-i;ascii-numeric",
    }  # fmt: skip
    assert expected == ALLOWED_EXTENSIONS


def test_automatic_replies_are_recognised() -> None:
    reply = (
        'vacation :days 7 :subject "Away" :addresses ["a@x.example"] :handle "h" text:\nBye\n.\n;'
    )
    assert read_script(reply).replies
    assert read_script('if true { VACATION :days 1 "x"; }').replies
    assert not read_script('fileinto "vacation"; # vacation').replies


@pytest.mark.parametrize(
    "text",
    [
        'keep;\nvacation "x";',
        'keep;\nvacation\n"x";',
        'keep;\nvacation :subject "days" :handle ":days 7" "x";',
        "keep;\nvacation;",
    ],
)
def test_replies_need_an_interval(text: str) -> None:
    # Without one, mailcow would answer the same sender every minute.
    message = refusal(text)
    assert message.startswith("Line 2: ")
    assert 'add ":days 7" to "vacation"' in message


def test_limits() -> None:
    assert read_script("#" + "x" * (MAX_SCRIPT - 1)) == Script((), replies=False)
    refusal("#" + "ä" * (MAX_SCRIPT // 2))  # bytes count, not characters
    assert read_script("keep;" * 2500) == Script((), replies=False)
    refusal("keep;" * 2501)
    refusal("if true { " * 16 + "stop; " + "}" * 16)
    refusal("if " + "not " * 16 + "true { stop; }")
    refusal("if true { " * 10 + "if " + "not " * 6 + "true { stop; }" + "}" * 10)


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("discard;", 1),
        ("keep;\r\nkeep;\r\ndiscard;", 3),
        ("/* a\n\n*/ # b\ndiscard;", 4),
        ('fileinto "a\nb"; discard;', 2),
        ("fileinto text:\na\n.\n; discard;", 4),
        ('fileinto\n:create\n"a";', 2),
        ("keep;\n\n\x00", 3),
        ('keep;\nfileinto "a\n\n', 2),
        ("keep\n\n", 3),
    ],
)
def test_the_line_is_named(text: str, line: int) -> None:
    assert refusal(text).startswith(f"Line {line}: ")


@pytest.mark.parametrize(
    "text",
    [
        f"{SECRET};",
        f"if {SECRET} {{ keep; }}",
        f"if true {SECRET};",
        f"keep :{SECRET};",
        f"keep {SECRET};",
        f'keep "{SECRET}";',
        f'require "{SECRET}";',
        f'addflag "\\\\{SECRET}";',
        f'if header :comparator "{SECRET}" "a" "b" {{ keep; }}',
        f'if header :value "{SECRET}" "a" "b" {{ keep; }}',
        f'redirect "{SECRET}";',
        f"/* {SECRET}",
        f'"{SECRET}',
        f"fileinto text:{SECRET}",
        f"\x00{SECRET}",
        f"\ud800{SECRET}",
        SECRET * MAX_SCRIPT,
    ],
)
def test_nothing_from_the_script_gets_into_the_error(text: str) -> None:
    with pytest.raises(ScriptRefused) as caught:
        read_script(text)
    error = caught.value
    assert SECRET not in f"{error} {error!r} {error.user_message} {error.args}"
    assert error.__context__ is None
    assert error.__cause__ is None


def test_the_result_does_not_show_folders() -> None:
    assert SECRET not in repr(read_script(f'fileinto "{SECRET}";'))


def test_unknown_words_are_called_unknown() -> None:
    assert "unknown command" in refusal(f"{SECRET};")
    assert issubclass(ScriptRefused, InvalidInput)


def test_discard_suggests_the_trash() -> None:
    assert 'fileinto "Trash"' in refusal("discard;")
    assert "Trash" not in refusal('redirect "a@x.example";')


def test_only_known_folders() -> None:
    script = 'keep;\nfileinto "Größe/2026";\nif true { fileinto "inBOX"; }'
    check_script(script, ["Größe/2026"], may_send=False)
    with pytest.raises(ScriptRefused, match=r"^Line 2: ") as caught:
        check_script(script, {"Trash"}, may_send=True)
    assert "2026" not in caught.value.user_message
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    "folder",
    [
        "",
        "trash",
        "Trash ",
        "Trash/",
        "/Trash",
        "INBOX/",
        "INBOX ",
        "ınbox",  # its upper case is INBOX  # noqa: RUF001
        "Gro\u0308\u00dfe",  # the same letters, composed differently
        "&AOQ-",  # "ä" as IMAP writes it
        "ä/../Trash",
    ],
)
def test_similar_folders_are_unknown(folder: str) -> None:
    with pytest.raises(ScriptRefused):
        check_script(f'fileinto "{folder}";', ["Trash", "Gr\u00f6\u00dfe", "ä"], may_send=True)


def test_a_text_block_never_names_a_folder() -> None:
    with pytest.raises(ScriptRefused):  # its last line ends, too
        check_script("fileinto text:\nTrash\n.\n;", ["Trash"], may_send=True)


def test_replies_need_send() -> None:
    script = 'keep;\nvacation :days 1 "x";'
    check_script(script, (), may_send=True)
    with pytest.raises(ScriptRefused, match=r"^Line 2: .*vacation.*Send"):
        check_script(script, (), may_send=False)


def test_the_first_reply_is_named() -> None:
    script = 'keep;\nif true { vacation :days 1 "x"; }\nvacation :days 1 "y";'
    with pytest.raises(ScriptRefused, match=r"^Line 2: "):
        check_script(script, (), may_send=False)


def test_check_script_applies_the_rules_too() -> None:
    with pytest.raises(ScriptRefused, match="redirect"):
        check_script('redirect "a@x.example";', (), may_send=True)


def test_random_scripts_never_break_the_parser() -> None:
    tokens = [
        *("require", "if", "elsif", "else", "keep", "stop", "fileinto", "addflag", "vacation"),
        *("redirect", "discard", "reject", "text:", "TEXT: \n", "\n.\n", "..", "."),
        *("not", "anyof", "allof", "true", "false", "size", "header", "address", "exists"),
        *(":over", ":contains", ":copy", ":flags", ":create", ":days", ":", ":is", ":value"),
        *('"', '"a"', '"fileinto"', '"\\\\Deleted"', '"gt"', "\\", "'", '["a", "b"]', "ä", "е"),
        *("{", "}", "(", ")", "[", "]", ";", ",", "1M", "0", "9" * 30, "1x"),
        *("/*", "*/", "/", "*", "#", "\n", "\r\n", "\r", " ", "\t", "\0", "\ufeff", "\ud800"),
        *("keep;", "if true {", 'fileinto "a";', "stop; }", 'if header "a" "b" {', "/* x */"),
    ]
    chooser = random.Random(20261225)
    accepted = 0
    started = time.monotonic()
    for _ in range(20_000):
        separator = chooser.choice(("", " "))
        # Short ones, too, so that some are correct.
        text = separator.join(chooser.choices(tokens, k=chooser.randint(1, 30)))
        try:
            result = read_script(text)
        except ScriptRefused:
            continue
        assert isinstance(result, Script)
        accepted += 1
    assert time.monotonic() - started < 10
    assert accepted > 100


# --- what a client is told


def test_available_is_what_the_rules_allow() -> None:
    found = available(ALLOWED_EXTENSIONS | {"variables", "enotify"}, may_send=True)
    assert set(found.extensions) == ALLOWED_EXTENSIONS
    read_script('require "fileinto"; if true { stop; } elsif false { keep; } else { keep; }')
    assert {"require", "if", "elsif", "else", "stop", "keep", "vacation"} <= set(found.commands)
    assert {"not", "allof", "anyof", "true", "size", "duplicate"} <= set(found.tests)
    named = {*found.extensions, *found.commands, *found.tests}
    assert not named & set(found.refused)
    assert {"redirect", "discard", "include", "variables", ":create"} <= set(found.refused)


@pytest.mark.parametrize(
    ("extension", "missing"),
    [
        ("fileinto", {"fileinto"}),
        ("imap4flags", {"setflag", "addflag", "removeflag", "hasflag"}),
        ("vacation", {"vacation"}),
        ("envelope", {"envelope"}),
        ("body", {"body"}),
        ("date", {"date", "currentdate"}),
        ("duplicate", {"duplicate"}),
        ("copy", set()),
    ],
)
def test_words_of_an_extension_that_the_server_lacks(extension: str, missing: set[str]) -> None:
    everything = available(ALLOWED_EXTENSIONS, may_send=True)
    found = available(ALLOWED_EXTENSIONS - {extension}, may_send=True)
    words = {*everything.commands, *everything.tests} - {*found.commands, *found.tests}
    assert words == missing and extension not in found.extensions
    assert found.refused == everything.refused


def test_replies_are_available_only_with_send() -> None:
    found = available(ALLOWED_EXTENSIONS, may_send=False)
    assert "vacation" not in (*found.extensions, *found.commands) and "vacation" in found.refused


# --- what may be compared with headers


def strings(*texts: str) -> str:
    escaped = (text.replace("\\", "\\\\").replace('"', '\\"') for text in texts)
    return "[" + ", ".join(f'"{text}"' for text in escaped) + "]"


def headers(names: int, *terms: str, test: str = "header :contains") -> str:
    return f"if {test} {strings(*['To'] * names)} {strings(*terms)} {{ stop; }}\n"


def units_of(count: int) -> str:
    """Tests that count this much together."""
    tests, rest = divmod(count, 3000)
    terms, names = divmod(rest, 100)
    text = headers(100, *["x"] * 30, test="header :is") * tests
    if terms:
        text += headers(100, *["x"] * terms, test="header :is")
    return text + (headers(names, "x", test="header :is") if names else "")


def check(text: str) -> None:
    check_script(text, (), may_send=False)


def too_much(text: str) -> str:
    with pytest.raises(ScriptRefused) as caught:
        check(text)
    assert caught.value.__context__ is None
    return caught.value.user_message


@pytest.mark.parametrize(
    ("match", "term", "units"),
    [
        (":contains", "", 2),
        (":contains", "b", 3),
        (":contains", "invoice", 4),  # begins and ends with i
        (":contains", "aaaa", 6),
        (":contains", "aAaA", 6),
        (":contains", "abab", 4),
        (":contains", "aabaab", 5),
        (":contains", "a" * 50 + "b", 52),
        (":contains", "a*?a", 4),  # no wildcards here
        (":contains", "\u00fc", 9),
        (":contains", "\u20ac\u20ac", 12),
        (":contains", "a\r\na", 4),
        (":is", "aaaa", 1),
        (":is", "\u00fc", 3),
        ("", "aaaa", 1),
        (':value "gt" :comparator "i;ascii-numeric"', "10", 1),
        (':count "gt" :comparator "i;ascii-numeric"', "10", 1),
        (":regex", "aaaa", 1),
        (":matches", "", 1),
        (":matches", "aaaa", 1),
        (":matches", "a?a", 1),
        (":matches", "*", 1),
        (":matches", "**", 1),
        (":matches", "*@x", 1),
        (":matches", "aaaa*", 1),
        (":matches", "*x*", 3),
        (":matches", "*aaaa*", 6),
        (":matches", "*x*aa*", 6),
        (":matches", "*a?b*", 25),
        (":matches", "*a?b*x*", 27),
        (":matches", "*\u00fc*", 9),
        (":matches", "*a?\u00fc*", 3 * 31),
        # Written with \ before them, they are no wildcards.
        (":matches", "\\*aaaa\\*", 1),
        (":matches", "*a\\?a*", 4),
        (":matches", "*a\\*a*", 4),
        (":matches", "*\\a\\a*", 4),
        (":matches", "*\\?a?*", 25),
        (":matches", "*\\\\*", 3),  # one \ between two *
        (":matches", "*a\\\\", 1),  # looks for one \ at the end
        (":matches", "*a?b", 25),
        (":matches", "*?", 13),
        (":matches", "*x*a?b", 27),
        (":matches", "x?y*a?b", 25),
        (":matches", "*a?\u00fc", 3 * 31),
        (":matches", "*a\\?b", 1),
        (":matches", "*a?b*aaaa", 25),
        (":matches", "a?a?b*", 1),
        (":matches", "???", 1),
        (":matches", "a?a?b", 1),
    ],
)
def test_what_a_term_counts(match: str, term: str, units: int) -> None:
    text = headers(1, term, test=f"header {match}")
    check(text + units_of(12_000 - units))
    assert "compares too much" in too_much(text + units_of(12_001 - units))


@pytest.mark.parametrize(
    "test",
    [
        'header :matches "a"',
        'address :matches "a"',
        'envelope :matches "from"',
        'date :matches "date" "hour"',
        'currentdate :matches "hour"',
        "body :matches",
        "hasflag :matches",
    ],
)
def test_a_backslash_with_nothing_after_it(test: str) -> None:
    def script(term: str) -> str:
        return f"keep;\nif {test} {strings('x', term)} {{ stop; }}"

    for term in ("\\", "x\\", "*x\\", "\\\\\\"):
        message = too_much(script(term))
        assert message.startswith("Line 2: ") and "ends with a backslash" in message
        read_script(script(term))  # a stored one must remain replaceable
    for term in ("\\\\", "x\\\\", "\\*", "\\x", "\\\\\\\\"):
        check(script(term))


def test_a_backslash_at_the_end_of_other_terms() -> None:
    for match in (":is", ":contains", ""):
        check(f'if header {match} "a" {strings("x" + chr(92))} {{ stop; }}')


def test_the_spelling_in_the_script_does_not_count() -> None:
    block = 'if header :contains "To" text:\naaaa\n.\n{ stop; }\n'  # aaaa and a line end: 6
    escaped = 'if header :contains "To" "\\a\\a\\a\\a" { stop; }\n'
    for test in (block, escaped):
        check(test + units_of(11_994))
        too_much(test + units_of(11_995))


@pytest.mark.parametrize("test", ["header", "address", "envelope", "address :domain"])
def test_a_limit_for_headers(test: str) -> None:
    contains = f"{test} :contains"
    half = headers(100, *["x"] * 20, test=contains)
    check(half + half)
    message = too_much("keep;\n" + half + headers(100, *["x"] * 19, "xx", test=contains))
    assert message.startswith(
        "Line 3: the filter compares too much in the headers and flags of each mail."
    )
    assert '":is"' in message


def test_all_tests_count_together() -> None:
    half = headers(50, *["x"] * 40)
    one = headers(1, "x", test="address :is")
    check(half * 2)
    for text in (
        half + half + one,
        half + "els" + half + "els" + one,
        half + half.replace("header", "not envelope") + one,
        half + half.replace("header", "anyof (true, header").replace(" {", ") {") + one,
        "if true { " + half + "}" + half + one,
    ):
        assert "compares too much" in too_much(text)


@pytest.mark.parametrize("test", ["header", "address", "envelope"])
def test_number_of_terms_in_one_test(test: str) -> None:
    for names, terms in ((3, 1000), (100, 30)):
        text = headers(names, *["x"] * terms, test=test)
        check(text * 2)
        text = headers(names, *["x"] * (terms + 1), test=test)
        assert too_much(text) == (
            "Line 1: a test may have at most 3,000 terms, each counted once for every header in "
            "which it is looked for. Divide them among several tests."
        )
        read_script(text)


def test_number_of_header_names() -> None:
    for test in ("header :is", "address :contains", "envelope :is"):
        check(headers(100, "x", test=test))
        assert too_much(headers(101, "x", test=test)) == (
            "Line 1: a test may name at most 100 headers."
        )
    check(f"if exists {strings(*['a'] * 100)} {{ stop; }}")
    exists = f"if exists {strings(*['a'] * 101)} {{ stop; }}"
    assert too_much(exists) == "Line 1: a test may name at most 100 headers."
    read_script(exists)


def test_usual_filters_are_far_below_the_limit_for_headers() -> None:
    chooser = random.Random(20261227)
    letters = "abcdefghijklmnopqrstuvwxyz"
    senders = [
        f"{''.join(chooser.choices(letters, k=12))}@{''.join(chooser.choices(letters, k=8))}.com"
        for _ in range(1000)
    ]
    names = strings("From", "Sender", "Reply-To")
    check(f"if address :contains {names} {strings(*senders)} {{ stop; }}")
    check(f"if address :is {names} {strings(*senders)} {{ stop; }}")


@pytest.mark.parametrize(
    ("test", "each"),
    [
        ('hasflag ["a", "b c", " d "]', 4),  # Dovecot reads "b c" as two flags
        ('hasflag :is "a b"', 2),
        ('hasflag :contains ["Work", "a b"]', 9),
        ('hasflag :contains " "', 0),
        ('hasflag :matches ["a b", "*x y*"]', 4),  # but not here
        ('hasflag :count "ge" :comparator "i;ascii-numeric" "1"', 1),
        ('hasflag :regex "a+ b"', 1),
    ],
)
def test_what_flags_count(test: str, each: int) -> None:
    text = f"if {test} {{ stop; }}\n"
    check(text + units_of(12_000 - each))
    assert "compares too much" in too_much(text + units_of(12_001 - each))


def test_usual_tests_of_flags() -> None:
    check('if hasflag ["\\\\Seen", "\\\\Flagged", "Work"] { stop; }')
    check('if hasflag :contains ["$label1", "Invoice", "Work"] { stop; }' * 50)
    terms = [f"*{letter * 30}?x*" for letter in "abcdefghijklmnopqrstuvwxyz"] * 3
    assert "compares too much" in too_much(f"if hasflag :matches {strings(*terms)} {{ stop; }}")


def flags(first: int, last: int) -> list[str]:
    return [f"Label{number}" for number in range(first, last + 1)]


def test_number_of_different_flags() -> None:
    spread = (
        f'setflag "{" ".join(flags(1, 30))}";\n'
        f"addflag {strings(*flags(31, 60))};\n"
        f"removeflag {strings(*flags(61, 70))};\n"
        f"keep :flags {strings(*flags(71, 80))};\n"
        f"if hasflag {strings(*flags(81, 90))} {{ stop; }}\n"
        f'if hasflag :contains "{" ".join(flags(91, 99))}" {{ stop; }}\n'
    )
    again = f'addflag "{" ".join(flags(1, 100)).upper()}";\n'
    check(spread + 'fileinto :flags "Label100" "INBOX";\n' + again)
    for text in (
        spread + 'addflag "Label100 Label101";',
        spread + again + 'keep :flags "\\\\Seen";',
        spread + again + 'if hasflag "Label101" { stop; }',
    ):
        assert too_much(text).endswith(": a filter may have at most 100 different flags.")
        read_script(text)  # a stored one must remain replaceable


@pytest.mark.parametrize(
    "command",
    [
        "setflag {};",
        "addflag {};",
        "removeflag {};",
        "keep :flags {};",
        'fileinto :flags {} "INBOX";',
        "if hasflag {} {{ stop; }}",
        "if hasflag :contains {} {{ stop; }}",
    ],
)
def test_number_and_length_of_flags_in_one_command(command: str) -> None:
    for given in (["a"] * 100, [" ".join(["a"] * 100)], ["a b", " "] * 50, ["a" * 100]):
        check(OK + command.format(strings(*given)) * 3)
    for given in (["a"] * 101, [" ".join(["a"] * 101)], ["a b"] * 50 + ["a"], flags(1, 101)):
        text = OK + command.format(strings(*given))
        assert too_much(text) == (
            "Line 2: one command or test may have at most 100 flags, repeated ones included."
        )
        read_script(text)
    text = OK + command.format(strings("a", "b " + "a" * 101))
    assert too_much(text) == "Line 2: a flag may have at most 100 characters."
    read_script(text)


def test_number_of_headers_of_a_script() -> None:
    nearly = "".join(
        f"if {test} {{ stop; }}\n"
        for test in (
            f'header {strings(*["a"] * 100)} "x"',
            f'address {strings(*["a"] * 100)} "x"',
            *[f"exists {strings(*['a'] * 100)}"] * 3,
            f"exists {strings(*['a'] * 96)}",
            'date "date" "hour" "12"',
            'duplicate :header "a"',
            "duplicate",
        )
    )
    # These read no header.
    others = (
        'if anyof (envelope ["from", "to"] "x", currentdate "hour" "12", size :over 1K, '
        'duplicate :uniqueid "x", hasflag "x", body "x") { stop; }\n'
    )
    check(nearly + 'if header "a" "x" { stop; }\n' + others)
    for test in ('header ["a", "b"] "x"', 'address ["a", "b"] "x"', 'exists ["a", "b"]'):
        text = nearly + f"if {test} {{ stop; }}"
        assert too_much(text) == (
            "Line 10: a filter may name at most 600 headers, repeated ones included."
        )
        read_script(text)
    for test in ('date "date" "hour" "12"', 'duplicate :header "a"', "duplicate"):
        text = nearly + f"if {test} {{ stop; }}\n"
        check(text)
        assert "at most 600 headers" in too_much(text + f"if {test} {{ stop; }}\n")


def test_number_of_different_headers() -> None:
    def named(*names: str) -> str:
        return f"if exists {strings(*names)} {{ stop; }}\n"

    names = [f"X-Header-{number}" for number in range(46)]
    nearly = (
        named(*names)
        + 'if header "Subject" "x" { stop; }\nif address "From" "x" { stop; }\n'
        + 'if date "Received" "hour" "12" { stop; }\nif duplicate { stop; }\n'
    )
    check(nearly + named(*(name.upper() for name in names), "SUBJECT", "Message-ID"))
    check(nearly + 'if envelope ["from", "to"] "x" { stop; }')
    for test in (
        'header "To" "x"',
        'address "To" "x"',
        'exists "To"',
        'date "Date" "hour" "12"',
        'duplicate :header "To"',
    ):
        text = nearly + f"if {test} {{ stop; }}"
        assert too_much(text) == "Line 6: a filter may name at most 50 different headers."
        read_script(text)


def test_two_hundred_rules_with_three_headers() -> None:
    rule = 'if header :contains ["From", "Sender", "Reply-To"] "word" { stop; }\n'
    check(rule * 200)
    assert "at most 600 headers" in too_much(rule * 201)


def test_the_same_flags_in_many_rules() -> None:
    rule = 'if header :contains "Subject" "word" { addflag ["\\\\Seen", "Work"]; }\n'
    check(OK + rule * 150)
    # A term of :matches is no flag.
    check(f"if hasflag :matches {strings(*flags(1, 150))} {{ stop; }}")


def test_other_tests_do_not_count_for_headers() -> None:
    nearly = headers(100, *["x"] * 20) * 2
    check(nearly + body("x" * 400) + 'if exists "a" { stop; }')
    assert "text of mails" in too_much(body("x" * 500))
    assert "regular expressions" in too_much(headers(4, "1?" * 80, test="header :regex"))


@pytest.mark.parametrize(
    "terms",
    [
        ["a" * 60_000],
        ["ab" * 30_000],
        ["*" + "a?" * 29_000 + "*"],
        ["*" + "a?" * 29_000 + "b"],
        ["\\\\" * 15_000],
        ["*" * 60_000],
        ["\\*" * 15_000],
        ["*a" * 30_000],
        ["a"] * 2400,
        ["\u00fc" * 30_000],
    ],
)
def test_counting_is_quick(terms: list[str]) -> None:
    for match in (":contains", ":matches"):
        started = time.process_time()
        with suppress(ScriptRefused):
            check(headers(1, *terms, test=f"header {match}"))
        assert time.process_time() - started < 0.5


def test_a_stored_script_above_the_limit_can_be_read() -> None:
    """Otherwise it could not be replaced, renamed or deleted."""
    text = headers(101, *["x"] * 100)
    too_much(text)
    assert read_script(text) == Script((), replies=False)


# --- forwarding and deleting, with the rights for them

REDIR = 'require ["copy"];\nif header :contains "subject" "x" { redirect :copy "a@b.example"; }\n'
REDIR_NOCOPY = 'if header :contains "subject" "x" { redirect "a@b.example"; }\n'
LISTED = ("a@b.example",)
NOT_LISTED = "this filter forwards to an address that was not allowed for this connection."


def test_redirect_refused_with_no_target_list() -> None:
    with pytest.raises(ScriptRefused, match='"redirect" is not allowed'):
        check_script(REDIR, frozenset(), may_send=True)


def test_redirect_allowed_only_to_a_listed_target() -> None:
    check_script(REDIR, frozenset(), may_send=True, forward_to=LISTED)
    with pytest.raises(ScriptRefused) as caught:
        check_script(
            'if true { redirect "evil@attacker.example"; }\n',
            frozenset(),
            may_send=True,
            forward_to=LISTED,
        )
    assert caught.value.user_message == f"Line 1: {NOT_LISTED}"


@pytest.mark.parametrize("address", ["A@B.Example", "a@b.example"])
def test_the_case_of_a_forwarding_address_does_not_count(address: str) -> None:
    check_script(f'redirect "{address}";', (), may_send=True, forward_to=LISTED)


@pytest.mark.parametrize(
    "address",
    ["\u212a@b.example", "a@b.example ", "A <a@b.example>", "a@b.example\nx@evil.example"],
)
def test_a_forwarding_address_that_only_looks_listed(address: str) -> None:
    with pytest.raises(ScriptRefused, match="not allowed for this connection"):
        check_script(
            f'redirect "{address}";', (), may_send=True, forward_to=("k@b.example", *LISTED)
        )


def test_redirect_from_a_variable_is_refused_even_when_listed() -> None:
    bad = 'require ["variables"];\nset "x" "a@b.example";\nif true { redirect "${x}"; }\n'
    with pytest.raises(ScriptRefused):
        check_script(bad, frozenset(), may_send=True, forward_to=LISTED)
    with pytest.raises(ScriptRefused, match="must be written out, not built from a variable"):
        check_script('redirect "${x}";', (), may_send=True, forward_to=("${x}",))


@pytest.mark.parametrize(
    "extension",
    ["variables", "encoded-character", "include", "vnd.dovecot.pipe", "vnd.dovecot.execute",
     "editheader", "enotify"],
)  # fmt: skip
def test_the_rights_allow_no_other_extension(extension: str) -> None:
    with pytest.raises(ScriptRefused, match="is not allowed"):
        check_script(
            f'require "{extension}";', (), may_send=True, allow_delete=True, forward_to=LISTED
        )


@pytest.mark.parametrize("word", ["pipe", "execute", "addheader", "deleteheader", "notify"])
def test_the_rights_allow_no_other_command(word: str) -> None:
    with pytest.raises(ScriptRefused, match=f'"{word}" is not allowed'):
        check_script(f'{word} "x";', (), may_send=True, allow_delete=True, forward_to=LISTED)


def forwardings(count: int) -> tuple[str, tuple[str, ...]]:
    addresses = tuple(f"a{i}@b.example" for i in range(count))
    script = "".join(
        f'if header :contains "subject" "{i}" {{ redirect "{address}"; }}\n'
        for i, address in enumerate(addresses)
    )
    return script, addresses


def test_at_most_ten_forwardings() -> None:
    script, addresses = forwardings(10)
    check_script(script, (), may_send=True, forward_to=addresses)
    script, addresses = forwardings(11)
    with pytest.raises(ScriptRefused, match=r"^Line 11: at most 10 forwardings"):
        check_script(script, (), may_send=True, forward_to=addresses)


@pytest.mark.parametrize(
    "script",
    [
        "if true { discard; }",
        'require "reject"; reject "no";',
        'require "ereject"; ereject "no";',
    ],
)
def test_discard_and_reject_need_delete_right(script: str) -> None:
    with pytest.raises(ScriptRefused):
        check_script(script, (), may_send=True)
    with pytest.raises(ScriptRefused):
        check_script(script, (), may_send=True, forward_to=LISTED)
    check_script(script, (), may_send=True, allow_delete=True)


def test_the_delete_right_is_named_when_another_right_is_there() -> None:
    with pytest.raises(ScriptRefused, match="may delete or reject mail"):
        check_script("discard;", (), may_send=True, forward_to=LISTED)


def test_the_delete_right_allows_no_forwarding() -> None:
    with pytest.raises(ScriptRefused, match='"redirect" is not allowed'):
        check_script(REDIR, (), may_send=True, allow_delete=True)


def test_forwards_report_whether_a_copy_stays() -> None:
    assert read_forwards(REDIR) == [("a@b.example", True)]  # :copy
    assert read_forwards(REDIR_NOCOPY) == [("a@b.example", False)]


@pytest.mark.parametrize(
    ("script", "stays"),
    [
        ('redirect "a@b.example"; keep;', True),
        ('fileinto "x"; redirect "a@b.example";', True),
        ('redirect "a@b.example"; stop; keep;', False),
        ('redirect "a@b.example"; if true { keep; }', False),
        ('keep; if true { redirect "a@b.example"; }', False),
        ('if true { redirect "a@b.example"; } else { keep; }', False),
        ('redirect :copy "a@b.example"; discard;', False),
        ('redirect :copy "a@b.example"; stop; discard;', True),
        ('redirect "a@b.example"; discard; keep;', True),
    ],
)
def test_where_a_copy_stays(script: str, stays: bool) -> None:
    assert read_forwards(script) == [("a@b.example", stays)]


def test_forwards_are_read_in_order_and_only_from_texts_written_out() -> None:
    script = 'if true { redirect "a@b.example"; } redirect :copy "c@d.example";'
    assert read_forwards(script) == [("a@b.example", False), ("c@d.example", True)]
    with pytest.raises(ScriptRefused, match="variable"):
        read_forwards('redirect "${x}";')


# As SOGo writes it: every filter that sorts mail uses "fileinto :create".
SOGO_SORTS_AND_FORWARDS = (
    'require ["mailbox","fileinto"];\r\n'
    'if anyof (header :contains "subject" "x") {\r\n'
    '    fileinto :create "Work";\r\n    stop;\r\n}\r\n'
    'redirect "a@b.example";\r\nkeep;\r\n'
)


def test_forwards_of_a_script_from_sogo_are_read() -> None:
    assert read_forwards(SOGO_SORTS_AND_FORWARDS) == [("a@b.example", True)]
    # Only reading is lenient: without the script among the known rules, it is still refused.
    with pytest.raises(ScriptRefused, match=":create"):
        check_script(SOGO_SORTS_AND_FORWARDS, {"Work"}, may_send=False)


def test_what_is_available_with_the_rights() -> None:
    offered = ALLOWED_EXTENSIONS | {"reject", "ereject"}
    nothing = available(offered, may_send=True)
    assert {"redirect", "discard", "reject", "ereject"} <= set(nothing.refused)
    assert not {"redirect", "discard", "reject", "ereject"} & set(nothing.commands)

    forward = available(offered, may_send=True, can_forward=True)
    assert "redirect" in forward.commands and "redirect" not in forward.refused
    assert {"discard", "reject", "ereject"} <= set(forward.refused)

    delete = available(offered, may_send=True, allow_delete=True)
    assert {"discard", "reject", "ereject"} <= set(delete.commands)
    assert {"reject", "ereject"} <= set(delete.extensions)
    assert not {"discard", "reject", "ereject"} & set(delete.refused)
    assert "redirect" in delete.refused

    lacking = available(ALLOWED_EXTENSIONS, may_send=True, allow_delete=True)
    assert "discard" in lacking.commands and "reject" not in lacking.commands


# --- Rules, to compare a script with what the user wrote ---


def test_rules_ignore_spaces_and_comments():
    a = 'if header :contains "s" "x" {\n  fileinto "A";\n}\n'
    b = '# c\nif header :contains "s"   "x" { fileinto "A"; }  # tail\n'
    assert rules(a) == rules(b)


def test_a_changed_address_is_a_different_rule():
    a = 'if true { redirect "a@b.example"; }\n'
    b = 'if true { redirect "c@d.example"; }\n'
    assert rules(a) != rules(b)


def test_reordered_commands_differ():
    a = 'if true { fileinto "A"; keep; }\n'
    b = 'if true { keep; fileinto "A"; }\n'
    assert rules(a) != rules(b)


def test_a_run_of_top_level_commands_is_one_rule():
    assert len(rules("keep;\nstop;\n")) == 1
    assert len(rules("if true { keep; }\nif false { stop; }\n")) == 2


def test_an_if_with_its_elsif_and_else_is_one_rule():
    script = (
        'require "fileinto";\nkeep;\n'
        'if true { if false { stop; } } elsif false { } else { fileinto "A"; }\n'
        "stop;\nkeep;\n"
    )
    assert [len(rule.key) > 0 for rule in rules(script)] == [True, True, True]
    assert rules(script)[2] == rules("stop; keep;")[0]


@pytest.mark.parametrize(
    "a, b",
    [
        ('redirect "a@b.example";', 'redirect "a@B.example";'),
        ('if true { redirect "a@b.example"; keep; }', 'if true { redirect "a@b.example"; }'),
        ('if true { redirect "a@b.example"; }', 'if false { redirect "a@b.example"; }'),
        ('redirect "a@b.example";', 'redirect :copy "a@b.example";'),
        ("fileinto keep;", 'fileinto "keep";'),
        ("if size :over 1 { keep; }", 'if size :over "1" { keep; }'),
        ("if size :over 1 { keep; }", "if size :over 2 { keep; }"),
        ('fileinto "a b";', 'fileinto "a  b";'),
        ('fileinto "a # b";', 'fileinto "a";'),
        ('if header ["a", "b"] "x" { keep; }', 'if header ["a,b"] "x" { keep; }'),
    ],
)
def test_rules_with_another_meaning_differ(a, b):
    assert rules(a) != rules(b)


def test_equal_rules_hash_alike_and_the_right_one_is_found():
    known = set(rules('if true { redirect "a@b.example"; }\nif false { discard; }'))
    assert rules('if true{redirect "a@b.example";}')[0] in known
    assert rules('if true { redirect "c@d.example"; }')[0] not in known


def test_a_rule_names_its_refused_words():
    script = (
        'if true { redirect "discard"; fileinto :create "A"; }\n'
        "if false { keep; }\n"
        'pipe "x"; discard;\n'
    )
    assert [rule.forbidden for rule in rules(script)] == [
        {"redirect", ":create"},
        set(),
        {"pipe", "discard"},
    ]


@pytest.mark.parametrize("extension", ["variables", "encoded-character"])
def test_an_extension_that_changes_what_a_text_means_makes_another_rule(extension):
    script = 'if true { redirect "${x}@b.example"; }'
    (with_it,) = rules(f'require ["{extension}"];\n{script}')
    assert with_it != rules(script)[0]
    assert extension in with_it.forbidden


@pytest.mark.parametrize(
    "script",
    [
        "keep",
        "if true { keep }",
        "if true { keep;",
        "keep; }",
        "if true;",
        "else { keep; }",
        "if true { } else { } else { }",
        "if anyof (true { keep; }",
        'fileinto ["a";',
        "; keep;",
        'require "fileinto"',
        'fileinto "open;',
    ],
)
def test_rules_of_a_broken_script_are_refused(script):
    with pytest.raises(ScriptRefused):
        rules(script)


def test_rules_stay_the_same_with_other_spaces_and_comments():
    words = [
        "require", "[", '"fileinto"', ",", '"imap4flags"', "]", ";",
        "if", "allof", "(", "header", ":contains", '"Subject"', '"a # /* b"', ",",
        "size", ":over", "1M", ")", "{", "fileinto", '"A"', ";", "}",
        "elsif", "true", "{", "redirect", '"a@b.example"', ";", "}",
        "keep", ";", "stop", ";",
    ]  # fmt: skip
    expected = rules(" ".join(words))
    spaces = [" ", "  ", "\t", "\n", "\r\n", "# x\n", '/* y; } " */', " /*\n*/ "]
    shuffle = random.Random(20261229)
    for _ in range(200):
        script = "".join(
            word + "".join(shuffle.choices(spaces, k=shuffle.randint(1, 3))) for word in words
        )
        assert rules(script) == expected, script


# --- The identical-rule exception (known_rules) ---


def test_word_case_and_size_units_make_equal_rules():
    assert rules("IF SIZE :OVER 1K { KEEP; }\n") == rules("if size :over 1024 { keep; }\n")


def test_two_spellings_of_a_decoded_string_make_equal_rules():
    # A backslash before an ordinary letter is dropped, so "a\\bc" decodes to "abc".
    assert rules('if header :is "subject" "abc" { keep; }\n') == rules(
        'if header :is "subject" "a\\bc" { keep; }\n'
    )


def test_a_redirect_to_another_address_makes_a_different_rule():
    a = 'if true { redirect "a@b.example"; }\n'
    b = 'if true { redirect "a@b.evil"; }\n'
    assert rules(a)[0] != rules(b)[0]


def test_identical_redirect_is_accepted_from_known_rules():
    sogo = 'if header :contains "subject" "x" { redirect "a@b.example"; }\n'
    known = rules(sogo)
    check_script(sogo, frozenset(), may_send=True, known_rules=known)  # no raise, no forward right


def test_a_one_character_change_breaks_the_exception():
    known = rules('if header :contains "subject" "x" { redirect "a@b.example"; }\n')
    changed = 'if header :contains "subject" "x" { redirect "a@b.EXAMPLE"; }\n'
    with pytest.raises(ScriptRefused):
        check_script(changed, frozenset(), may_send=True, known_rules=known)


def test_variables_rule_is_refused_even_if_identical():
    src = 'require ["variables"];\nif true { redirect "${x}"; }\n'
    with pytest.raises(ScriptRefused):
        check_script(src, frozenset(), may_send=True, known_rules=rules(src))


def test_fileinto_create_is_accepted_from_known_rules():
    src = 'require ["fileinto", "mailbox"];\nif true { fileinto :create "Archive"; }\n'
    with pytest.raises(ScriptRefused, match='":create" is not allowed'):
        check_script(src, frozenset({"Archive"}), may_send=True)
    check_script(src, frozenset({"Archive"}), may_send=True, known_rules=rules(src))


def test_missing_folder_fileinto_is_accepted_from_known_rules():
    src = 'require ["fileinto"];\nif true { fileinto "Archive"; }\n'
    with pytest.raises(ScriptRefused, match="does not exist"):
        check_script(src, frozenset(), may_send=True)
    check_script(src, frozenset(), may_send=True, known_rules=rules(src))


@pytest.mark.parametrize("command", ["discard", 'reject "no"', 'ereject "no"'])
def test_a_deleting_command_is_accepted_from_known_rules(command: str):
    src = f'if header :contains "subject" "x" {{ {command}; }}\n'
    with pytest.raises(ScriptRefused):
        check_script(src, frozenset(), may_send=True)
    check_script(src, frozenset(), may_send=True, known_rules=rules(src))


def test_vacation_without_send_is_accepted_from_known_rules():
    src = 'require ["vacation"];\nif true { vacation :days 7 "away"; }\n'
    with pytest.raises(ScriptRefused, match="Send"):
        check_script(src, frozenset(), may_send=False)
    check_script(src, frozenset(), may_send=False, known_rules=rules(src))


def test_a_header_term_limit_is_waived_for_a_known_rule():
    one = f"header :is {strings(*['To'] * 100)} {strings(*['x'] * 30)}"  # 3000 units
    big = f"if anyof ({', '.join([one] * 5)}) {{ stop; }}\n"  # 15000 > 12000
    with pytest.raises(ScriptRefused, match="compares too much"):
        check_script(big, frozenset(), may_send=False)
    check_script(big, frozenset(), may_send=False, known_rules=rules(big))


def test_an_unlisted_forward_is_accepted_only_when_identical():
    sogo = 'if header :contains "subject" "x" { redirect "stranger@elsewhere.example"; }\n'
    known = rules(sogo)
    boss = ("boss@work.example",)
    check_script(sogo, frozenset(), may_send=True, forward_to=boss, known_rules=known)
    hostile = 'if header :contains "subject" "x" { redirect "thief@evil.example"; }\n'
    with pytest.raises(ScriptRefused, match="not allowed for this connection"):
        check_script(hostile, frozenset(), may_send=True, forward_to=boss, known_rules=known)


def test_the_exemption_does_not_leak_to_other_rules():
    known = rules('if header :contains "subject" "x" { redirect "a@b.example"; }\n')
    script = (
        'if header :contains "subject" "x" { redirect "a@b.example"; }\n'
        'if header :contains "subject" "y" { redirect "c@d.example"; }\n'
    )
    with pytest.raises(ScriptRefused, match='"redirect" is not allowed'):
        check_script(script, frozenset(), may_send=True, known_rules=known)


def test_a_pipe_command_is_refused_even_if_identical():
    src = 'if true { pipe "x"; }\n'
    with pytest.raises(ScriptRefused, match='"pipe" is not allowed'):
        check_script(src, frozenset(), may_send=True, known_rules=rules(src))


def test_a_malformed_require_cannot_hide_a_following_command():
    script = 'require "copy" redirect "x@evil.example";\n'
    with pytest.raises(ScriptRefused):
        check_script(script, frozenset(), may_send=True)
    with pytest.raises(ScriptRefused):
        rules(script)


# --- The ten-forwarding limit counts only new (non-exempt) forwardings ---


def test_many_identical_forwardings_are_accepted_from_known_rules():
    """A taken-over SOGo script with far more than ten forwardings can still be activated:
    the AI never adds a forwarding, it only keeps the user's."""
    big, _ = forwardings(40)
    check_script(big, (), may_send=True, known_rules=rules(big))  # no raise, no forward right


def test_the_forwarding_limit_counts_only_the_new_ones():
    base, addresses = forwardings(11)  # 11 brand-new forwards, subjects 0..10
    exempt = 'if header :contains "subject" "keep" { redirect "old@b.example"; }\n'
    known = rules(exempt)  # the one exempt forward is not counted
    with pytest.raises(ScriptRefused, match="at most 10 forwardings"):
        check_script(exempt + base, (), may_send=True, forward_to=addresses, known_rules=known)


# --- A "require" is exempt when every rule that uses the extension is exempt ---


REJECT = 'require ["reject"];\nif header :contains "subject" "x" { reject "no"; }\n'


def test_require_of_reject_is_accepted_when_the_reject_rule_is_exempt():
    with pytest.raises(ScriptRefused, match='"reject" is not allowed'):
        check_script(REJECT, (), may_send=True)
    check_script(REJECT, (), may_send=True, known_rules=rules(REJECT))  # no delete right needed


def test_require_of_reject_is_refused_when_any_reject_rule_is_new():
    new = 'if header :contains "subject" "y" { reject "new"; }\n'
    with pytest.raises(ScriptRefused, match='"reject" is not allowed'):
        check_script(REJECT + new, (), may_send=True, known_rules=rules(REJECT))


def test_require_exemption_does_not_extend_to_a_truly_unknown_extension():
    src = 'require ["ereject"];\nif header :contains "subject" "x" { ereject "no"; }\n'
    check_script(src, (), may_send=True, known_rules=rules(src))
    unknown = 'require ["editheader"];\naddheader "a" "b";\n'
    with pytest.raises(ScriptRefused, match="is not allowed"):
        check_script(unknown, (), may_send=True, known_rules=rules(unknown))


def test_a_stored_script_keeps_what_is_identical_to_a_known_rule() -> None:
    forward = 'if header :contains "subject" "a" { redirect "a@b.example"; }'
    reply = 'require "vacation"; vacation :days 7 "x";'
    with pytest.raises(ScriptRefused):
        read_script(forward)
    with pytest.raises(ScriptRefused):
        read_script(forward, known_rules=rules(reply))
    assert read_script(forward, known_rules=rules(forward)) == Script((), replies=False)
    # A reply that repeats a known one does not count as one of this script's own.
    assert read_script(reply).replies
    assert read_script(reply, known_rules=rules(forward)).replies
    assert not read_script(reply, known_rules=rules(reply)).replies
