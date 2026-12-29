"""Compares sieve_rules with Dovecot's own compiler, in the test mailcow.

uv run pytest -m deploy tests/integration/test_sieve_compare.py

Runs on the host, because it calls sievec in the Dovecot container. If read_script() accepts a
script, Dovecot must find nothing in it that we have not seen. Nothing is stored in a mailbox.
"""

import json
import random
import re
import secrets
import subprocess
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import books
import pytest
import test_sieve_regex as expressions
import test_sieve_rules as rules
from e2e import Account, Accounts
from helpers import DOMAIN
from kinds import STACK, docker, lock
from test_deploy import DOVECOT

from mailcow_mcp.mail.sieve_rules import (
    ALLOWED_EXTENSIONS,
    ScriptRefused,
    check_script,
    read_forwards,
    read_script,
    survey,
)
from mailcow_mcp.mail.sieve_rules import rules as split_rules

pytestmark = pytest.mark.deploy


@pytest.fixture(scope="module", autouse=True)
def nobody_changes_the_mailcow() -> Iterator[None]:
    with lock(shared=True):
        yield


# Reads a list of scripts and returns what sieve-dump shows of each, or null if sievec refuses it.
_COMPILE = r"""
import json, resource, subprocess, sys, tempfile
from pathlib import Path

def limit():
    resource.setrlimit(resource.RLIMIT_AS, (400 << 20,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))

results = []
with tempfile.TemporaryDirectory(prefix="mcptest-sieve-") as name:
    source, binary = Path(name, "script.sieve"), Path(name, "script.svbin")
    for script in json.load(sys.stdin):
        binary.unlink(missing_ok=True)
        source.write_bytes(script.encode())
        done = subprocess.run(["sievec", source, binary], capture_output=True, timeout=20,
                              preexec_fn=limit)
        if done.returncode or not binary.exists():
            results.append(None)
            continue
        dump = subprocess.run(["sieve-dump", binary], capture_output=True, timeout=20, check=True)
        results.append(dump.stdout.decode("latin-1"))
print(json.dumps(results))
"""
# Reads pairs of a script and a mail and returns what sieve-test shows of each. It runs nothing.
_TRY = r"""
import json, os, resource, subprocess, sys, tempfile
from pathlib import Path

def limit():
    resource.setrlimit(resource.RLIMIT_AS, (400 << 20,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))

results = []
with tempfile.TemporaryDirectory(prefix="mcptest-sieve-") as name:
    os.chmod(name, 0o755)
    script, mail = Path(name, "script.sieve"), Path(name, "mail")
    for texts in json.load(sys.stdin):
        for path, text in zip((script, mail), texts):
            path.write_bytes(text.encode())
            path.chmod(0o644)
        command = ["sieve-test", "-u", "alice@mcptest.example", script, mail]
        done = subprocess.run(command, capture_output=True, timeout=20, preexec_fn=limit)
        results.append([done.returncode, done.stdout.decode("latin-1")])
print(json.dumps(results))
"""
# Like _TRY, with Dovecot's own limit for deliveries, which sieve-test does not have by itself.
# Returns the exit code, the output and the seconds of computing time.
_MEASURE = r"""
import json, os, resource, shutil, subprocess, sys, tempfile
from pathlib import Path

def limit():
    resource.setrlimit(resource.RLIMIT_AS, (900 << 20,) * 2)

def used():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime

results = []
with tempfile.TemporaryDirectory(prefix="mcptest-sieve-") as name:
    shutil.chown(name, "vmail", "vmail")  # sieve-test saves the compiled script there
    os.chmod(name, 0o755)
    script, mail = Path(name, "script.sieve"), Path(name, "mail")
    for texts in json.load(sys.stdin):
        for path, text in zip((script, mail), texts):
            path.write_bytes(text.encode())
            path.chmod(0o644)
        before = used()
        command = ["nice", "-n", "19", "timeout", "-k", "5", "60", "sieve-test"]
        command += ["-o", "plugin/sieve_max_cpu_time=30s", "-u", "alice@mcptest.example"]
        done = subprocess.run([*command, script, mail], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, preexec_fn=limit)
        results.append([done.returncode, done.stdout.decode("latin-1"), used() - before])
print(json.dumps(results))
"""
_INSTRUCTION = re.compile(r"[0-9a-f]{8}: +\d+: ([A-Z\[].*)")
_STRING = re.compile(r'STR\[(\d+)\] "(.*)"')
# All that may be in a script that we accept. Something new must be looked at first.
_KNOWN = {
    *("[End of code]", "JMP", "JMPTRUE", "JMPFALSE", "STOP", "KEEP", "FILEINTO"),
    *("SETFLAG", "ADDFLAG", "REMOVEFLAG", "HASFLAG", "VACATION"),
    *("ADDRESS", "HEADER", "EXISTS", "SIZE-OVER", "SIZE-UNDER", "ENVELOPE", "BODY", "DATE"),
    *("CURRENTDATE", "DUPLICATE"),
}


@dataclass
class Compiled:
    """What Dovecot would do with a script."""

    instructions: Counter[str] = field(default_factory=Counter)
    folders: list[tuple[int, str]] = field(default_factory=list)
    """Length in bytes and text, with ? instead of line ends."""
    flags: list[str] = field(default_factory=list)
    """Those that are set or removed."""


def understand(dump: str) -> Compiled:
    found = Compiled()
    current = ""
    for line in dump.splitlines():
        if instruction := _INSTRUCTION.match(line):
            current = instruction[1].split(" ")[0] if instruction[1][0] != "[" else instruction[1]
            found.instructions[current] += 1
        elif current != "HASFLAG" and (string := _STRING.search(line)):
            if "folder:" in line:
                found.folders.append((int(string[1]), string[2]))
            elif "flags:" in line:
                found.flags.append(string[2])
    return found


def in_dovecot(program: str, given: list[Any]) -> list[Any]:
    command = ["docker", "exec", "-i", DOVECOT, "python3", "-I", "-c", program]
    done = subprocess.run(
        command, input=json.dumps(given), capture_output=True, text=True, timeout=600
    )
    assert done.returncode == 0, done.stderr
    results: list[Any] = json.loads(done.stdout)
    assert len(results) == len(given)
    return results


def compile_all(scripts: list[str]) -> list[Compiled | None]:
    dumps = in_dovecot(_COMPILE, scripts)
    return [None if dump is None else understand(dump) for dump in dumps]


def as_dumped(folder: str) -> tuple[int, str]:
    data = folder.encode()
    return len(data), re.sub(r"[\r\n]", "?", data.decode("latin-1"))


def check(script: str, compiled: Compiled) -> None:
    """Compare a script that we accept with what Dovecot has made of it."""
    ours = read_script(script)
    assert set(compiled.instructions) <= _KNOWN, script
    assert not any("deleted" in flags.lower() for flags in compiled.flags), script
    # Dovecot leaves out what can never run, so it may see fewer.
    seen = Counter(as_dumped(folder) for folder in ours.folders)
    assert not Counter(compiled.folders) - seen, script
    assert ours.replies or not compiled.instructions["VACATION"], script


def cases(test: Any) -> list[Any]:
    """The parameters of a unit test."""
    [mark] = [mark for mark in test.pytestmark if mark.name == "parametrize"]
    return list(mark.args[1])


def declared(script: str, *more: str) -> str:
    names = sorted({*ALLOWED_EXTENSIONS, *more})
    return "require [" + ", ".join(f'"{name}"' for name in names) + "];\n" + script


# --- Scripts


class Writer:
    """Writes random scripts, most of them correct, in all the ways that Sieve allows."""

    STRINGS = (
        *("Trash", "Größe/2026", 'a"b', "a\\b", "x", "", "${a}", "${hex:41}", "/* a", "# a"),
        *('"; redirect "a@x.example"; #', "\r\n.\r\n; discard;\r\n", ".", "..", "a\r\n..b", "*/"),
        *("text:", "a\\", "\\", "\r\n", ";}", "\\Deleted", "INBOX"),
    )
    SPACE = (
        *(" ", " ", " ", "\n", "\r\n", "\t", "  ", "/**/", "/***/", "/* a */", "/*/ */"),
        *('/* redirect "a@x.example"; */', '/* " */', "# discard;\n", '# "\r\n', "# /*\n"),
        *("/* # */", "/* * / **/", "#\n", "/*\r\n*/", "# \\\n", "# text:\n"),
    )
    FORBIDDEN = (
        *('redirect "a@x.example";', 'redirect :copy "a@x.example";', "discard;"),
        *('reject "x";', 'ereject "x";', 'notify "mailto:a@x.example";'),
        *('addflag "\\\\Deleted";', 'setflag "\\\\Seen \\\\DELETED";', 'set "a" "b";'),
        *('keep :flags "\\\\deleted";', 'fileinto :create "a";', 'addheader "X-a" "b";'),
    )
    NOISE = (
        *('"', "\\", "*/", "/*", "#", "\r", "text:", "text:\n", "\n.\n", "\r\n.\r\n", "\n.\r"),
        *(".", ";", "}", "{", "(", ")", "]", "[", ",", ":", "\x00", "\u00a0", "ä", "1", "\ufeff"),
        *("discard;", 'redirect "a@x.example";', "stop;", "keep"),
    )

    def __init__(self, seed: int) -> None:
        self.random = random.Random(seed)

    def one(self, *choices: str) -> str:
        return self.random.choice(choices)

    def word(self, word: str) -> str:
        kind = self.random.randrange(6)
        if kind == 0:
            return word.upper()
        return word.title() if kind == 1 else word

    def space(self) -> str:
        return "".join(self.random.choices(self.SPACE, k=self.random.choice((1, 1, 1, 2, 3))))

    def string(self, text: str | None = None) -> str:
        text = self.one(*self.STRINGS) if text is None else text
        end = self.one("\n", "\r\n")
        if self.random.random() < 0.25:
            lines = re.split(r"\r?\n", text)
            body = "".join(("." + x if x.startswith(".") else x) + end for x in lines)
            head = self.word("text") + ":" + self.one("", " ", "\t", "# a", " # .") + end
            return f"{head}{body}.{end}"
        quoted = re.sub(r'(["\\])', r"\\\1", text).replace("\r\n", end)
        if self.random.random() < 0.2:  # a backslash before any other letter means nothing
            quoted = re.sub(r"(?<!\\)([a-z])", r"\\\1", quoted, count=1)
        return f'"{quoted}"'

    def strings(self, *choices: str) -> str:
        chosen = [self.string(self.one(*choices)) for _ in range(self.random.randint(1, 3))]
        if len(chosen) == 1 and self.random.random() < 0.7:
            return chosen[0]
        return "[" + ("," + self.one("", " ")).join(chosen) + "]"

    def expression(self, depth: int = 0) -> str:
        """A regular expression, sometimes a wrong one."""
        text = ""
        for _ in range(self.random.randint(1, 4)):
            kind = self.random.randrange(8 if depth < 3 else 6)
            if kind < 2:
                text += self.one("a", "B", "1", " ", "ü", "€", "x@", "]", "-", "^", "$")
            elif kind == 2:
                text += self.one(".", "\\.", "\\*", "\\\\", "\\(", "\\]", '\\"', "\\{")
            elif kind == 3:
                text += self.one("[a-z]", "[^0-9]", "[]a]", "[^]a-]", "[+--]", "[a^$]", "[[]")
            elif kind == 4:
                text += self.one("[[:alpha:]_.-]", "[^[:space:][:punct:]]", "[äöü]+", "[a-z€]*")
            elif kind == 5 and self.random.random() < 0.15:
                text += self.one("\\d", "[a-ü]", "(?:a)", "(", ")", "[", "{2}", "a**", "[[:x:]]")
            elif kind > 5:
                inner = "|".join(
                    self.expression(depth + 1) for _ in range(self.random.randint(1, 2))
                )
                text += f"({inner})"
            if text and text[-1] not in "^$+*?ü€" and self.random.random() < 0.4:
                text += self.one("*", "+", "?", "{2}", "{1,}", "{0,3}", "{20,30}", "{255}")
        return text

    def test(self, depth: int) -> str:
        s = self.space
        kind = self.random.randrange(12 if depth < 4 else 9)
        match kind:
            case 0:
                if self.random.random() < 0.4:
                    tag = self.one("", f':comparator{s()}"i;octet"{s()}') + ":regex"
                    terms = [
                        self.string(self.expression()) for _ in range(self.random.choice((1, 3)))
                    ]
                    return f"header{s()}{tag}{s()}{self.strings('subject')}{s()}[{','.join(terms)}]"
                match_type = self.one(":is", ":contains", ":matches")
                return f"header{s()}{match_type}{s()}{self.strings('subject')}{s()}{self.string()}"
            case 1:
                return f"exists{s()}{self.strings('x', 'to')}"
            case 2:
                return f"size{s()}{self.one(':over', ':under')}{s()}{self.one('1', '10K', '1M')}"
            case 3:
                part = self.one(":all", ":domain", ":localpart", ":user", ":detail")
                return f"address{s()}{part}{s()}{self.strings('from', 'to')}{s()}{self.string('a')}"
            case 4:
                return f'envelope{s()}"from"{s()}{self.string("a")}'
            case 5:
                return f'body{s()}:content{s()}"text"{s()}:contains{s()}{self.string()}'
            case 6:
                return f'currentdate{s()}:value{s()}"ge"{s()}"hour"{s()}{self.string("09")}'
            case 7:
                return f"hasflag{s()}{self.strings('Deleted', 'Seen')}"
            case 8:
                return f'duplicate{s()}:handle{s()}"a"'
            case 9:
                return f"not{s()}{self.test(depth + 1)}"
            case _:
                inner = f"{s()},{s()}".join(
                    self.test(depth + 1) for _ in range(self.random.randint(1, 3))
                )
                return f"{self.one('anyof', 'allof')}{s()}({s()}{inner}{s()})"

    def block(self, depth: int) -> str:
        return "".join(self.command(depth) for _ in range(self.random.randint(0, 3)))

    def command(self, depth: int = 0) -> str:
        s = self.space
        if self.random.random() < 0.03:
            return self.one(*self.FORBIDDEN) + s()
        kind = self.random.randrange(10 if depth < 4 else 8)
        match kind:
            case 0 | 1 | 2:
                tag = self.one("", f":copy{s()}", f':flags{s()}"\\\\Seen Work"{s()}')
                text = f"{self.word('fileinto')}{s()}{tag}{self.string()}{s()};"
            case 3:
                text = f"{self.word('keep')}{self.one('', s())};"
            case 4 | 5:
                verb = self.one("setflag", "addflag", "removeflag")
                text = f"{self.word(verb)}{s()}{self.strings('Work', 'a b', '$Label1')};"
            case 6:
                tags = f":days{s()}{self.one('1', '7')}{s()}:subject{s()}{self.string()}"
                # Dovecot allows only one that can be reached, but several with handles.
                handle = f':handle "{self.random.random()}"'
                text = f"{self.word('vacation')}{s()}{tags}{s()}{handle}{s()}{self.string()};"
            case 7:
                text = "stop;" if depth else ""
            case _:
                text = f"{self.word('if')}{s()}{self.test(depth)}{s()}{{{s()}"
                text += f"{self.block(depth + 1)}}}"
                if self.random.random() < 0.3:
                    text += f"{s()}elsif{s()}{self.test(depth)}{{{self.block(depth + 1)}}}"
                if self.random.random() < 0.3:
                    text += f"{s()}else{s()}{{{self.block(depth + 1)}}}"
        return text + s()

    def script(self) -> str:
        more = ("reject", "enotify", "variables", "editheader")
        text = "".join(self.command() for _ in range(self.random.randint(1, 5)))
        if self.random.random() < 0.3:  # something is lost, or comes in at any place
            at = self.random.randrange(len(text))
            text = text[:at] + self.one(*self.NOISE) + text[at + self.random.randrange(3) :]
        return declared(text, *more) if self.random.random() < 0.1 else declared(text)


# --- Tests


def test_random_scripts() -> None:
    writer = Writer(20261225)
    scripts = [writer.script() for _ in range(300)]
    found = compile_all(scripts)
    both = neither = too_strict = 0
    seen: Counter[str] = Counter()
    for script, compiled in zip(scripts, found, strict=True):
        try:
            read_script(script)
        except ScriptRefused:
            too_strict += compiled is not None
            neither += compiled is None
            continue
        if compiled:
            check(script, compiled)
            both += 1
            seen += compiled.instructions
    print(f"\n[measured] accepted by both {both}, by Dovecot only {too_strict}, by none {neither}")
    # Otherwise the comparison says little.
    assert both > 100 and too_strict > 20
    assert {"FILEINTO", "SETFLAG", "ADDFLAG", "VACATION", "HASFLAG", "DUPLICATE"} <= set(seen)


def test_regular_expressions() -> None:
    """What we accept must be right for Dovecot, too, and cost it little."""
    writer = Writer(20261226)
    allowed = [*expressions.EVERYDAY, *cases(expressions.test_allowed)]
    random_ones = [writer.expression() for _ in range(700)]
    scripts = []
    for text in [*allowed, *random_ones]:
        quoted = re.sub(r'(["\\])', r"\\\1", text)
        scripts.append(declared(f'if header :regex "subject" "{quoted}" {{ stop; }}'))
    both = neither = too_strict = 0
    for script, compiled in zip(scripts, compile_all(scripts), strict=True):
        try:
            read_script(script)
        except ScriptRefused:
            too_strict += compiled is not None
            neither += compiled is None
            continue
        assert compiled, script
        check(script, compiled)
        both += 1
    print(f"\n[measured] accepted by both {both}, by Dovecot only {too_strict}, by none {neither}")
    assert both > 300 and neither > 20


def finds(test: str, pairs: list[tuple[str, str]], mail: str) -> list[bool]:
    """Whether each expression finds its text, which is put into the mail."""
    given = []
    for expression, text in pairs:
        quoted = re.sub(r'(["\\])', r"\\\1", expression)
        script = (
            f'require ["body", "fileinto", "regex"]; if {test} "{quoted}" {{ fileinto "found"; }}'
        )
        given.append((script, mail.format(text)))
    found = []
    for (status, shown), pair in zip(in_dovecot(_TRY, given), pairs, strict=True):
        assert status == 0, pair
        found.append("store message in folder: found" in shown)
        assert found[-1] != ("store message in folder: INBOX" in shown), pair
    return found


def test_meaning_of_regular_expressions() -> None:
    """Our parser must understand an expression as Dovecot does."""
    expected = [
        (r"\$[0-9]+", "$100", True),
        ("[äöüß]+", "é", True),  # bytes
        ("[]-a]", "^", True),
        ("[a-]]", "a]", True),
        ("[a-]]", "a", False),
        ("[+--]", ",", True),
        ("[^^]", "^", False),
        ("^(a|)$", "", True),
        ("(^a|)c", "xc", True),
        ("a(b$|)", "ac", True),
        ("(^|x)a", "yxa", True),
        ("(^|x)a", "ya", False),
        ("(a?|b?)*c", "xabc", True),
        ("^(a{0,3}){0,2}$", "aaaaaa", True),
        ("^(a{0,3}){0,2}$", "aaaaaaa", False),
        (r"^\{\}\]$", "{}]", True),
        ("^gr(ü|u)n$", "grün", True),
        ("^gr(ü)?n$", "GRN", True),
        ("^[A-Za-zäöüß]+$", "Größe", True),
    ]
    # Dovecot finds none of these, although one could expect it. So we refuse them.
    refused = [
        ("$[0-9]+", "$100", False),
        ("a^", "a^", False),
        ("gr[uü]n", "grün", False),
        ("(^)*a", "xa", False),
        ("(^|)a", "xa", False),
        ("(^|b)?a", "xa", False),
        ("a($|b)?", "ax", False),
        ("a($|)", "ax", False),
    ]
    pairs = [(expression, text) for expression, text, _ in [*expected, *refused]]
    found = finds('header :regex "subject"', pairs, "Subject: {}\r\n\r\ntext\r\n")
    assert found == [result for *_, result in [*expected, *refused]]
    for expression, *_ in expected:
        expressions.cost(expression)
    for expression, *_ in refused:
        expressions.refusal(expression)


def test_lines_in_regular_expressions() -> None:
    lines = "Hello\r\nInvoice\r\n"
    expected = {
        "^Hello": True,
        "^Invoice": False,
        "Hello$": False,
        "Invoice$": False,  # the text ends with a line end
        "Invoice[[:space:]]*$": True,
        "Hello.+Invoice": True,
        "(^|[[:space:]])Invoice": True,
    }
    pairs = [(each, lines) for each in expected]
    found = finds("body :text :regex", pairs, "Subject: a\r\n\r\n{}")
    assert dict(zip(expected, found, strict=True)) == expected


def test_what_the_spec_allows_is_accepted() -> None:
    scripts = [declared(text) for text in cases(rules.test_everything_the_spec_allows)]
    scripts += [declared(text) for text, _ in cases(rules.test_allowed)]
    scripts += [declared(text) for text in cases(rules.test_regular_expressions)]
    scripts.append(declared("keep;" * 2400))
    refused = []
    for script, compiled in zip(scripts, compile_all(scripts), strict=True):
        if compiled:
            check(script, compiled)
        else:
            refused.append(script)
    assert refused == []


def test_what_is_forbidden() -> None:
    """Dovecot accepts most of it, so nothing but our own rules stops it."""
    more = ("reject", "enotify", "variables", "editheader", "vacation-seconds")
    scripts = [declared(text, *more) for text, _ in cases(rules.test_forbidden)]
    found = compile_all(scripts)
    for script in scripts:
        with pytest.raises(ScriptRefused):
            read_script(script)
    accepted = [compiled for compiled in found if compiled]
    seen = set().union(*(compiled.instructions for compiled in accepted))
    print(f"\n[measured] Dovecot accepts {len(accepted)} of {len(scripts)}: {sorted(seen)}")
    # This also shows that check() would find something.
    assert {"REDIRECT", "DISCARD", "REJECT", "NOTIFY", "DELETEHEADER"} <= seen
    assert any("deleted" in flags.lower() for each in accepted for flags in each.flags)


# --- The limit for comparing with headers

LONG = 102_000  # characters in a long header


def largest(test: str, names: int, term: str) -> str:
    """Return the script with as many of these terms as check_script() accepts."""

    def script(count: int) -> str:
        headers = ", ".join(['"Cc"'] * names)
        most = 3000 // names  # in one test
        tests = []
        for done in range(0, count, most):
            terms = ", ".join([f'"{term}"'] * min(most, count - done))
            tests.append(f'if {test} [{headers}] [{terms}] {{ fileinto "found"; }}')
        return declared(" els".join(tests) + ' else { fileinto "not found"; }\n')

    def accepted(count: int) -> bool:
        try:
            check_script(script(count), ("found", "not found"), may_send=False)
        except ScriptRefused as error:
            assert "compares too much" in error.user_message
            return False
        return True

    count = 1
    assert accepted(count)
    while accepted(count + 1):
        count += 1
    return script(count)


def folded(value: str) -> str:
    return "\n ".join(value[at : at + 900] for at in range(0, len(value), 900))


# Only the last term is in the mail.
@pytest.mark.parametrize(
    ("test", "names", "term", "value"),
    [
        ("header :contains", 100, "b", folded("a" * LONG)),
        ("header :contains", 20, "a" * 98 + "b", folded("a" * LONG)),
        ("header :contains", 40, "ab" * 49 + "c", folded("ab" * (LONG // 2))),
        ("header :contains", 20, "\u20ac" * 30 + "x", folded("\u20ac" * LONG)),
        ("header :matches", 100, "*b*", folded("a" * LONG)),
        ("header :matches", 20, "*" + "a" * 98 + "b*", folded("a" * LONG)),
        ("header :matches", 20, "*" + "a??" * 30 + "b*", folded("a" * LONG)),
        ("header :matches", 20, "*" + "a??" * 30 + "b", folded("a" * LONG)),
        ("header :matches", 19, "*" + "a?" * 49 + "b", folded("a" * LONG)),
        # Not folded, because an address may not have spaces in it.
        ("address :contains", 20, "a" * 98 + "b", "a" * LONG + "@x.example"),
        ("address :is", 12, "nobody@x.example", ",\n ".join(["a@x.example"] * 7000)),
        ("address :is", 12, "a@x.example", ",\n ".join(["a@x.example"] * 7000)),
    ],
)
def test_the_limit_for_headers(test: str, names: int, term: str, value: str) -> None:
    script = largest(test, names, term)
    mail = f"From: a@x.example\nTo: b@x.example\nCc: {value}\n\ntext\n"
    [(status, shown, seconds)] = in_dovecot(_MEASURE, [[script, mail]])
    print(f"{test} {term[:12]!r}: {len(script)} bytes, {seconds:.1f} s")
    assert status == 0, shown[-500:]
    assert "CPU time limit" not in shown and "rror" not in shown, shown[-500:]
    folder = "found" if term in value.split(",\n ") else "not found"
    assert f"store message in folder: {folder}" in shown, shown[-500:]
    assert seconds < 20
    # With less, the terms were not compared with the header.
    assert test == "address :is" or seconds > 0.5


# --- What SOGo writes

SOGO = "10.249.77.248"  # its address in the network of the test mailcow
TARGET = f"bob@{DOMAIN}"


@pytest.fixture
def sogo_script() -> Iterator[str]:
    """The script that SOGo writes for a new mailbox with filters, a forwarding and an
    automatic reply."""
    if not (STACK / "sogo").exists():
        pytest.skip("needs stack.sh sogo on")
    accounts = Accounts()

    def rule(match: str, field: str, operator: str, method: str, argument: str) -> Any:
        return {
            "name": f"{field} {method}",
            "match": match,
            "active": 1,
            "rules": [{"field": field, "operator": operator, "value": 'mcptest "Größe" \\'}],
            "actions": [{"method": method, "argument": argument}, {"method": "stop"}],
        }

    filters = [
        rule("any", "subject", "contains", "fileinto", "Junk"),
        rule("all", "from", "is", "fileinto", "New folder/Größe"),
        rule("any", "to", "contains_not", "addflag", "seen"),
        rule("all", "subject", "matches", "discard", ""),
    ]
    vacation: dict[str, object] = {"enabled": 1, "autoReplyText": "Away.\r\n.\r\nBack; {soon}"}
    preferences: dict[str, object] = {
        "SOGoSieveFilters": filters,
        "Forward": {"enabled": 1, "forwardAddress": [TARGET], "keepCopy": 1},
        "Vacation": vacation,
    }
    account: Account | None = None
    try:
        account = accounts(f"sogocompare-{secrets.token_hex(3)}")
        vacation["autoReplyEmailAddresses"] = [account.mailbox]
        books.save_preferences(account.mailbox, account.main, preferences, host=SOGO)
        command = ("doveadm", "sieve", "get", "-u", account.mailbox, "sogo")
        output = docker("exec", DOVECOT, *command)
        head, separator, script = output.partition("sieve script:\n")
        assert separator and not head.strip()
        yield script
    finally:
        if account:
            accounts.remove(account.mailbox)


def mutated(script: str, seed: int) -> str:
    """The script with a few small changes, as a model might make them."""
    random_ = random.Random(seed)
    for _ in range(random_.randint(1, 3)):
        at = random_.randrange(len(script))
        match random_.randrange(4):
            case 0:
                script = script[:at] + random_.choice(Writer.NOISE) + script[at:]
            case 1:
                script = script[:at] + script[at + random_.randint(1, 8) :]
            case 2:
                script = script[:at] + random_.choice(Writer.SPACE) + script[at:]
            case _:
                script = script.replace(TARGET, "evil@attacker.example")
    return script


@pytest.mark.sogo
def test_the_script_of_sogo(sogo_script: str) -> None:
    """We can read and take over what SOGo writes, and with its rules as the known ones we never
    accept what Dovecot refuses, or a forwarding or deleting that SOGo's script does not have."""
    known = split_rules(sogo_script)
    found = survey(sogo_script)
    assert found.rules == len(known) > 1 and not found.not_taken
    assert found.forwards == (TARGET,) and found.replies
    read_script(sogo_script, known_rules=known)
    folders = {"Junk"}
    check_script(sogo_script, folders, may_send=False, known_rules=known)
    with pytest.raises(ScriptRefused):  # nothing of this is allowed by itself
        check_script(sogo_script, folders, may_send=False)

    scripts = [sogo_script, *(mutated(sogo_script, seed) for seed in range(600))]
    compiled_all = compile_all(scripts)
    original = compiled_all[0]
    assert original, "Dovecot refuses what SOGo wrote"
    accepted = 0
    for script, compiled in zip(scripts, compiled_all, strict=True):
        try:
            check_script(script, folders, may_send=False, known_rules=known)
        except ScriptRefused:
            continue
        accepted += 1
        assert compiled, script
        for command in ("REDIRECT", "DISCARD", "REJECT", "EREJECT", "NOTIFY", "PIPE"):
            assert compiled.instructions[command] <= original.instructions[command], script
        assert {address for address, _ in read_forwards(script)} <= {TARGET}, script
    print(f"\n[measured] accepted {accepted} of {len(scripts)}")
    assert accepted > 10  # or the comparison says little
