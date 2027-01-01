import base64
import hashlib
import re
from html import escape
from html.parser import HTMLParser
from typing import Any

import pytest
from starlette.requests import Request

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.signin import templates
from mailcow_mcp.signin.method import Reason
from mailcow_mcp.signin.templates import (
    TEXTS,
    Problem,
    SignInPage,
    choose_language,
    problem_page,
    return_page,
)
from mailcow_mcp.tools import filters as filter_tools

EVIL = "\"'><script>alert(1)</script>&amp;{x}"


def request(language: str | None = None) -> Request:
    headers = [(b"accept-language", language.encode())] if language is not None else []
    return Request({"type": "http", "headers": headers})


def page(**changes: Any) -> SignInPage:
    values: dict[str, Any] = {
        "action": "/mcp/signin?id=abc",
        "csrf": "token",
        "client_name": "Example",
        "client_id_host": "app.example.com",
        "redirect_host": "callback.example.com",
        "loopback": False,
        "mail_hostname": "mail.example.org",
        "max_permission": Permission.SEND,
    }
    return SignInPage(**(values | changes))


def render(language: str = "en", **changes: Any) -> tuple[str, Any]:
    response = page(**changes).response(request(language))
    return bytes(response.body).decode(), response


class Outline(HTMLParser):
    """Collects elements and fails on tags that are not closed properly."""

    VOID = {"meta", "input", "link", "br"}

    def __init__(self, html: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.open: list[str] = []
        self.feed(html)
        self.close()
        assert self.open == []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))
        if tag not in self.VOID:
            self.open.append(tag)

    def handle_endtag(self, tag: str) -> None:
        assert self.open.pop() == tag

    def find(self, tag: str, **attributes: str) -> list[dict[str, str | None]]:
        return [
            found
            for name, found in self.elements
            if name == tag and attributes.items() <= found.items()
        ]


@pytest.mark.parametrize(
    ("header", "language"),
    [
        (None, "en"),
        ("", "en"),
        ("de", "de"),
        ("de-AT,de;q=0.9,en;q=0.8", "de"),
        ("DE-de", "de"),
        ("en-GB,en;q=0.9,de;q=0.8", "en"),
        ("en;q=0.5, de;q=0.8", "de"),
        ("fr, de;q=0.5", "de"),
        ("fr,es", "en"),
        ("*", "en"),
        ("de;q=0", "en"),
        ("de;q=x", "en"),
        ("de;q=nan", "en"),
        ("den", "en"),
        (";;;,,,", "en"),
        ("x," * 50_000 + "de", "en"),
    ],
)
def test_language(header: str | None, language: str) -> None:
    assert choose_language(request(header)) == language


def test_both_languages_have_the_same_texts() -> None:
    english, german = templates.TEXTS["en"], templates.TEXTS["de"]
    assert english.keys() == german.keys()
    for name in english:
        assert english[name] and german[name]
        holes = re.compile(r"\{\w*\}")
        assert sorted(holes.findall(english[name])) == sorted(holes.findall(german[name])), name
    # Formal address: no "du" anywhere.
    assert not re.search(r"\b(du|dein\w*|dir|dich)\b", " ".join(german.values()), re.I)


@pytest.mark.parametrize("language", ["en", "de"])
def test_page_is_accessible_and_needs_nothing_else(language: str) -> None:
    html, response = render(language, reason="bad_credentials", client_id_host=None)
    outline = Outline(html)
    assert outline.find("html", lang=language)
    assert response.headers["content-language"] == language
    assert outline.find("meta", name="viewport")
    ids = [values["id"] for _, values in outline.elements if "id" in values]
    assert len(ids) == len(set(ids))
    labels = {label["for"] for label in outline.find("label")}
    for field in outline.find("input"):
        if field["type"] != "hidden":
            assert field["id"] in labels
        for described in (field.get("aria-describedby") or "").split():
            assert described in ids
    for name, values in outline.elements:
        assert not {"src", "style", "onclick"} & values.keys(), name
        if (values.get("href") or "").startswith("#"):
            assert (values["href"] or "")[1:] in ids
    assert "http://" not in html


def test_mailbox_and_password_fields() -> None:
    html, _ = render(mailbox=EVIL, reason="bad_credentials")
    outline = Outline(html)
    [mailbox] = outline.find("input", name="mailbox")
    assert mailbox["value"] == EVIL
    assert mailbox["autocomplete"] == "username"
    [password] = outline.find("input", name="password")
    assert password["type"] == "password" and password["autocomplete"] == "off"
    assert "value" not in password


def test_link_to_the_app_passwords() -> None:
    [link] = Outline(render()[0]).find("a")
    assert link["href"] == "https://mail.example.org/user#AppPasswds"
    assert link["target"] == "_blank" and link["rel"] == "noopener noreferrer"


@pytest.mark.parametrize("field", ["client_name", "client_id_host", "redirect_host", "mailbox"])
def test_everything_is_escaped(field: str) -> None:
    html, _ = render(**{field: EVIL})
    assert "<script>alert" not in html and "'><" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&amp;amp;{x}" in html
    Outline(html)


def test_who_gets_access() -> None:
    html, _ = render()
    assert "<strong>callback.example.com</strong>" in html
    assert "app.example.com" in html and "not verified" in html
    warning = "only if you have just started this connection yourself"
    assert warning not in html
    html, _ = render(client_id_host=None)
    assert warning in html
    html, _ = render(client_name=None)
    assert "did not give a name" in html
    html, _ = render(loopback=True, redirect_host="127.0.0.1")
    assert "<strong>an application on this computer</strong> (127.0.0.1)" in html


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize(
    ("publisher", "target", "loopback", "elsewhere"),
    [
        ("app.example.com", "app.example.com", False, False),
        ("app.example.com", "example.com", False, False),
        ("example.com", "cb.Example.com", False, False),
        ("example.com", "badexample.com", False, True),
        ("example.com", "example.com.evil.example", False, True),
        ("example.com", "localhost", True, False),
    ],
)
def test_published_client_is_not_verified_either(
    publisher: str, target: str, loopback: bool, elsewhere: bool, language: str
) -> None:
    html, _ = render(language, client_id_host=publisher, redirect_host=target, loopback=loopback)
    [warning] = re.findall(r'<p class="warning">(.*)</p>', html)
    assert f"<strong>{publisher}</strong>" in warning
    assert {"en": "not who runs it", "de": "nicht, wer sie betreibt"}[language] in warning
    marked = {"en": f"sent to {target}, not to", "de": f"geht an {target}, nicht an"}[language]
    assert (marked in warning) == elsewhere


def test_permissions() -> None:
    boxes = Outline(render()[0])
    [read] = boxes.find("input", id="read")
    assert "checked" in read and "disabled" in read and "name" not in read
    [organise] = boxes.find("input", name="permission", value="organise")
    [send] = boxes.find("input", name="permission", value="send")
    assert "checked" in organise and "checked" not in send
    for maximum, shown in ((Permission.READ, set()), (Permission.ORGANISE, {"organise"})):
        html, _ = render(max_permission=maximum)
        assert {box["value"] for box in Outline(html).find("input", name="permission")} == shown


@pytest.mark.parametrize(
    ("permission", "ticked"),
    [
        (Permission.READ, set()),
        (Permission.ORGANISE, {"organise"}),
        (Permission.SEND, {"organise", "send"}),
    ],
)
def test_ticks_are_kept(permission: Permission, ticked: set[str]) -> None:
    boxes = Outline(render(permission=permission)[0]).find("input", name="permission")
    assert {box["value"] for box in boxes if "checked" in box} == ticked


def test_each_reason_has_its_own_message() -> None:
    summaries = set()
    reasons = ("bad_credentials", "smtp_not_allowed", "main_password", "temporary")
    for reason in (*reasons, "sieve_not_ticked", "sieve_not_allowed", "pop3_main_password"):
        html, response = render(reason=reason)
        [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
        summaries.add(summary)
        assert 'role="alert"' in summary and "autofocus" in summary
        assert (f'href="#{"password"}"' in summary) == (
            reason not in ("bad_credentials", "temporary")
        )
        assert html.count("autofocus") == 1
        assert "<title>Error: " in html
        # Only a wrong password may look like an attack to log readers.
        assert response.status_code == (403 if reason == "bad_credentials" else 200)
    assert len(summaries) == 7
    html, response = render()
    assert 'class="error"' not in html and response.status_code == 200


def hashes(html: str, tag: str) -> list[str]:
    return [
        base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
        for text in re.findall(f"<{tag}>(.*?)</{tag}>", html, re.S)
    ]


def test_content_security_policy() -> None:
    html, response = render()
    policy = dict(
        directive.split(" ", 1)
        for directive in response.headers["content-security-policy"].split("; ")
    )
    [style], [script] = hashes(html, "style"), hashes(html, "script")
    assert policy == {
        "default-src": "'none'",
        "style-src": f"'sha256-{style}'",
        "script-src": f"'sha256-{script}'",
        "form-action": "'self'",
        "frame-ancestors": "'none'",
        "base-uri": "'none'",
    }
    problem = problem_page(request(), Problem.EXPIRED, 404)
    policy_text = problem.headers["content-security-policy"]
    assert "script-src" not in policy_text and "form-action 'none'" in policy_text
    assert hashes(bytes(problem.body).decode(), "style") == [style]


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("problem", list(Problem))
def test_problem_pages(problem: Problem, language: str) -> None:
    response = problem_page(
        request(language), problem, 400, detail=EVIL, host=EVIL, url=f"https://a.example/?{EVIL}"
    )
    html = bytes(response.body).decode()
    outline = Outline(html)
    assert outline.find("html", lang=language) and outline.find("p", lang="en")
    assert "<script" not in html and "{" not in html.split("</style>")[1].replace("{x}", "")
    [link] = outline.find("a")
    assert link["href"] == f"https://a.example/?{EVIL}"
    for name, value in {
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
        "content-language": language,
        "vary": "Accept-Language",
    }.items():
        assert response.headers[name] == value


def luminance(colour: str) -> float:
    parts = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def test_contrast_in_light_and_dark_mode() -> None:
    schemes = re.findall(r":root\{(.*?)\}", templates.STYLE, re.S)
    assert len(schemes) == 2
    for scheme in schemes:
        colours = dict(re.findall(r"--(\w+):(#[0-9a-f]{6})", scheme))
        pairs = {
            **dict.fromkeys(["text/page", "text/card", "muted/card", "link/card"], 4.5),
            **dict.fromkeys(["text/errorbg", "link/errorbg", "text/warnbg"], 4.5),
            **dict.fromkeys(["buttontext/button"], 4.5),
            **dict.fromkeys(["line/card", "error/card", "warn/card", "link/page"], 3.0),
        }
        for pair, minimum in pairs.items():
            a, b = sorted((luminance(colours[name]) for name in pair.split("/")), reverse=True)
            assert (a + 0.05) / (b + 0.05) >= minimum, pair


@pytest.mark.parametrize("maximum", list(Permission))
def test_page_shows_that_it_is_working(maximum: Permission) -> None:
    for language, busy in (("en", "Checking…"), ("de", "Wird geprüft…")):
        html, response = render(language, max_permission=maximum)
        [button] = Outline(html).find("button", id="allow")
        assert button["data-busy"] == busy
        assert "setTimeout(ready,60000)" in html  # nothing tells it that the user stopped
        [script] = hashes(html, "script")
        assert f"script-src 'sha256-{script}'" in response.headers["content-security-policy"]


@pytest.mark.parametrize(
    ("language", "read", "organise", "send"),
    [
        (
            "en",
            "Allow: only read",
            "Allow: read and organise",
            "Allow: read, organise and send",
        ),
        (
            "de",
            "Erlauben: nur lesen",
            "Erlauben: lesen und organisieren",
            "Erlauben: lesen, organisieren und senden",
        ),
    ],
)
def test_button_names_the_permission(language: str, read: str, organise: str, send: str) -> None:
    html, _ = render(language)
    [button] = Outline(html).find("button", id="allow")
    assert [button[f"data-{level}"] for level in ("read", "organise", "send")] == [
        read,
        organise,
        send,
    ]
    assert 'form.addEventListener("change"' not in html  # WebKit would drop clicks
    # Without the script it could not follow the ticks, so the page itself must not claim it.
    assert f">{read}<" not in html and f">{organise}<" not in html


@pytest.mark.parametrize("language", ["en", "de"])
def test_folders_are_part_of_organising(language: str) -> None:
    html, _ = render(language)
    assert ("create, rename" if language == "en" else "anlegen, umbenennen") in html


def test_what_happens_to_the_password() -> None:
    html, _ = render()
    assert "until it is ended" in html and "stored encrypted" in html
    assert "delete the app password in mailcow" in html
    html, _ = render("de")
    assert "bis er beendet wird" in html and "verschlüsselt gespeichert" in html
    assert "App-Passwort in mailcow löschen" in html


def test_sieve_is_explained() -> None:
    assert "protocol for mail filters" in render(reason="main_password")[0]
    assert "Protokoll für E-Mail-Filter" in render("de", reason="main_password")[0]


def test_certificate_errors_look_temporary() -> None:
    assert render(reason="certificate")[0] == render(reason="temporary")[0]


# --- filters

FILTERS = {
    "en": (
        "Manage filters",
        "Read, create, change and delete your mail filters. Needs an app password with Sieve. "
        "<strong>Filters keep working after the access has ended.</strong> They cannot forward, "
        "reject or delete mail. Filters made by the application come before those of the "
        "webmail. Yours can be taken over.",
    ),
    "de": (
        "Filter verwalten",
        "Ihre E-Mail-Filter lesen, anlegen, ändern und löschen. Benötigt ein App-Passwort mit "
        "Sieve. <strong>Filter wirken weiter, auch wenn der Zugriff beendet ist.</strong> Die "
        "Filter können keine E-Mails weiterleiten, abweisen oder löschen. Von der Anwendung "
        "angelegte Filter werden vor denen des Webmails ausgeführt. "
        "Ihre eigenen können übernommen werden.",
    ),
}


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("maximum", list(Permission))
def test_box_for_filters(language: str, maximum: Permission) -> None:
    html, _ = render(language, allow_filters=True, max_permission=maximum)
    boxes = Outline(html).find("input", type="checkbox")
    assert [box["id"] for box in boxes][-1] == "filters"  # after all levels
    assert len(boxes) == maximum + 1
    box = boxes[-1]
    assert (box["name"], box["value"]) == ("permission", "filters")
    assert "checked" not in box and box["aria-describedby"] == "filters-help"
    label, help_text = FILTERS[language]
    assert f'<label for="filters">{label}</label>' in html
    [shown] = re.findall(r'id="filters-help">(.*?)</p>', html)
    if maximum is Permission.SEND:
        shown = re.sub(r" (Together with|Zusammen mit) .*?\.(?= )", "", shown)
    assert shown == help_text
    [ticked] = Outline(render(allow_filters=True, filters=True)[0]).find("input", id="filters")
    assert "checked" in ticked


@pytest.mark.parametrize(
    ("language", "expected"),
    [
        (
            "en",
            "Together with “Send”, they can also answer mail automatically, even "
            "after the access has ended.",
        ),
        (
            "de",
            "Zusammen mit „Senden“ können sie auch automatisch antworten, auch "
            "nach dem Ende des Zugriffs.",
        ),
    ],
)
def test_help_for_filters_names_automatic_replies(language: str, expected: str) -> None:
    for maximum in Permission:  # only if there is a box "Send"
        html, _ = render(language, allow_filters=True, max_permission=maximum)
        [help_text] = re.findall(r'id="filters-help">(.*?)</p>', html)
        assert (expected in help_text) == (maximum is Permission.SEND)


@pytest.mark.parametrize(
    ("language", "sentence"),
    [
        (
            "en",
            "Filters made by the application come before those of the webmail. "
            "Yours can be taken over.",
        ),
        (
            "de",
            "Von der Anwendung angelegte Filter werden vor denen des Webmails ausgeführt. "
            "Ihre eigenen können übernommen werden.",
        ),
    ],
)
@pytest.mark.parametrize("maximum", list(Permission))
def test_help_for_filters_says_who_comes_first(
    language: str, sentence: str, maximum: Permission
) -> None:
    html, _ = render(language, allow_filters=True, max_permission=maximum)
    [help_text] = re.findall(r'id="filters-help">(.*?)</p>', html)
    assert help_text.endswith(sentence)
    html, _ = render(language, allow_filters=False, max_permission=maximum)
    assert sentence not in html


@pytest.mark.parametrize("allowed", [False, True])
@pytest.mark.parametrize(
    ("language", "title", "first"),
    [
        (
            "en",
            "This password also allows Sieve",
            "If this is the main password of your mailbox, do not use it here. Create an app "
            "password in mailcow instead.",
        ),
        (
            "de",
            "Dieses Passwort erlaubt auch Sieve",
            "Wenn dies das Hauptpasswort Ihres Postfachs ist, verwenden Sie es hier nicht. "
            "Erstellen Sie stattdessen in mailcow ein App-Passwort.",
        ),
    ],
)
def test_a_main_password_is_warned_about_first(
    language: str, title: str, first: str, allowed: bool
) -> None:
    """If POP3 is disabled, a main password looks like an app password with Sieve."""
    html, _ = render(language, reason="sieve_not_ticked", allow_filters=allowed)
    assert f"<h2>{title}</h2>\n<p>{first} " in html


@pytest.mark.parametrize(
    ("language", "title", "first", "tick"),
    [
        ("en", "This password also allows POP3", "If this is the main password", "Manage filters"),
        (
            "de",
            "Dieses Passwort erlaubt auch POP3",
            "Wenn dies das Hauptpasswort",
            "Filter verwalten",
        ),
    ],
)
@pytest.mark.parametrize("allowed", [True, False])
def test_refusal_for_pop3(language: str, title: str, first: str, tick: str, allowed: bool) -> None:
    html, response = render(language, reason="pop3_main_password", allow_filters=allowed)
    assert response.status_code == 200
    [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
    assert f"<h2>{title}</h2>\n<p>{first} " in summary
    assert (tick in summary) == allowed
    assert 'href="#password"' in summary


@pytest.mark.parametrize(
    ("language", "note"),
    [
        ("en", "A main password cannot be recognised in every case."),
        ("de", "Ein Hauptpasswort lässt sich nicht in jedem Fall erkennen."),
    ],
)
@pytest.mark.parametrize("reason", [None, "pop3_main_password", "bad_credentials"])
def test_page_always_says_that_not_every_main_password_is_recognised(
    language: str, note: str, reason: Reason | None
) -> None:
    for allowed in (True, False):
        html, _ = render(language, reason=reason, allow_filters=allowed)
        assert html.count(note) == 1


def test_without_filters_nothing_names_them() -> None:
    for language in ("en", "de"):
        html, _ = render(language)
        assert Outline(html).find("input", id="filters") == []
        assert "data-filters" not in html and "Sieve" not in html


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("maximum", list(Permission))
def test_help_for_the_password_names_sieve(language: str, maximum: Permission) -> None:
    html, _ = render(language, allow_filters=True, max_permission=maximum)
    [help_text] = re.findall(r'id="password-help">(.*?)</p>', html)
    assert "Sieve" in help_text and FILTERS[language][0] in help_text
    assert ("SMTP" in help_text) == (maximum is Permission.SEND)


@pytest.mark.parametrize(
    ("language", "suffix"), [("en", ", manage filters"), ("de", ", Filter verwalten")]
)
def test_button_names_the_filters(language: str, suffix: str) -> None:
    html, _ = render(language, allow_filters=True)
    [button] = Outline(html).find("button", id="allow")
    assert button["data-filters"] == suffix
    assert "b.dataset.filters" in html
    assert 'form.addEventListener("change"' not in html  # WebKit would drop clicks
    # The box for filters neither ticks a level nor is ticked by one.
    assert "f.checked=" not in html


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("allowed", [False, True])
def test_the_new_refusals_name_the_way_out(language: str, allowed: bool) -> None:
    html, _ = render(language, reason="sieve_not_ticked", allow_filters=allowed)
    [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
    assert "Sieve" in summary and "mailcow" in summary
    assert (FILTERS[language][0] in summary) == allowed  # no box, no advice to tick it
    html, _ = render(language, reason="sieve_not_allowed", allow_filters=True)
    [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
    assert "Sieve" in summary and "mailcow" in summary and FILTERS[language][0] in summary


@pytest.mark.parametrize("language", ["en", "de"])
def test_main_password_with_filters_does_not_advise_against_sieve(language: str) -> None:
    html, _ = render(language, reason="main_password", allow_filters=True, filters=True)
    [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
    assert "POP3" in summary and "Sieve" in summary
    old = {"en": "with only IMAP, plus SMTP", "de": "nur mit IMAP und zum Senden"}[language]
    assert old not in summary


@pytest.mark.parametrize(
    ("language", "without", "with_filters"),
    [
        ("en", "IMAP and SMTP,", "IMAP, SMTP and Sieve,"),
        ("de", "IMAP und SMTP,", "IMAP, SMTP und Sieve,"),
    ],
)
def test_app_password_for_sending_with_filters_needs_sieve(
    language: str, without: str, with_filters: str
) -> None:
    html, _ = render(language, reason="smtp_not_allowed", allow_filters=True, filters=True)
    [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
    assert with_filters in summary
    html, _ = render(language, reason="smtp_not_allowed", allow_filters=True)
    [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
    assert without in summary and "Sieve" not in summary


@pytest.mark.parametrize(
    ("language", "to_box", "to_password"),
    [
        ("en", "Go to “Manage filters”", "Enter the app password again"),
        ("de", "Zu „Filter verwalten“", "App-Passwort erneut eingeben"),
    ],
)
def test_a_missing_tick_is_marked_at_the_box(language: str, to_box: str, to_password: str) -> None:
    html, _ = render(language, reason="sieve_not_ticked", allow_filters=True)
    outline = Outline(html)
    assert f'<a href="#filters">{to_box}</a>' in html and 'href="#password"' not in html
    [box] = outline.find("input", id="filters")
    assert box["aria-invalid"] == "true"
    assert box["aria-describedby"] == "error filters-help"
    [password] = outline.find("input", id="password")
    assert "aria-invalid" not in password and password["aria-describedby"] == "password-help"
    # Without the box, the password is what has to change.
    html, _ = render(language, reason="sieve_not_ticked")
    [password] = Outline(html).find("input", id="password")
    assert f'<a href="#password">{to_password}</a>' in html
    assert password["aria-invalid"] == "true"


@pytest.mark.parametrize("reason", ["sieve_not_allowed", "main_password", "temporary", None])
def test_the_box_is_marked_only_for_a_missing_tick(reason: str | None) -> None:
    [box] = Outline(render(reason=reason, allow_filters=True)[0]).find("input", id="filters")
    assert "aria-invalid" not in box and box["aria-describedby"] == "filters-help"


# --- contacts

CONTACTS = {
    "en": {
        "contacts": "Read contacts",
        "contacts_help": "The application can search your address books and the address list of "
        "your domain. What it finds goes to its provider. This needs an app password that also "
        "allows DAV. <strong>DAV also opens your calendar.</strong> This add-on does not use it.",
        "may_contacts": ", read contacts",
        "password_help_contacts": "For “Read contacts”, also select DAV.",
        "dav_not_allowed": "This app password does not allow DAV",
        "dav_not_allowed_help": "“Read contacts” needs it. Nothing was stored. In mailcow, select "
        "DAV under “Allowed protocols” of the app password, or remove the tick at “Read "
        "contacts”.",
        "dav_not_allowed_link": "Enter the app password again",
        "contacts_unavailable": "No contacts for this mailbox",
        "contacts_unavailable_help": "This mail server offers no contacts for your mailbox. "
        "Nothing was stored. Remove the tick at “Read contacts” and sign in again. Mail works "
        "without it.",
        "contacts_unavailable_link": "Go to “Read contacts”",
    },
    "de": {
        "contacts": "Kontakte lesen",
        "contacts_help": "Die Anwendung kann Ihre Adressbücher und die Adressliste Ihrer Domain "
        "durchsuchen. Was sie findet, geht an ihren Anbieter. Dafür muss das App-Passwort auch "
        "DAV erlauben. <strong>DAV öffnet auch Ihren Kalender.</strong> Dieses Add-on nutzt ihn "
        "nicht.",
        "may_contacts": ", Kontakte lesen",
        "password_help_contacts": "Für „Kontakte lesen“ wählen Sie auch DAV.",
        "dav_not_allowed": "Dieses App-Passwort erlaubt kein DAV",
        "dav_not_allowed_help": "„Kontakte lesen“ benötigt es. Es wurde nichts gespeichert. "
        "Wählen Sie in mailcow unter „Zugelassene Protokolle“ des App-Passworts DAV, oder "
        "entfernen Sie das Häkchen bei „Kontakte lesen“.",
        "dav_not_allowed_link": "App-Passwort erneut eingeben",
        "contacts_unavailable": "Keine Kontakte für dieses Postfach",
        "contacts_unavailable_help": "Dieser Mailserver bietet für Ihr Postfach keine Kontakte. "
        "Es wurde nichts gespeichert. Entfernen Sie das Häkchen bei „Kontakte lesen“ und melden "
        "Sie sich erneut an. E-Mail funktioniert ohne.",
        "contacts_unavailable_link": "Zu „Kontakte lesen“",
    },
}


def summary_of(html: str) -> str:
    [summary] = re.findall(r'<div class="error".*?</div>', html, re.S)
    return str(summary)


@pytest.mark.parametrize("language", ["en", "de"])
def test_texts_for_contacts(language: str) -> None:
    texts = templates.TEXTS["en" if language == "en" else "de"]
    assert {key: texts[key] for key in CONTACTS[language]} == CONTACTS[language]


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("maximum", list(Permission))
@pytest.mark.parametrize("filters", [False, True])
def test_box_for_contacts(language: str, maximum: Permission, filters: bool) -> None:
    text = CONTACTS[language]
    html, _ = render(language, allow_contacts=True, allow_filters=filters, max_permission=maximum)
    outline = Outline(html)
    boxes = outline.find("input", type="checkbox")
    assert [box["id"] for box in boxes][-1 - filters :] == ["filters"] * filters + ["contacts"]
    box = boxes[-1]
    assert (box["name"], box["value"]) == ("permission", "contacts")
    assert "checked" not in box and box["aria-describedby"] == "contacts-help"
    assert f'<label for="contacts">{text["contacts"]}</label>' in html
    assert f'id="contacts-help">{text["contacts_help"]}</p>' in html
    [password_help] = re.findall(r'id="password-help">(.*?)</p>', html)
    assert password_help.endswith(f" {text['password_help_contacts']}")
    [button] = outline.find("button", id="allow")
    assert button["data-contacts"] == text["may_contacts"]
    [box] = Outline(render(allow_contacts=True, contacts=True)[0]).find("input", id="contacts")
    assert "checked" in box


def test_script_follows_the_box_for_contacts() -> None:
    html, response = render(allow_contacts=True, allow_filters=True)
    [script] = re.findall("<script>(.*?)</script>", html, re.S)
    assert 'c=document.getElementById("contacts")' in script
    filters_then_contacts = r"b\.dataset\.filters:\"\"\)\s*\+\(c&&c\.checked\?b\.dataset\.contacts"
    assert re.search(filters_then_contacts, script)
    assert "[o,s,f,c]" in script
    assert 'form.addEventListener("change"' not in script  # WebKit would drop clicks
    assert "c.checked=" not in script
    [digest] = hashes(html, "script")
    assert f"script-src 'sha256-{digest}'" in response.headers["content-security-policy"]


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize(
    "reason",
    [
        "smtp_not_allowed",
        "main_password",
        "pop3_main_password",
        "sieve_not_ticked",
        "sieve_not_allowed",
    ],
)
def test_errors_about_the_app_password_name_dav(language: str, reason: Reason) -> None:
    sentence = CONTACTS[language]["password_help_contacts"]
    changes: dict[str, Any] = {"reason": reason, "allow_contacts": True, "allow_filters": True}
    summary = summary_of(render(language, contacts=True, **changes)[0])
    assert f" {sentence}</p>" in summary
    assert sentence not in summary_of(render(language, **changes)[0])


@pytest.mark.parametrize("language", ["en", "de"])
def test_refusals_of_contacts(language: str) -> None:
    text = CONTACTS[language]
    html, response = render(language, reason="dav_not_allowed", allow_contacts=True, contacts=True)
    summary = summary_of(html)
    assert response.status_code == 200
    assert f"<h2>{text['dav_not_allowed']}</h2>\n<p>{text['dav_not_allowed_help']}</p>" in summary
    assert f'<a href="#password">{text["dav_not_allowed_link"]}</a>' in summary
    [box] = Outline(html).find("input", id="contacts")
    assert "aria-invalid" not in box

    html, response = render(
        language, reason="contacts_unavailable", allow_contacts=True, contacts=True
    )
    summary = summary_of(html)
    outline = Outline(html)
    assert response.status_code == 200
    assert f"<p>{text['contacts_unavailable_help']}</p>" in summary
    assert f'<a href="#contacts">{text["contacts_unavailable_link"]}</a>' in summary
    [box] = outline.find("input", id="contacts")
    assert box["aria-invalid"] == "true"
    assert box["aria-describedby"] == "error contacts-help"
    [password] = outline.find("input", id="password")
    assert "aria-invalid" not in password and password["aria-describedby"] == "password-help"


@pytest.mark.parametrize(
    ("language", "expected"),
    [("en", "only read, read contacts"), ("de", "nur lesen, Kontakte lesen")],
)
def test_page_after_the_signin_names_contacts(language: str, expected: str) -> None:
    grant = Grant(Permission.READ, contacts=True)
    response = return_page(request(language), "https://a.example/cb", "a.example", False, grant)
    assert f"{expected}</p>" in bytes(response.body).decode()


def test_without_contacts_the_page_is_that_of_0_4_0_plus_two_hints() -> None:
    """Byte for byte, headers included. The baseline: v0.4.0 plus these two hints.

    The hint changes the pages with the box for filters, and the note about main passwords all
    sign-in pages, so the digest was made again for each, and again for the headings that group
    the boxes since 0.6.0.
    """
    digest = hashlib.sha256()

    def add(response: Any) -> None:
        start = repr((response.status_code, response.raw_headers)).encode()
        digest.update(start + bytes(response.body))

    reasons = (
        *(None, "busy", "bad_credentials", "smtp_not_allowed", "main_password"),
        *("sieve_not_allowed", "sieve_not_ticked", "temporary", "certificate"),
    )
    for language in ("en", "de"):
        for maximum in Permission:
            for allow_filters in (False, True):
                for filters in (False, True):
                    for reason in reasons:
                        shown = page(
                            max_permission=maximum,
                            reason=reason,
                            allow_filters=allow_filters,
                            filters=filters,
                        )
                        add(shown.response(request(language)))
        for permission in Permission:
            for filters in (False, True):
                url, host = "https://app.example.com/cb", "app.example.com"
                grant = Grant(permission, filters)
                add(return_page(request(language), url, host, False, grant))
    assert digest.hexdigest() == "5b468bafe26496cbcdd8501dbd449504ccc646b35edb149a535c03185ba4fd7e"


# --- the critical rights

CRITICAL: dict[str, dict[str, str]] = {
    "en": {
        "forward": "Filters may forward mail to others",
        "delete": "Filters may delete or reject mail",
        "shared": "Move mail into and out of shared folders",
        "may_forward": ", forward mail by filters",
        "may_delete": ", delete mail by filters",
        "may_shared": ", use shared folders",
    },
    "de": {
        "forward": "Filter dürfen E-Mails an andere weiterleiten",
        "delete": "Filter dürfen E-Mails löschen oder abweisen",
        "shared": "E-Mails in geteilte Ordner und aus ihnen verschieben",
        "may_forward": ", E-Mails per Filter weiterleiten",
        "may_delete": ", E-Mails per Filter löschen",
        "may_shared": ", geteilte Ordner nutzen",
    },
}
ALL_CRITICAL: dict[str, Any] = {
    "allow_filters": True,
    "allow_forward": True,
    "allow_delete": True,
    "allow_shared": True,
}


def test_the_titles_are_those_of_the_capability_hint() -> None:
    for right in ("forward", "delete"):
        assert f"'{templates.TEXTS['en'][right]}'" in filter_tools._CRITICAL


@pytest.mark.parametrize("language", ["en", "de"])
def test_boxes_for_the_critical_rights(language: str) -> None:
    text = CRITICAL[language]
    html, _ = render(language, allow_contacts=True, **ALL_CRITICAL)
    outline = Outline(html)
    boxes = outline.find("input", type="checkbox")
    ids = [box["id"] for box in boxes]
    assert ids == [
        "read",
        "organise",
        "shared",
        "send",
        "filters",
        "forward",
        "delete",
        "contacts",
    ]
    for name in ("forward", "delete", "shared"):
        [box] = outline.find("input", id=name)
        assert (box["name"], box["value"]) == ("permission", name)
        assert "checked" not in box and box["aria-describedby"] == f"{name}-help"
        assert f'<label for="{name}">{text[name]}</label>' in html
        assert templates.TEXTS["en" if language == "en" else "de"][f"{name}_help"] in html
        [button] = outline.find("button", id="allow")
        assert button[f"data-{name}"] == text[f"may_{name}"]
    assert html.count('class="choice sub"') == 3
    [targets] = outline.find("textarea", name="forward_to")
    assert targets["id"] == "forward_to"
    assert outline.find("label", **{"for": "forward_to"})
    assert ' style="' not in html


@pytest.mark.parametrize(
    ("changes", "absent"),
    [
        ({"allow_forward": False}, {"forward"}),
        ({"allow_delete": False}, {"delete"}),
        ({"allow_shared": False}, {"shared"}),
        ({"allow_filters": False}, {"forward", "delete"}),
        ({"max_permission": Permission.READ}, {"shared"}),
    ],
)
def test_boxes_that_are_not_offered(changes: dict[str, Any], absent: set[str]) -> None:
    html, _ = render(**(ALL_CRITICAL | changes))
    ids = {box["id"] for box in Outline(html).find("input", type="checkbox")}
    assert ids & {"forward", "delete", "shared"} == {"forward", "delete", "shared"} - absent
    assert ('name="forward_to"' in html) == ("forward" not in absent)
    for name in absent:
        assert f"data-{name}=" not in html


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("maximum", list(Permission))
def test_help_for_filters_allows_for_the_boxes_below(language: str, maximum: Permission) -> None:
    never = {
        "en": "forward, reject or delete mail.",
        "de": "Die Filter können keine",
    }[language]
    unless = {"en": "mail unless you allow it below", "de": "Ohne eine Erlaubnis darunter"}[
        language
    ]
    for offered in ({"allow_forward": True}, {"allow_delete": True}):
        html, _ = render(language, allow_filters=True, max_permission=maximum, **offered)
        [help_text] = re.findall(r'id="filters-help">(.*?)</p>', html)
        assert unless in help_text and never not in help_text
    html, _ = render(language, allow_filters=True, max_permission=maximum)
    [help_text] = re.findall(r'id="filters-help">(.*?)</p>', html)
    assert never in help_text and unless not in help_text


def test_ticks_and_targets_are_kept() -> None:
    html, _ = render(
        filters=True,
        forward=True,
        delete=True,
        shared=True,
        forward_to=EVIL,
        **ALL_CRITICAL,
    )
    boxes = Outline(html).find("input", type="checkbox")
    assert {box["id"] for box in boxes if "checked" in box} >= {"forward", "delete", "shared"}
    assert "<script>alert" not in html
    [shown] = re.findall(r"<textarea[^>]*>\n(.*?)</textarea>", html, re.S)
    assert shown == escape(EVIL)
    assert html.count(escape(EVIL)) == 1


@pytest.mark.parametrize("language", ["en", "de"])
def test_a_missing_target_is_marked_at_the_box(language: str) -> None:
    html, response = render(
        language, reason="forward_target", filters=True, forward=True, **ALL_CRITICAL
    )
    outline = Outline(html)
    assert response.status_code == 200
    assert 'href="#forward"' in summary_of(html)
    [box] = outline.find("input", id="forward")
    assert box["aria-invalid"] == "true"
    assert box["aria-describedby"] == "error forward-help"
    [targets] = outline.find("textarea", id="forward_to")
    assert targets["aria-invalid"] == "true"
    [password] = outline.find("input", id="password")
    assert "aria-invalid" not in password


@pytest.mark.parametrize("contacts", [False, True])
def test_script_and_style_for_the_critical_rights(contacts: bool) -> None:
    html, response = render(allow_contacts=contacts, **ALL_CRITICAL)
    [script] = re.findall("<script>(.*?)</script>", html, re.S)
    for name in ("forward", "delete", "shared"):
        assert f'getElementById("{name}")' in script and f"b.dataset.{name}" in script
    assert "[[w,f],[d,f],[h,o]]" in script
    assert f"[o,s,f,w,d,h{',c' if contacts else ''}]" in script
    assert 'form.addEventListener("change"' not in script
    policy = response.headers["content-security-policy"]
    [digest], [style] = hashes(html, "script"), hashes(html, "style")
    assert f"script-src 'sha256-{digest}'" in policy and f"style-src 'sha256-{style}'" in policy


@pytest.mark.parametrize("language", ["en", "de"])
def test_page_after_the_signin_names_the_critical_rights(language: str) -> None:
    text = CRITICAL[language]
    grant = Grant(
        Permission.ORGANISE,
        True,
        forward=True,
        delete=True,
        shared=True,
        forward_to=("secret@b.example",),
    )
    response = return_page(request(language), "https://a.example/cb", "a.example", False, grant)
    html = bytes(response.body).decode()
    filters_text = templates.TEXTS["en" if language == "en" else "de"]["may_filters"]
    assert (
        f"{text['may_shared']}{filters_text}{text['may_forward']}{text['may_delete']}</p>" in html
    )
    assert "secret@b.example" not in html


# --- writing contacts

WRITE = {
    "en": {
        "write": "Write contacts",
        "write_help": "The application can create contacts and change their details in your own "
        "address books, and add e-mail addresses. It cannot touch your domain's address list or "
        "books shared by others. What you tick below also lets it change or remove an existing "
        "e-mail address, or delete a contact — a changed address can send your later mail "
        "elsewhere, so the application should show you every change before it makes it.",
        "write_address": "Change or remove an existing e-mail address",
        "write_address_help": "<strong>A changed address can send your later mail "
        "elsewhere.</strong> Without this tick, existing addresses stay as they are, and new ones "
        "can still be added.",
        "write_delete": "Delete a contact",
        "write_delete_help": "<strong>A deleted contact may be lost for good.</strong>",
        "may_write": ", write contacts",
        "may_write_address": ", change or remove an existing e-mail address",
        "may_write_delete": ", delete contacts",
    },
    "de": {
        "write": "Kontakte anlegen und ändern",
        "write_help": "Die Anwendung kann in Ihren eigenen Adressbüchern Kontakte anlegen, ihre "
        "Angaben ändern und E-Mail-Adressen hinzufügen. Die Adressliste Ihrer Domain und "
        "Adressbücher, die andere geteilt haben, kann sie nicht ändern. Mit den Häkchen darunter "
        "darf sie auch eine vorhandene E-Mail-Adresse ändern oder entfernen oder einen Kontakt "
        "löschen. Eine geänderte Adresse kann Ihre späteren E-Mails an andere leiten, deshalb "
        "sollte die Anwendung Ihnen jede Änderung zeigen, bevor sie sie vornimmt.",
        "write_address": "Eine vorhandene E-Mail-Adresse ändern oder entfernen",
        "write_address_help": "<strong>Eine geänderte Adresse kann Ihre späteren E-Mails an "
        "andere leiten.</strong> Ohne dieses Häkchen bleiben vorhandene Adressen, wie sie sind; "
        "neue können trotzdem hinzugefügt werden.",
        "write_delete": "Einen Kontakt löschen",
        "write_delete_help": "<strong>Ein gelöschter Kontakt kann endgültig verloren "
        "sein.</strong>",
        "may_write": ", Kontakte anlegen und ändern",
        "may_write_address": ", eine vorhandene E-Mail-Adresse ändern oder entfernen",
        "may_write_delete": ", Kontakte löschen",
    },
}
ALL_WRITE: dict[str, Any] = {
    "allow_contacts": True,
    "allow_write": True,
    "allow_write_address": True,
    "allow_write_delete": True,
}
WRITE_BOXES = ("write", "write_address", "write_delete")


@pytest.mark.parametrize("language", ["en", "de"])
def test_boxes_for_writing_contacts(language: str) -> None:
    text = WRITE[language]
    html, _ = render(language, allow_filters=True, **ALL_WRITE)
    outline = Outline(html)
    ids = [box["id"] for box in outline.find("input", type="checkbox")]
    assert ids[-4:] == ["contacts", *WRITE_BOXES]
    for name in WRITE_BOXES:
        [box] = outline.find("input", id=name)
        assert (box["name"], box["value"]) == ("permission", name)
        assert "checked" not in box and box["aria-describedby"] == f"{name}-help"
        assert f'<label for="{name}">{text[name]}</label>' in html
        assert f'id="{name}-help">{text[f"{name}_help"]}</p>' in html
    [button] = outline.find("button", id="allow")
    for name in WRITE_BOXES:
        assert button[f"data-{name}"] == text[f"may_{name}"]
    # Only the two below "write" are indented, and the style for that is there.
    assert html.count('class="choice sub"') == 2
    assert ".choice.sub{" in html


@pytest.mark.parametrize(
    "changes", [{"allow_write": False}, {"allow_contacts": False}], ids=["write", "contacts"]
)
def test_no_boxes_for_writing_contacts(changes: dict[str, Any]) -> None:
    html, _ = render(**(ALL_WRITE | changes))
    ids = {box["id"] for box in Outline(html).find("input", type="checkbox")}
    assert not ids & set(WRITE_BOXES)
    assert "data-write=" not in html and 'getElementById("write' not in html
    assert ".choice.sub{" not in html


def test_ticks_for_writing_contacts_are_kept() -> None:
    html, _ = render(contacts=True, write=True, write_address=True, write_delete=True, **ALL_WRITE)
    boxes = Outline(html).find("input", type="checkbox")
    assert {box["id"] for box in boxes if "checked" in box} >= {"contacts", *WRITE_BOXES}


@pytest.mark.parametrize("critical", [False, True])
def test_script_for_writing_contacts(critical: bool) -> None:
    html, response = render(**(ALL_WRITE | (ALL_CRITICAL if critical else {})))
    [script] = re.findall("<script>(.*?)</script>", html, re.S)
    for name in WRITE_BOXES:
        assert f'getElementById("{name}")' in script
    assert "[[v,c],[a,v],[a,c],[r,v],[r,c]]" in script
    assert 'v&&v.checked?b.dataset.write:""' in script
    assert (
        '+(a&&a.checked?b.dataset.write_address:"")+(r&&r.checked?b.dataset.write_delete:"")'
        in script
    )
    assert f"[o,s,f,{'w,d,h,' if critical else ''}c,v,a,r]" in script
    policy = response.headers["content-security-policy"]
    [digest], [style] = hashes(html, "script"), hashes(html, "style")
    assert f"script-src 'sha256-{digest}'" in policy and f"style-src 'sha256-{style}'" in policy


@pytest.mark.parametrize("language", ["en", "de"])
def test_page_after_the_signin_names_writing_contacts(language: str) -> None:
    grant = Grant(Permission.READ, contacts=True, write=True)
    response = return_page(request(language), "https://a.example/cb", "a.example", False, grant)
    expected = templates.TEXTS["en" if language == "en" else "de"]["may_contacts"]
    assert f"{expected}{WRITE[language]['may_write']}</p>" in bytes(response.body).decode()


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize(
    "nested",
    [(), ("write_address",), ("write_delete",), ("write_address", "write_delete")],
    ids=["base", "address", "delete", "both"],
)
def test_page_after_the_signin_names_each_right_to_write(
    language: str, nested: tuple[str, ...]
) -> None:
    grant = Grant(Permission.READ, contacts=True, write=True, **dict.fromkeys(nested, True))
    response = return_page(request(language), "https://a.example/cb", "a.example", False, grant)
    text = WRITE[language]
    html = bytes(response.body).decode()
    named = "".join(text[f"may_{name}"] for name in ("write", *nested))
    assert f"{named}</p>" in html
    for name in ("write_address", "write_delete"):
        assert (text[f"may_{name}"] in html) == (name in nested)


CALENDAR_BOXES = ["calendar", "calendar_write", "calendar_shared", "calendar_invite"]
ALL_CALENDAR: dict[str, Any] = {
    "allow_calendar": True,
    "allow_calendar_write": True,
    "allow_calendar_shared": True,
    "allow_calendar_invite": True,
}


@pytest.mark.parametrize("language", ["en", "de"])
def test_boxes_for_calendars(language: str) -> None:
    text = TEXTS[language]  # type: ignore[index]
    html, response = render(language, **ALL_CALENDAR)
    outline = Outline(html)
    ids = [box["id"] for box in outline.find("input", type="checkbox")]
    assert ids[-4:] == CALENDAR_BOXES
    [button] = outline.find("button", id="allow")
    for name in CALENDAR_BOXES:
        [box] = outline.find("input", id=name)
        assert (box["name"], box["value"]) == ("permission", name)
        assert "checked" not in box
        assert button[f"data-{name}"] == text[f"may_{name}"]
        assert f'id="{name}-help">{text[f"{name}_help"]}</p>' in html
    assert html.count('class="choice sub"') == 2 and ".choice.sub{" in html
    [script] = re.findall("<script>(.*?)</script>", html, re.S)
    assert "[[kw,k],[ks,kw],[ks,k],[ki,kw],[ki,k],[ki,s],[ki,o]]" in script
    [digest], [style] = hashes(html, "script"), hashes(html, "style")
    policy = response.headers["content-security-policy"]
    assert f"script-src 'sha256-{digest}'" in policy and f"style-src 'sha256-{style}'" in policy
    assert text["password_help_calendar"] in html


@pytest.mark.parametrize(
    ("changes", "offered"),
    [
        ({"allow_calendar": False}, []),
        ({"allow_calendar_write": False}, ["calendar"]),
        ({"allow_calendar_shared": False}, ["calendar", "calendar_write", "calendar_invite"]),
        ({"allow_calendar_invite": False}, CALENDAR_BOXES[:3]),
        ({"max_permission": Permission.ORGANISE}, CALENDAR_BOXES[:3]),
    ],
)
def test_calendar_boxes_that_are_not_offered(changes: dict[str, Any], offered: list[str]) -> None:
    html, _ = render(**(ALL_CALENDAR | changes))
    boxes = Outline(html).find("input", type="checkbox")
    assert [box["id"] for box in boxes if str(box["id"]).startswith("calendar")] == offered
    for name in set(CALENDAR_BOXES) - set(offered):
        assert f"data-{name}=" not in html and f'getElementById("{name}")' not in html


def test_calendar_ticks_are_kept_and_named_after_the_signin() -> None:
    ticks: dict[str, Any] = dict.fromkeys(CALENDAR_BOXES, True)
    html, _ = render(**ALL_CALENDAR, **ticks)
    boxes = Outline(html).find("input", type="checkbox")
    assert {box["id"] for box in boxes if "checked" in box} >= set(CALENDAR_BOXES)
    grant = Grant(Permission.SEND, calendar="write", calendar_shared=True, calendar_invite=True)
    response = return_page(request(), "https://x.example/cb", "x.example", False, grant)
    body = bytes(response.body).decode()
    for name in CALENDAR_BOXES:
        assert TEXTS["en"][f"may_{name}"] in body


def test_contacts_help_no_longer_denies_the_calendar() -> None:
    unused = "This add-on does not use it."
    assert unused in render(allow_contacts=True)[0]
    assert unused not in render(allow_contacts=True, **ALL_CALENDAR)[0]


@pytest.mark.parametrize("reason", ["dav_not_allowed", "contacts_unavailable"])
def test_refusals_name_the_box_for_calendars(reason: Reason) -> None:
    html, _ = render(reason=reason, calendar=True, **ALL_CALENDAR)
    assert "Read calendars" in html.partition("</div>")[0]
    if reason == "contacts_unavailable":
        assert 'href="#calendar"' in html


def groups(html: str) -> dict[str, list[str]]:
    """Return the boxes under each heading of the permissions, by the heading."""
    fieldset = html.split("<fieldset>")[1].split("</fieldset>")[0]
    found = {}
    for part in fieldset.split('<div class="group" role="group"')[1:]:
        [heading] = re.findall(r'<h3 id="group-\w+">([^<]+)</h3>', part)
        found[heading] = re.findall(r'type="checkbox" id="(\w+)"', part)
    return found


@pytest.mark.parametrize(
    ("language", "headings"),
    [
        ("en", ("Mail", "Filters", "Contacts", "Calendar")),
        ("de", ("E-Mail", "Filter", "Kontakte", "Kalender")),
    ],
)
def test_boxes_are_grouped_by_what_they_are_about(language: str, headings: tuple[str, ...]) -> None:
    html, _ = render(
        language,
        allow_filters=True,
        allow_forward=True,
        allow_delete=True,
        allow_shared=True,
        allow_contacts=True,
        allow_write=True,
        allow_write_address=True,
        allow_write_delete=True,
        allow_calendar=True,
        allow_calendar_write=True,
        allow_calendar_shared=True,
    )
    mail, filters, contacts, calendar = headings
    assert groups(html) == {
        mail: ["read", "organise", "shared", "send"],
        filters: ["filters", "forward", "delete"],
        contacts: ["contacts", "write", "write_address", "write_delete"],
        calendar: ["calendar", "calendar_write", "calendar_shared"],
    }


def test_no_heading_without_a_box() -> None:
    assert list(groups(render()[0])) == ["Mail"]
