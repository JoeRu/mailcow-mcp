"""The sign-in page over HTTP, together with the real OAuth endpoints."""

import html
import json
import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, get_args
from urllib.parse import urlencode

import pytest
from oauth_server import CALLBACK, ORIGIN, PASSWORD, URL, events, query
from signin_site import IP, MAILBOX, SAME, Site, check_headers, returned, ticked, token_in
from starlette.testclient import TestClient

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.oauth.browser import cookie_name
from mailcow_mcp.oauth.forms import Parameters
from mailcow_mcp.signin.method import FailureReason, Reason
from mailcow_mcp.signin.page import _grant

type Capture = pytest.CaptureFixture[str]


@pytest.fixture
def site(tmp_path: Path) -> Iterator[Site]:
    site = Site(tmp_path)
    with site.http:
        yield site
    site.store.close()


# --- the whole flow


@pytest.mark.parametrize(
    ("ticks", "permission"),
    [
        ([], Permission.READ),
        (["organise"], Permission.ORGANISE),
        (["organise", "send"], Permission.SEND),
        (["send"], Permission.SEND),  # without JavaScript, organise may be missing
    ],
)
def test_from_authorization_to_a_working_token(
    ticks: list[str], permission: Permission, site: Site, capsys: Capture
) -> None:
    path, token, verifier = site.open()
    answer = site.submit(path, token, mailbox="  User@Example.ORG ", permission=ticks)
    location = returned(answer)
    assert location.startswith(f"{CALLBACK}?")
    assert "<strong>app.example.com</strong>" in answer.text and ">Continue</a>" in answer.text
    values = query(location)
    assert (values["state"], values["iss"]) == ("st&te=ü", URL)
    assert site.http.cookies.get(cookie_name(path.partition("=")[2])) is None

    tokens = site.redeem(values["code"], verifier).json()
    assert tokens["scope"] == " ".join(permission.scopes)
    assert site.alive(tokens)
    credentials = site.provider.credentials(tokens["access_token"])
    assert (credentials.mailbox, credentials.password) == (MAILBOX, PASSWORD)
    assert site.method.calls == [(MAILBOX, PASSWORD, permission, IP)]
    assert events(capsys) == [{"event": "signin_ok", "ip": IP, "mailbox": MAILBOX}]
    # It cannot be used again.
    assert site.submit(path, token).status_code == 404


def test_cancel(site: Site) -> None:
    path, token, _ = site.open()
    answer = site.http.post(path, data={"csrf": token, "cancel": "1"}, headers=SAME)
    values = query(returned(answer))
    assert (values["error"], values["state"], values["iss"]) == ("access_denied", "st&te=ü", URL)
    assert site.method.calls == []
    assert site.rows("pending") == site.rows("connections") == 0


# --- the page


def test_defaults_and_what_is_shown(site: Site) -> None:
    path, _, _ = site.open()
    answer = site.http.get(path)
    check_headers(answer)
    assert ticked(answer.text) == {"organise"}
    assert re.search(r'id="read" checked disabled', answer.text)
    assert "<strong>app.example.com</strong>" in answer.text
    assert "form-action 'self';" in answer.headers["content-security-policy"]
    # The other warning is for clients that registered themselves.
    assert "It is not known who runs" not in answer.text and "not who runs it" in answer.text


def test_get_changes_nothing(site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    before = site.store.get_pending(path.partition("=")[2])
    params = {"csrf": token, "cancel": "1", "mailbox": MAILBOX, "password": PASSWORD}
    query_string = "&".join(f"{k}={v}" for k, v in params.items())
    for method in ("GET", "HEAD"):
        assert site.http.request(method, f"{path}&{query_string}").status_code == 200
    assert site.store.get_pending(path.partition("=")[2]) == before
    assert site.method.calls == [] and events(capsys) == []


def test_registered_client(site: Site) -> None:
    name = "<script>alert(1)</script>\"'&"
    uris = ["http://127.0.0.1/cb"]
    client_id = site.register(client_name=name, redirect_uris=uris).json()["client_id"]
    path, token, _ = site.open(client_id=client_id, redirect_uri="http://127.0.0.1:51234/cb")
    for answer in (site.http.get(path), site.submit(path, token, mailbox="x")):
        assert name not in answer.text and "<script>alert" not in answer.text
        assert html.escape(name) in answer.text
        assert "an application on this computer" in answer.text
        assert "just started this connection yourself" in answer.text
        assert "form-action 'self';" in answer.headers["content-security-policy"]


def test_german(site: Site) -> None:
    site.http.headers["Accept-Language"] = "de-DE,de;q=0.9,en;q=0.5"
    path, token, _ = site.open()
    site.method.reason = "bad_credentials"
    for answer in (site.http.get(path), site.submit(path, token)):
        assert "Zugriff erlauben" in answer.text
        assert answer.headers["content-language"] == "de"
    assert "Anmeldung fehlgeschlagen" in answer.text
    assert "nicht mehr gültig" in site.http.get("/mcp/signin").text


@pytest.mark.parametrize("maximum", [Permission.READ, Permission.ORGANISE])
def test_permissions_above_the_maximum(
    maximum: Permission, tmp_path: Path, capsys: Capture
) -> None:
    site = Site(tmp_path, max_permission=maximum)
    with site.http:
        path, token, verifier = site.open()
        page = site.http.get(path).text
        assert 'value="send"' not in page
        assert ('value="organise"' in page) == (maximum >= Permission.ORGANISE)
        for ticks in (["send"], ["organise", "send"], ["all"], ["READ"]):
            answer = site.submit(path, token, permission=ticks)
            assert answer.status_code == 400
            check_headers(answer)
            assert events(capsys) == [
                {"event": "request_rejected", "ip": IP, "reason": "permission_refused"}
            ]
        assert site.method.calls == [] and site.rows("connections") == 0
        # The sign-in is still usable.
        code = query(returned(site.submit(path, token)))["code"]
        assert site.redeem(code, verifier).json()["scope"] == "mail:read"
    site.store.close()


# --- failed attempts


@pytest.mark.parametrize(
    ("reason", "status", "text"),
    [
        ("bad_credentials", 403, "Sign-in failed"),
        ("smtp_not_allowed", 200, "cannot send mail"),
        ("main_password", 200, "allows too much"),
        ("sieve_not_ticked", 200, "also allows Sieve"),
        ("sieve_not_allowed", 200, "does not allow Sieve"),
        ("pop3_main_password", 200, "also allows POP3"),
        ("dav_not_allowed", 200, "does not allow DAV"),
        ("contacts_unavailable", 200, "No contacts for this mailbox"),
        ("temporary", 200, "did not answer in time"),
        ("certificate", 200, "did not answer in time"),
    ],
)
def test_failed_attempt_can_be_repeated(
    reason: Reason, status: int, text: str, site: Site, capsys: Capture
) -> None:
    path, token, verifier = site.open()
    capsys.readouterr()  # the client's document was fetched
    site.method.reason = reason
    answer = site.submit(path, token, mailbox=" User@example.org", permission=["send"])
    assert answer.status_code == status
    assert text in answer.text
    check_headers(answer)
    assert "set-cookie" not in answer.headers
    assert PASSWORD not in answer.text
    assert 'value=" User@example.org"' in answer.text
    assert ticked(answer.text) == {"organise", "send"}
    line = capsys.readouterr().out
    assert re.fullmatch(
        rf'{{"event":"signin_failed","ip":"{IP}","mailbox":"{MAILBOX}","reason":"{reason}",'
        r'"time":"[^"]*"}\n',
        line,
    )
    assert site.rows("connections") == 0 and site.rows("pending") == 1

    site.method.reason = None
    answer = site.submit(path, token_in(answer.text))
    assert site.redeem(query(returned(answer))["code"], verifier).status_code == 200
    assert [event["event"] for event in events(capsys)] == ["signin_ok"]


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"mailbox": "user*master@example.org"}, "invalid_address"),
        ({"mailbox": "someone else"}, "invalid_address"),
        ({"mailbox": "a\nb@example.org"}, "invalid_address"),
        ({"mailbox": None}, "invalid_address"),
        ({"password": None}, "invalid_password"),
        ({"password": ""}, "invalid_password"),
        ({"password": "a\0b"}, "invalid_password"),
        ({"password": "x" * 501}, "invalid_password"),
    ],
)
def test_impossible_credentials_look_like_wrong_ones(
    fields: dict[str, str | None], reason: str, site: Site, capsys: Capture
) -> None:
    path, token, _ = site.open()
    site.method.reason = "bad_credentials"
    wrong = site.submit(path, token)
    capsys.readouterr()
    site.method.calls.clear()
    answer = site.submit(path, token, **fields)
    assert answer.status_code == wrong.status_code == 403

    def without_value(page: str) -> str:
        return re.sub(r'value="[^"]*" aria-invalid', "", page)

    assert without_value(answer.text) == without_value(wrong.text)
    assert site.method.calls == []
    [event] = events(capsys)
    expected = {"event": "signin_failed", "ip": IP, "reason": reason}
    if reason == "invalid_password":
        expected["mailbox"] = MAILBOX
    assert event == expected


def test_signin_that_ends_during_the_checks(site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    pending = path.partition("=")[2]
    site.method.meanwhile = lambda: site.store.take_pending(pending)
    answer = site.submit(path, token)
    assert answer.status_code == 404 and "no longer valid" in answer.text
    assert events(capsys) == [
        {"event": "signin_failed", "ip": IP, "mailbox": MAILBOX, "reason": "signin_expired"}
    ]
    assert site.rows("connections") == 0


def test_registration_that_ends_during_the_checks(site: Site, capsys: Capture) -> None:
    client_id = site.register().json()["client_id"]
    path, token, _ = site.open(client_id=client_id)
    events(capsys)  # the registration

    def later() -> None:
        with sqlite3.connect(site.path) as db:
            db.execute("DELETE FROM clients")
        db.close()

    site.method.meanwhile = later
    answer = site.submit(path, token)
    assert answer.status_code == 400
    check_headers(answer)
    assert "max-age=0" in answer.headers["set-cookie"].lower()  # the sign-in is used up
    assert events(capsys) == [
        {"event": "signin_failed", "ip": IP, "mailbox": MAILBOX, "reason": "client_unknown"}
    ]


def test_store_that_fails(site: Site, monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    path, token, _ = site.open()

    def fail(*_: object) -> None:
        raise sqlite3.OperationalError("secret")

    monkeypatch.setattr(site.store, "create_connection", fail)
    answer = site.submit(path, token)
    assert answer.status_code == 503 and "secret" not in answer.text
    assert [event["reason"] for event in events(capsys)] == ["storage_unavailable"]
    path, _, _ = site.open()
    monkeypatch.setattr(site.store, "get_pending", fail)
    answer = site.http.get(path)
    assert answer.status_code == 503
    check_headers(answer)
    assert events(capsys) == [
        {"event": "oauth_rejected", "ip": IP, "reason": "storage_unavailable"}
    ]


def test_store_that_fails_before_the_signin_is_used(
    site: Site, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    """The user can submit the form again, so the browser must keep the cookie."""
    path, token, _ = site.open()
    load = site.store.get_pending
    calls = []

    def fail_second(pending_id: str) -> str | None:
        calls.append(pending_id)
        if len(calls) == 2:  # the first is the look at the request
            raise sqlite3.OperationalError("secret")
        return load(pending_id)

    monkeypatch.setattr(site.store, "get_pending", fail_second)
    answer = site.submit(path, token)
    assert answer.status_code == 503 and "set-cookie" not in answer.headers
    assert site.method.calls == []
    assert [event["reason"] for event in events(capsys)] == ["storage_unavailable"]
    returned(site.submit(path, token))


# --- requests that are not accepted


def request_rejected(reason: str) -> list[dict[str, Any]]:
    return [{"event": "request_rejected", "ip": IP, "reason": reason}]


def test_expired_and_foreign_signins_look_the_same(site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    stranger = site.browser()
    answers = [
        stranger.get(path),
        stranger.get(path, headers={"Cookie": f"{cookie_name(path.partition('=')[2])}=x"}),
        site.http.get("/mcp/signin"),
        site.http.get("/mcp/signin?id=%00"),
    ]
    assert events(capsys) == []
    answers.append(stranger.post(path, data={"csrf": token}, headers=SAME))
    assert events(capsys) == request_rejected("signin_unknown")
    site.clock.now += 600
    answers += [site.http.get(path), site.submit(path, token)]
    for answer in answers:
        assert answer.status_code == 404
        assert answer.text == answers[0].text
        assert "set-cookie" not in answer.headers
        check_headers(answer)
    assert "no longer valid" in answers[0].text
    assert site.method.calls == []


def test_csrf_token(site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    _, foreign, _ = site.open()
    for wrong in (None, "", "x", foreign, token[:-1]):
        for extra in ({}, {"cancel": "1"}):
            answer = site.submit(path, wrong, **extra)
            assert answer.status_code == 403
            check_headers(answer)
            assert events(capsys) == request_rejected("csrf_failed")
    assert site.method.calls == [] and site.rows("pending") == 2
    assert returned(site.submit(path, token))


@pytest.mark.parametrize(
    ("headers", "accepted"),
    [
        ({"Origin": ORIGIN}, True),
        # Browsers send null here, because the page has the policy no-referrer.
        ({"Origin": "null", "Sec-Fetch-Site": "same-origin"}, True),
        ({"Sec-Fetch-Site": "same-origin"}, True),
        # Older browsers send less; then the CSRF token decides.
        ({}, True),
        ({"Origin": "null"}, True),
        ({"Origin": ORIGIN, "Sec-Fetch-Site": "cross-site"}, False),
        ({"Origin": "null", "Sec-Fetch-Site": "same-site"}, False),
        ({"Origin": "null", "Sec-Fetch-Site": "cross-site"}, False),
        ({"Sec-Fetch-Site": "none"}, False),
        ({"Sec-Fetch-Site": ""}, False),
        ({"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"}, False),
        ({"Origin": "http://mail.example.org"}, False),
        ({"Origin": f"{ORIGIN}:8443"}, False),
        ({"Origin": f"{ORIGIN}.evil.example"}, False),
        ({"Origin": ""}, False),
    ],
)
def test_origin(headers: dict[str, str], accepted: bool, site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    for data in ({"mailbox": MAILBOX, "password": PASSWORD}, {"cancel": "1"}):
        answer = site.http.post(path, data={"csrf": token} | data, headers=headers)
        if accepted:
            assert returned(answer)
            break
        assert answer.status_code == 403
        check_headers(answer)
        assert events(capsys) == request_rejected("origin_refused")
    assert bool(site.method.calls) == accepted
    if accepted:  # the token is still needed
        path, _, _ = site.open()
        assert site.http.post(path, data={"cancel": "1"}, headers=headers).status_code == 403


@pytest.mark.parametrize(
    "headers",
    [
        [("Origin", ORIGIN), ("Origin", "https://evil.example")],
        [("Origin", ORIGIN), ("Origin", ORIGIN)],
        [("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "cross-site")],
    ],
)
def test_repeated_origin(headers: list[tuple[str, str]], site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    data = {"csrf": token, "mailbox": MAILBOX, "password": PASSWORD}
    assert site.http.post(path, data=data, headers=headers).status_code == 403
    assert events(capsys) == request_rejected("origin_refused")
    assert site.method.calls == []


def test_requests_of_the_wrong_form(site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    form = {"Content-Type": "application/x-www-form-urlencoded"} | SAME
    fields = f"csrf={token}&mailbox=a@example.org"
    cases: list[tuple[dict[str, str], str, int, str]] = [
        (form, f"{fields}&password={'x' * 17_000}", 413, "request_too_large"),
        (form, f"{fields}&password=%ff", 400, "request_malformed"),
        (form, f"{fields}&password=a&password=b", 400, "request_malformed"),
        (form, f"{fields}&mailbox=b@example.org&password=a", 400, "request_malformed"),
        (SAME | {"Content-Type": "application/json"}, "{}", 400, "request_malformed"),
    ]
    for headers, body, status, reason in cases:
        answer = site.http.post(path, content=body, headers=headers)
        assert answer.status_code == status
        check_headers(answer)
        assert events(capsys) == request_rejected(reason)
    for method in ("PUT", "DELETE", "OPTIONS"):
        answer = site.http.request(method, path, headers=SAME)
        assert answer.status_code == 405
        assert answer.headers["allow"] == "GET, HEAD, POST"
        check_headers(answer)
        assert events(capsys) == request_rejected("method_refused")
    assert site.method.calls == []


def test_without_a_client_address_nothing_is_checked(site: Site, capsys: Capture) -> None:
    """mailcow would count the failure against us, and nobody could ban the attacker."""
    path, token, _ = site.open()
    del site.http.headers["X-Real-IP"]
    answer = site.submit(path, token)
    assert answer.status_code == 400
    check_headers(answer)
    assert "does not report your network address" in answer.text
    assert site.method.calls == []
    assert events(capsys) == [
        {"event": "signin_failed", "ip": None, "reason": "client_address_unknown"}
    ]
    assert returned(site.http.post(path, data={"csrf": token, "cancel": "1"}, headers=SAME))


def test_nothing_secret_is_logged_or_shown(site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    secret = site.secret(path.partition("=")[2]) or ""
    for reason in ("bad_credentials", "main_password", None):
        site.method.reason = reason  # type: ignore[assignment]
        site.clock.now += 31  # results are shared for 30 s
        answer = site.submit(path, token)
        assert PASSWORD not in answer.text and secret not in answer.text
    output = capsys.readouterr()
    for value in (PASSWORD, secret, token, path.partition("=")[2]):
        assert value and value not in output.out + output.err
    lines = [json.loads(line) for line in output.out.splitlines()]
    signins = [line for line in lines if line["event"].startswith("signin_")]
    assert len(signins) == 3
    assert all(list(line)[:3] == ["event", "ip", "mailbox"] for line in signins)


def test_page_does_not_answer_other_browsers_after_a_failed_attempt(site: Site) -> None:
    path, token, _ = site.open()
    site.method.reason = "bad_credentials"
    site.submit(path, token)
    stranger: TestClient = site.browser()
    assert MAILBOX not in stranger.get(path).text
    assert MAILBOX not in site.http.get(path).text  # nothing was stored


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize(
    ("uri", "named"),
    [
        ("https://app.example.com/cb?a='&b", "app.example.com"),
        ("http://127.0.0.1:7801/cb", "127.0.0.1"),
        ("http://[::1]:7801/cb", "[::1]"),
    ],
)
def test_the_way_back(uri: str, named: str, language: str, site: Site) -> None:
    """Chromium applies form-action to every redirect, also to those of the application."""
    site.http.headers["Accept-Language"] = language
    client_id = site.register(redirect_uris=[uri]).json()["client_id"]
    for fields in ({}, {"cancel": "1"}):
        path, token, verifier = site.open(client_id=client_id, redirect_uri=uri)
        policy = site.http.get(path).headers["content-security-policy"]
        assert "form-action 'self';" in policy
        answer = site.submit(path, token, **fields)
        url = returned(answer)
        assert named in answer.text.split("</h1>")[1].split("<a ")[0]
        assert url.startswith(f"{uri}{'&' if '?' in uri else '?'}")
        code = re.search("[?&]code=([^&]*)", url)
        assert bool(code) == (not fields)
        if code:
            tokens = site.redeem(code[1], verifier, client_id=client_id, redirect_uri=uri)
            assert tokens.status_code == 200


def test_unexpected_errors(site: Site, capsys: Capture) -> None:
    path, token, _ = site.open()
    capsys.readouterr()  # the client's document was fetched

    def fail() -> None:
        raise RuntimeError(f"secret {PASSWORD}")

    site.method.meanwhile = fail
    answer = site.submit(path, token)
    assert answer.status_code == 500
    check_headers(answer)
    assert "cannot complete the sign-in at the moment" in answer.text
    output = capsys.readouterr()
    assert "secret" not in answer.text + output.out + output.err
    event = json.loads(output.out)
    del event["time"]
    assert event == {
        "event": "signin_failed",
        "ip": IP,
        "mailbox": MAILBOX,
        "reason": "internal_error",
    }
    assert site.rows("connections") == 0


def test_reasons_are_those_of_the_spec() -> None:
    """They are a public interface: log parsers rely on them."""
    path = Path(__file__).parents[2] / "docs/superpowers/specs/2026-12-23-mailcow-mcp-design.md"
    [sentence] = re.findall(r"Reasons of `signin_failed`: (.*?)\.", path.read_text())
    listed = re.findall(r"`(\w+)`", sentence)
    assert len(listed) == len(set(listed))
    assert set(listed) == set(get_args(FailureReason))


def test_page_after_the_signin_names_the_permission(site: Site) -> None:
    path, token, _ = site.open()
    answer = site.submit(path, token, permission=["organise"])
    assert "Allowed: read and organise" in answer.text
    returned(answer)
    path, token, _ = site.open()
    answer = site.submit(path, token, cancel="1")
    assert "Allowed" not in answer.text
    returned(answer)


# --- filters


@pytest.mark.parametrize(
    ("ticks", "permission"),
    [
        (["filters"], Permission.READ),
        (["organise", "filters"], Permission.ORGANISE),
        (["organise", "send", "filters"], Permission.SEND),
    ],
)
def test_filters_can_be_allowed_with_each_level(
    ticks: list[str], permission: Permission, site: Site
) -> None:
    path, token, verifier = site.open()
    answer = site.submit(path, token, permission=ticks)
    suffix = ", manage filters</p>"
    assert suffix in answer.text
    tokens = site.redeem(query(returned(answer))["code"], verifier).json()
    assert tokens["scope"] == " ".join(Grant(permission, True).scopes)
    assert site.method.filters == [True]


def test_filters_are_not_allowed_without_the_tick(site: Site) -> None:
    path, token, _ = site.open()
    answer = site.submit(path, token, permission=["organise"])
    assert "manage filters" not in answer.text
    assert site.method.filters == [False]


def test_box_for_filters_keeps_its_state(site: Site) -> None:
    path, token, _ = site.open()
    assert 'id="filters"' in site.http.get(path).text
    site.method.reason = "sieve_not_allowed"
    answer = site.submit(path, token, permission=["filters"])
    assert ticked(answer.text) == {"filters"}


def test_ticking_the_box_is_checked_again(site: Site) -> None:
    """The result of a check is shared for 30 s, but not between different ticks."""
    path, token, _ = site.open()
    site.method.reason = "sieve_not_ticked"
    answer = site.submit(path, token)
    assert "also allows Sieve" in answer.text
    site.method.reason = None
    returned(site.submit(path, token, permission=["filters"]))
    assert site.method.filters == [False, True]


@pytest.mark.parametrize("language", ["en", "de"])
def test_filters_that_the_server_does_not_allow(
    language: str, tmp_path: Path, capsys: Capture
) -> None:
    site = Site(tmp_path, allow_filters=False)
    with site.http:
        site.http.headers["Accept-Language"] = language
        path, token, _ = site.open()
        assert 'id="filters"' not in site.http.get(path).text
        capsys.readouterr()
        answer = site.submit(path, token, permission=["filters"])
        assert answer.status_code == 400
        assert events(capsys) == [
            {"event": "request_rejected", "ip": IP, "reason": "permission_refused"}
        ]
        assert site.method.calls == [] and site.rows("connections") == 0
        site.method.reason = "sieve_not_ticked"
        answer = site.submit(path, token)
        [summary] = re.findall(r'<div class="error".*?</div>', answer.text, re.S)
        assert "Sieve" in summary
        assert "Manage filters" not in summary and "Filter verwalten" not in summary
    site.store.close()


# --- contacts


def contacts_site(tmp_path: Path, **changes: Any) -> Site:
    return Site(tmp_path, **({"allow_contacts": True, "gate": "gate"} | changes))


@pytest.mark.parametrize(
    ("ticks", "permission", "filters", "shown"),
    [
        (["contacts"], Permission.READ, False, "only read, read contacts"),
        (["organise", "contacts"], Permission.ORGANISE, False, "organise, read contacts"),
        (
            ["send", "filters", "contacts"],
            Permission.SEND,
            True,
            "send, manage filters, read contacts",
        ),
    ],
)
def test_contacts_can_be_allowed(
    ticks: list[str], permission: Permission, filters: bool, shown: str, tmp_path: Path
) -> None:
    site = contacts_site(tmp_path)
    with site.http:
        path, token, verifier = site.open()
        answer = site.submit(path, token, permission=ticks)
        assert f"{shown}</p>" in answer.text
        tokens = site.redeem(query(returned(answer))["code"], verifier).json()
        assert tokens["scope"] == " ".join(Grant(permission, filters, True).scopes)
        assert site.method.contacts == [True]
    site.store.close()


@pytest.mark.parametrize(
    "changes", [{"allow_contacts": False}, {"gate": None}, {"allow_contacts": False, "gate": None}]
)
def test_contacts_that_are_not_active(
    changes: dict[str, Any], tmp_path: Path, capsys: Capture
) -> None:
    site = contacts_site(tmp_path, **changes)
    with site.http:
        path, token, _ = site.open()
        assert "contacts" not in site.http.get(path).text
        capsys.readouterr()
        answer = site.submit(path, token, permission=["contacts"])
        assert answer.status_code == 400
        assert events(capsys) == [
            {"event": "request_rejected", "ip": IP, "reason": "permission_refused"}
        ]
        assert site.method.calls == [] and site.rows("connections") == 0
    site.store.close()


def test_box_for_contacts_keeps_its_state(tmp_path: Path) -> None:
    site = contacts_site(tmp_path)
    with site.http:
        path, token, _ = site.open()
        assert ticked(site.http.get(path).text) == {"organise"}
        assert 'id="contacts"' in site.http.get(path).text
        site.method.reason = "dav_not_allowed"
        answer = site.submit(path, token, permission=["contacts"])
        assert ticked(answer.text) == {"contacts"}
        # The result of a check is shared for 30 s, but not between different ticks.
        site.method.reason = None
        returned(site.submit(path, token))
        assert site.method.contacts == [True, False]
    site.store.close()


# --- the critical rights

FULL = Grant(Permission.SEND, True, forward=True, delete=True, shared=True)


def form(permission: list[str], forward_to: str | None = None) -> Parameters:
    values = [("permission", value) for value in permission]
    if forward_to is not None:
        values.append(("forward_to", forward_to))
    return Parameters(urlencode(values).encode())


def test_grant_parses_forward_with_a_target() -> None:
    maximum = Grant(Permission.SEND, filters=True, forward=True)
    g = _grant(form(permission=["filters", "forward"], forward_to="a@b.example"), maximum)
    assert g.forward is True and g.forward_to == ("a@b.example",)


def test_forward_without_a_target_is_dropped() -> None:
    maximum = Grant(Permission.SEND, filters=True, forward=True)
    g = _grant(form(permission=["filters", "forward"], forward_to="  "), maximum)
    assert g.forward is False and g.forward_to == ()


def test_forward_without_parent_filters_is_dropped() -> None:
    maximum = Grant(Permission.SEND, filters=True, forward=True)
    g = _grant(form(permission=["forward"], forward_to="a@b.example"), maximum)
    assert g.forward is False and g.forward_to == ()


def test_targets_are_lower_case_and_each_once() -> None:
    raw = "A@B.Example, c@d.example\r\na@b.example,\n\n \tx+y@d.example ,"
    g = _grant(form(["forward", "filters"], raw), FULL)
    assert g.forward_to == ("a@b.example", "c@d.example", "x+y@d.example")


@pytest.mark.parametrize(
    "bad",
    [
        "a @b.example",
        "a@b.example mail:shared",
        "a@b.example\tmail:shared",
        "o'neil@b.example",
        'a"@b.example',
        "a\\@b.example",
        "\u212a@b.example",  # the Kelvin sign, whose small letter is k
        "a@b\u00fccher.example",
        "a@b.example\u00a0",
        "name",
        "a@localhost",
        "A <a@b.example>",
        "a@b.example; c@d.example",
    ],
)
def test_one_bad_target_drops_the_right(bad: str) -> None:
    g = _grant(form(["filters", "forward"], f"good@b.example\n{bad}"), FULL)
    assert g.forward is False and g.forward_to == ()
    assert g.scopes == Grant(Permission.READ, True).scopes


def test_targets_without_the_tick_are_ignored() -> None:
    g = _grant(form(["filters"], "a@b.example"), FULL)
    assert g.forward is False and g.forward_to == ()


@pytest.mark.parametrize(
    ("ticks", "kept"),
    [
        (["filters", "delete"], True),
        (["delete"], False),
        (["organise", "delete"], False),
    ],
)
def test_delete_needs_filters(ticks: list[str], kept: bool) -> None:
    assert _grant(form(ticks), FULL).delete is kept


@pytest.mark.parametrize(
    ("ticks", "kept"),
    [(["organise", "shared"], True), (["send", "shared"], True), (["shared"], False)],
)
def test_shared_needs_organise(ticks: list[str], kept: bool) -> None:
    assert _grant(form(ticks), FULL).shared is kept


def test_rights_above_the_maximum_are_dropped() -> None:
    ticks = ["send", "filters", "forward", "delete", "shared"]
    g = _grant(form(ticks, "a@b.example"), Grant(Permission.SEND, True))
    assert g == Grant(Permission.SEND, True)


def critical_site(tmp_path: Path, **changes: Any) -> Site:
    allowed = {"allow_forward": True, "allow_delete": True, "allow_shared": True}
    return Site(tmp_path, **(allowed | changes))


def test_critical_rights_reach_the_token(tmp_path: Path, capsys: Capture) -> None:
    site = critical_site(tmp_path)
    with site.http:
        path, token, verifier = site.open()
        page = site.http.get(path).text
        assert ticked(page) == {"organise"}
        assert 'name="forward_to"' in page
        capsys.readouterr()
        answer = site.submit(
            path,
            token,
            permission=["organise", "shared", "filters", "forward", "delete"],
            forward_to="Secret@B.example",
        )
        assert "secret@b.example" not in answer.text.lower()
        assert "secret" not in str(events(capsys)).lower()
        tokens = site.redeem(query(returned(answer))["code"], verifier).json()
        expected = Grant(
            Permission.ORGANISE,
            True,
            forward=True,
            delete=True,
            shared=True,
            forward_to=("secret@b.example",),
        )
        assert tokens["scope"] == " ".join(expected.scopes)
    site.store.close()


def test_a_missing_target_shows_the_page_again(tmp_path: Path) -> None:
    site = critical_site(tmp_path)
    with site.http:
        path, token, _ = site.open()
        answer = site.submit(
            path, token, permission=["filters", "forward"], forward_to="o'neil@b.example"
        )
        assert answer.status_code == 200
        assert 'href="#forward"' in answer.text
        assert ticked(answer.text) == {"filters", "forward"}
        assert html.unescape(answer.text).count("o'neil@b.example") == 1
        assert ">\no&#x27;neil@b.example</textarea>" in answer.text
        assert site.method.calls == [] and site.rows("connections") == 0
    site.store.close()


def test_targets_are_kept_after_a_failed_check(tmp_path: Path) -> None:
    site = critical_site(tmp_path)
    with site.http:
        path, token, _ = site.open()
        site.method.reason = "bad_credentials"
        answer = site.submit(
            path, token, permission=["filters", "forward"], forward_to="a@b.example"
        )
        assert ">\na@b.example</textarea>" in answer.text
        assert ticked(answer.text) == {"filters", "forward"}
    site.store.close()


def test_boxes_that_the_administrator_switched_off(tmp_path: Path) -> None:
    site = critical_site(tmp_path, allow_forward=False, allow_delete=False, allow_shared=False)
    with site.http:
        path, token, verifier = site.open()
        page = site.http.get(path).text
        assert not re.search('id="(forward|delete|shared|forward_to)"', page)
        answer = site.submit(
            path,
            token,
            permission=["organise", "filters", "forward", "delete", "shared"],
            forward_to="a@b.example",
        )
        tokens = site.redeem(query(returned(answer))["code"], verifier).json()
        assert tokens["scope"] == " ".join(Grant(Permission.ORGANISE, True).scopes)
    site.store.close()


# --- writing contacts

WRITES = ["write", "write_address", "write_delete"]
CAN_WRITE = Grant(Permission.READ, contacts=True, write=True, write_address=True, write_delete=True)


def writes(grant: Grant) -> tuple[bool, bool, bool]:
    return grant.write, grant.write_address, grant.write_delete


def test_grant_reads_write_boxes_only_under_contacts() -> None:
    assert writes(_grant(form(["contacts", *WRITES]), CAN_WRITE)) == (True, True, True)
    # Write without contacts is dropped.
    assert writes(_grant(form(WRITES), CAN_WRITE)) == (False, False, False)


def test_boxes_below_write_need_it() -> None:
    ticks = ["contacts", "write_address", "write_delete"]
    assert writes(_grant(form(ticks), CAN_WRITE)) == (False, False, False)
    assert writes(_grant(form(["contacts", "write"]), CAN_WRITE)) == (True, False, False)


@pytest.mark.parametrize(
    ("maximum", "expected"),
    [
        (Grant(Permission.READ, contacts=True), (False, False, False)),
        (Grant(Permission.READ, contacts=True, write=True), (True, False, False)),
        (Grant(Permission.READ, write=True, write_address=True), (False, False, False)),
    ],
)
def test_write_boxes_need_the_maximum(maximum: Grant, expected: tuple[bool, bool, bool]) -> None:
    ticks = (["contacts"] if maximum.contacts else []) + WRITES
    assert writes(_grant(form(ticks), maximum)) == expected


def test_writing_contacts_can_be_allowed_and_keeps_its_state(tmp_path: Path) -> None:
    site = contacts_site(tmp_path, allow_contact_write=True)
    with site.http:
        path, token, verifier = site.open()
        assert 'id="write_delete"' in site.http.get(path).text
        site.method.reason = "dav_not_allowed"
        answer = site.submit(path, token, permission=["contacts", *WRITES])
        assert ticked(answer.text) == {"contacts", *WRITES}
        site.method.reason = None
        answer = site.submit(path, token, permission=["contacts", *WRITES])
        tokens = site.redeem(query(returned(answer))["code"], verifier).json()
        assert tokens["scope"] == " ".join(CAN_WRITE.scopes)
    site.store.close()


def test_write_boxes_that_are_not_offered_are_dropped(tmp_path: Path) -> None:
    site = contacts_site(tmp_path)
    with site.http:
        path, token, verifier = site.open()
        assert 'id="write' not in site.http.get(path).text
        answer = site.submit(path, token, permission=["contacts", *WRITES])
        tokens = site.redeem(query(returned(answer))["code"], verifier).json()
        assert tokens["scope"] == " ".join(Grant(Permission.READ, contacts=True).scopes)
    site.store.close()


CALENDAR_TICKS = ["calendar", "calendar_write", "calendar_shared", "calendar_invite"]
CAN_CALENDAR = Grant(Permission.SEND, calendar="write", calendar_shared=True, calendar_invite=True)


def rights(grant: Grant) -> tuple[str, bool, bool]:
    return grant.calendar, grant.calendar_shared, grant.calendar_invite


@pytest.mark.parametrize(
    ("ticks", "expected"),
    [
        (["send", *CALENDAR_TICKS], ("write", True, True)),
        (["organise", *CALENDAR_TICKS], ("write", True, False)),
        (["send", *CALENDAR_TICKS[1:]], ("no", False, False)),
        (["send", "calendar", "calendar_shared", "calendar_invite"], ("read", False, False)),
        (["send", "calendar"], ("read", False, False)),
    ],
)
def test_grant_reads_calendar_boxes(ticks: list[str], expected: tuple[str, bool, bool]) -> None:
    assert rights(_grant(form(ticks), CAN_CALENDAR)) == expected


@pytest.mark.parametrize(
    ("maximum", "expected"),
    [
        (Grant(Permission.SEND, calendar="read"), ("read", False, False)),
        (Grant(Permission.SEND, calendar="write"), ("write", False, False)),
        # A maximum that contradicts itself grants nothing below reading.
        (Grant(Permission.SEND, calendar_shared=True, calendar_invite=True), None),
    ],
)
def test_forged_calendar_ticks_need_the_maximum(
    maximum: Grant, expected: tuple[str, bool, bool] | None
) -> None:
    ticks = ["send", *(CALENDAR_TICKS if expected else CALENDAR_TICKS[1:])]
    assert rights(_grant(form(ticks), maximum)) == (expected or ("no", False, False))


def test_calendar_can_be_allowed_and_keeps_its_state(tmp_path: Path) -> None:
    site = Site(tmp_path, allow_calendar="write", allow_calendar_invite=True, gate="gate")
    with site.http:
        path, token, verifier = site.open()
        assert 'id="calendar_invite"' in site.http.get(path).text
        site.method.reason = "dav_not_allowed"
        answer = site.submit(path, token, permission=["send", *CALENDAR_TICKS])
        assert ticked(answer.text) == {"organise", "send", *CALENDAR_TICKS}
        site.method.reason = None
        answer = site.submit(path, token, permission=["send", *CALENDAR_TICKS])
        tokens = site.redeem(query(returned(answer))["code"], verifier).json()
        expected = Grant(
            Permission.SEND, calendar="write", calendar_shared=True, calendar_invite=True
        )
        assert tokens["scope"] == " ".join(expected.scopes)
    site.store.close()


@pytest.mark.parametrize(
    "changes", [{}, {"allow_calendar": "write"}, {"gate": "gate"}], ids=["off", "no gate", "gate"]
)
def test_calendar_that_is_not_active(changes: dict[str, Any], tmp_path: Path) -> None:
    site = Site(tmp_path, **changes)
    with site.http:
        path, token, _ = site.open()
        assert 'id="calendar' not in site.http.get(path).text
        answer = site.submit(path, token, permission=["calendar"])
        assert answer.status_code == 400
        assert site.method.calls == [] and site.rows("connections") == 0
    site.store.close()
