import sqlite3
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from oauth_server import CALLBACK, ORIGIN, OAuthServer, query
from starlette.testclient import TestClient

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.oauth.browser import cookie_name, csrf_token, csrf_valid
from mailcow_mcp.oauth.provider import SignInExpired
from mailcow_mcp.vault import token_hash


@pytest.fixture
def server(tmp_path: Path) -> Iterator[OAuthServer]:
    server = OAuthServer(tmp_path)
    with server.http:
        yield server
    server.store.close()


def page(pending: str) -> str:
    return f"/mcp/signin?id={pending}"


def cookies(pending: str, secret: str | None) -> dict[str, str]:
    return {"Cookie": f"{cookie_name(pending)}={secret}"} if secret is not None else {}


def pending_rows(server: OAuthServer) -> int:
    with sqlite3.connect(server.path) as db:
        count: int = db.execute("SELECT count(*) FROM pending").fetchone()[0]
    db.close()
    return count


def test_authorization_sets_a_cookie_for_this_browser_only(server: OAuthServer) -> None:
    answer = server.authorize("v")
    pending = answer.headers["location"].partition("=")[2]
    [cookie] = answer.headers.get_list("set-cookie")
    pair, *attributes = cookie.split("; ")
    name, _, secret = pair.partition("=")
    assert name == cookie_name(pending)
    assert name.startswith("__Host-mcp-signin-")
    assert len(name) < 40 and pending not in cookie and name[-8:] not in pending
    assert {attribute.lower() for attribute in attributes} == {
        "httponly",
        "max-age=600",
        "path=/",
        "samesite=lax",
        "secure",
    }
    assert len(secret) >= 43
    data = server.store.get_pending(pending)
    assert data and secret not in data and token_hash(secret) in data


def test_errors_set_no_cookie(server: OAuthServer) -> None:
    for changes in ({"client_id": "unknown"}, {"response_type": "token"}):
        assert "set-cookie" not in server.authorize("v", **changes).headers


@pytest.mark.parametrize("button", ["finish", "cancel"])
def test_the_browser_that_started_can_go_on(button: str, server: OAuthServer) -> None:
    pending, verifier = server.start()
    token = server.http.get(page(pending)).text
    answer = server.http.post(page(pending), data={"csrf": token, button: "1"})
    assert answer.status_code == 303
    values = query(answer.headers["location"])
    if button == "finish":
        assert server.redeem(values["code"], verifier).status_code == 200
    else:
        assert values["error"] == "access_denied"
    # The cookie is gone from the browser.
    deleted = answer.headers["set-cookie"].lower()
    assert "max-age=0" in deleted and "secure" in deleted and "path=/" in deleted
    assert server.secret(pending) is None


@pytest.mark.parametrize("case", ["missing", "empty", "wrong", "not ascii", "other sign-in"])
def test_other_browsers_change_nothing_and_learn_nothing(case: str, server: OAuthServer) -> None:
    pending, _ = server.start()
    other, _ = server.start()
    secret = server.secret(pending)
    assert secret
    sent = {
        "missing": None,
        "empty": "",
        "wrong": secret[:-1] + ("A" if secret[-1] != "A" else "B"),
        "not ascii": "\u00fc",
        "other sign-in": server.secret(other),
    }[case]
    form = {"csrf": csrf_token(sent or "")}
    # A browser of its own, because the first one adds its cookies.
    browser = TestClient(server.app, base_url=ORIGIN, follow_redirects=False)
    unknown = "x" * 43
    for data in (form, form | {"cancel": "1"}):
        headers = {k: v.encode("latin-1") for k, v in cookies(pending, sent).items()}
        answers = [
            browser.get(page(pending), headers=headers),
            browser.post(page(pending), data=data, headers=headers),
        ]
        same = browser.get(page(unknown), headers=cookies(unknown, secret))
        for answer in answers:
            assert (answer.status_code, answer.text) == (same.status_code, same.text)
            assert "set-cookie" not in answer.headers

    provider = server.provider
    assert server.call(provider.pending, pending, sent) is None
    with pytest.raises(SignInExpired):
        server.call(provider.cancel_signin, pending, sent)
    with pytest.raises(SignInExpired):
        server.call(
            provider.finish_signin, pending, sent, "a@example.org", "pw", Grant(Permission.READ)
        )
    assert pending_rows(server) == 2
    assert server.finish(pending).startswith(f"{CALLBACK}?code=")


def test_two_signins_in_one_browser_do_not_disturb_each_other(server: OAuthServer) -> None:
    with ThreadPoolExecutor(2) as pool:
        signins = list(pool.map(lambda _: server.start(), range(2)))

        def finish(signin: tuple[str, str]) -> Any:
            pending, verifier = signin
            token = server.http.get(page(pending)).text
            answer = server.http.post(page(pending), data={"csrf": token})
            return server.redeem(query(answer.headers["location"])["code"], verifier)

        assert len(server.http.cookies) == 2
        answers = list(pool.map(finish, signins))
    assert [answer.status_code for answer in answers] == [200, 200]
    assert len(server.http.cookies) == 0


def test_csrf_token_of_another_signin_is_refused(server: OAuthServer) -> None:
    pending, _ = server.start()
    other, _ = server.start()
    token = server.http.get(page(other)).text
    assert token != server.http.get(page(pending)).text
    for data in ({"csrf": token}, {"csrf": ""}, {}):
        assert server.http.post(page(pending), data=data).status_code == 403
    assert pending_rows(server) == 2


def test_csrf_token_does_not_reveal_the_secret() -> None:
    token = csrf_token("secret")
    assert csrf_valid("secret", token)
    assert "secret" not in token and token != token_hash("secret")
    for wrong in (None, "", "ü", "\ud800", token.upper(), token[:-1], token + "0", b"x", 5):
        assert not csrf_valid("secret", wrong)


@pytest.mark.parametrize("pending", ["", "\ud800", "\x00", "ü"])
def test_strange_pending_ids_are_unknown(pending: str, server: OAuthServer) -> None:
    assert server.call(server.provider.pending, pending, "secret") is None
    assert server.http.get("/mcp/signin", params={"id": "\x00ü"}).status_code == 404


def test_parallel_finishes_give_one_connection(server: OAuthServer) -> None:
    pending, _ = server.start()

    def finish(_: int) -> bool:
        try:
            return bool(server.finish(pending))
        except SignInExpired:
            return False

    with ThreadPoolExecutor(6) as pool:
        assert sorted(pool.map(finish, range(6))) == [False] * 5 + [True]


def test_a_browser_keeps_only_the_five_newest_signins(server: OAuthServer) -> None:
    """The cookies also reach mailcow's own pages, whose nginx limits the headers."""
    server.http.cookies.set("other", "1", domain="mail.example.org")
    signins = [server.start()[0] for _ in range(8)]
    kept = [pending for pending in signins if server.secret(pending)]
    assert kept == signins[-5:]
    assert server.http.cookies.get("other") == "1"
    for pending in kept:
        assert server.http.get(page(pending)).status_code == 200


def test_surplus_cookies_are_deleted_in_small_numbers(server: OAuthServer) -> None:
    """Too many Set-Cookie headers would exceed nginx's buffer for the response."""
    names = [cookie_name(str(number)) for number in range(60)]
    sent = "; ".join([f"{name}=x" for name in names] + ["__Host-mcp-signin-other=x", "a=b"])
    url = str(server.authorize("v").request.url)
    answer = server.browser().get(url, headers={"Cookie": sent})
    cookies = answer.headers.get_list("set-cookie")
    deleted = [cookie.partition("=")[0] for cookie in cookies if "Max-Age=0" in cookie]
    assert deleted == names[:10]  # browsers send the oldest first
    assert len(cookies) == 11
    assert all("Secure" in cookie and "Path=/" in cookie for cookie in cookies)
