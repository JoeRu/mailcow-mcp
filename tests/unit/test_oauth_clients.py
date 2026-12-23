import json

import pytest

from mailcow_mcp.oauth.clients import (
    Client,
    clean_name,
    is_redirect_uri,
    parse_registration,
    redirect_origin,
)
from mailcow_mcp.oauth.errors import Rejected


@pytest.mark.parametrize(
    "uri",
    [
        "https://app.example.com/callback",
        "https://app.example.com",
        "https://app.example.com:8443/cb?tenant=a%20b",
        "https://localhost.evil.example/cb",  # an ordinary host, not loopback
        "http://127.0.0.1/cb",
        "http://127.0.0.1:33418/",
        "http://localhost:3000/cb",
        "http://[::1]:3000/cb",
    ],
)
def test_accepts_https_and_http_on_loopback(uri: str) -> None:
    assert is_redirect_uri(uri)


@pytest.mark.parametrize(
    "uri",
    [
        "",
        "http://example.com",
        "http://localhost.evil.example/cb",
        "http://127.0.0.1.evil.example/cb",
        "http://127.0.0.2/cb",
        "http://127.1/cb",
        "http://LOCALHOST/cb",
        "http://localhost@evil.example/cb",
        "https://user:pass@app.example.com/cb",
        "https://app.example.com\\@evil.example/cb",
        "https://app.example.com/cb#fragment",
        "https://app.example.com/cb#",
        "https://app.example.com/a b",
        "https://app.example.com/cb\r\nSet-Cookie: a=b",
        "https://app.example.com/cb\n",
        'https://app.example.com/"><script>',
        "https://exämple.com/cb",
        "https://app.example.com:0/cb",
        "https://app.example.com:65536/cb",
        "https://app.example.com:/cb",
        "https:///cb",
        "https:/app.example.com/cb",
        "//app.example.com/cb",
        "cursor://callback",
        "com.example.app:/callback",
        "javascript:alert(1)",
        "data:text/html,x",
        "https://app.example.com/" + "a" * 2048,
    ],
)
def test_refuses_other_redirect_uris(uri: str) -> None:
    assert not is_redirect_uri(uri)


def client(*uris: str) -> Client:
    return Client(id="c", name=None, redirect_uris=uris)


@pytest.mark.parametrize(
    ("registered", "requested"),
    [
        ("https://app.example.com/cb", "https://app.example.com/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:5000/cb"),
        ("http://127.0.0.1:4000/cb", "http://127.0.0.1:5000/cb"),
        ("http://localhost:4000/cb", "http://localhost/cb"),
        ("http://[::1]:4000/cb?a=1", "http://[::1]:5000/cb?a=1"),
    ],
)
def test_returns_the_requested_uri_if_it_is_registered(registered: str, requested: str) -> None:
    assert client("https://other.example/", registered).redirect_uri(requested) == requested


@pytest.mark.parametrize(
    ("registered", "requested"),
    [
        ("https://app.example.com/cb", "https://app.example.com/cb/"),
        ("https://app.example.com/cb", "https://app.example.com/CB"),
        ("https://app.example.com/cb", "https://APP.example.com/cb"),
        ("https://app.example.com/cb", "https://app.example.com:443/cb"),
        ("https://app.example.com/cb", "https://app.example.com/cb?a=1"),
        ("https://app.example.com", "https://app.example.com/"),
        ("https://localhost:4000/cb", "https://localhost:5000/cb"),
        ("https://localhost.evil.example:1/cb", "https://localhost.evil.example:2/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:5000/other"),
        ("http://127.0.0.1/cb", "http://localhost/cb"),
        ("http://127.0.0.1/cb", "https://127.0.0.1/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:99999/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:80@evil.example/cb"),
    ],
)
def test_refuses_a_uri_that_differs_in_more_than_a_loopback_port(
    registered: str, requested: str
) -> None:
    with pytest.raises(Rejected) as caught:
        client(registered).redirect_uri(requested)
    assert caught.value.reason == "redirect_uri_refused"


def test_uri_may_be_left_out_only_if_one_is_registered() -> None:
    assert client("https://a.example/").redirect_uri(None) == "https://a.example/"
    with pytest.raises(Rejected):
        client("https://a.example/", "https://b.example/").redirect_uri(None)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Claude", "Claude"),
        ("  My \t\n App  ", "My App"),
        ("evil\u202egnp.exe", "evilgnp.exe"),
        ("a\u200bb\u00adc\ufeffd\x00e\x1b[31m", "abcde[31m"),
        ("a\u3164\u2800\u115f\U000e0041b", "ab"),
        ("a\ud800b", "ab"),
        ("line\u2028break", "line break"),
        ("x" * 200, "x" * 100),
        ("\u200b" * 200 + "App", "App"),
        ("<b>Bold</b>", "<b>Bold</b>"),  # the page escapes it
        ("Müller 日本", "Müller 日本"),
        ("\u200b ", None),
        ("", None),
        (None, None),
        (5, None),
    ],
)
def test_names_lose_invisible_characters_and_length(name: object, expected: str | None) -> None:
    assert clean_name(name) == expected


def register(**metadata: object) -> Client:
    return parse_registration(json.dumps(metadata).encode())


def test_registration_keeps_only_what_is_used() -> None:
    registered = register(
        client_name="App",
        redirect_uris=["https://app.example.com/cb"],
        logo_uri="http://169.254.169.254/",
        token_endpoint_auth_method="client_secret_basic",
    )
    assert registered.name == "App"
    assert registered.redirect_uris == ("https://app.example.com/cb",)
    assert Client.from_json(registered.id, registered.to_json()) == registered
    assert "169.254" not in registered.to_json()


def test_registered_ids_are_random_and_never_look_like_urls() -> None:
    ids = {register(redirect_uris=["https://a.example/"]).id for _ in range(20)}
    assert len(ids) == 20
    assert all(len(name) >= 22 and ":" not in name for name in ids)


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"null",
        b"{",
        b"\xff",
        b"[" * 9000,
        b'{"redirect_uris": ["https://a.example/"], "client_name": 1' + b"0" * 5000 + b"}",
        b'{"redirect_uris": ["https://a.example/"], "grant_types": ["client_credentials"]}',
        b'{"redirect_uris": ["https://a.example/"], "grant_types": "authorization_code"}',
        b'{"redirect_uris": ["https://a.example/"], "response_types": ["token"]}',
    ],
)
def test_bad_registrations_are_refused(body: bytes) -> None:
    with pytest.raises(Rejected) as caught:
        parse_registration(body)
    assert caught.value.reason == "registration_invalid"
    assert caught.value.error == "invalid_client_metadata"


@pytest.mark.parametrize(
    "uris",
    [
        None,
        [],
        "https://a.example/",
        [5],
        ["http://example.com/"],
        ["https://a.example/", "cursor://callback"],
        ["https://a.example/"] * 21,
    ],
)
def test_registrations_with_a_bad_redirect_uri_are_refused(uris: object) -> None:
    with pytest.raises(Rejected) as caught:
        register(redirect_uris=uris)
    assert caught.value.reason == "registration_redirect_uri_refused"
    assert caught.value.error == "invalid_redirect_uri"


@pytest.mark.parametrize(
    ("uri", "origin"),
    [
        ("https://App.Example.com/cb?a=https://x.example", "https://app.example.com"),
        ("https://app.example.com:8443/cb", "https://app.example.com:8443"),
        ("http://127.0.0.1:51234", "http://127.0.0.1:51234"),
        ("http://localhost/cb", "http://localhost"),
        ("http://[::1]:4000/cb", "http://[::1]:4000"),
    ],
)
def test_redirect_origin(uri: str, origin: str) -> None:
    assert redirect_origin(uri) == origin
