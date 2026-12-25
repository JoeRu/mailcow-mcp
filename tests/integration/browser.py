"""Signs in on the page with a real browser. test_e2e.py runs it in Playwright's container image,
which has no other files of this project. Prints one line of JSON."""

import base64
import hashlib
import json
import os
import secrets
import ssl
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from playwright.sync_api import Page, sync_playwright

TASK = json.loads(os.environ["TASK"])
SITE = f"https://{TASK['host']}"
LOOPBACK = "http://127.0.0.1:24680/callback"
REMOTE = "https://client.example/cb"
returned: list[str] = []
private: list[str] = []
complaints: list[str] = []


class Callback(BaseHTTPRequestHandler):
    """The AI application on the user's computer."""

    def do_GET(self) -> None:
        if self.path.startswith("/callback"):
            returned.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<!doctype html><title>application</title>done")

    def log_message(self, *_: Any) -> None: ...


def register(redirect: str) -> str:
    body = {
        "client_name": "Browser <b>test</b>",
        "redirect_uris": [redirect],
        "token_endpoint_auth_method": "none",
    }
    headers = {"Content-Type": "application/json", "X-Forwarded-For": TASK["address"]}
    request = urllib.request.Request(f"{SITE}/mcp/register", json.dumps(body).encode(), headers)
    context = ssl._create_unverified_context()  # this container does not know the test CA
    with urllib.request.urlopen(request, context=context) as answer:
        found: str = json.load(answer)["client_id"]
    return found


def start(page: Page, redirect: str) -> str:
    """Open the page as the application would. Return the state that it expects back."""
    state, verifier = secrets.token_urlsafe(16), secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    query = {
        "response_type": "code",
        "client_id": register(redirect),
        "redirect_uri": redirect,
        "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
        "code_challenge_method": "S256",
        "resource": f"{SITE}/mcp",
        "state": state,
    }
    page.goto(f"{SITE}/mcp/authorize?{urlencode(query)}")
    assert urlsplit(page.url).path == "/mcp/signin", page.url
    private.extend([state, query["code_challenge"], parse_qs(urlsplit(page.url).query)["id"][0]])
    assert page.locator("bdi").inner_text() == "Browser <b>test</b>"
    return state


def fill(page: Page, password: str) -> None:
    page.fill("#mailbox", TASK["mailbox"])
    page.fill("#password", password)


def check(url: str, state: str) -> None:
    query = parse_qs(urlsplit(url).query)
    assert query["state"] == [state] and query["iss"] == [f"{SITE}/mcp"], query.keys()
    private.append(query["code"][0])


def main() -> None:
    server = HTTPServer(("127.0.0.1", 24680), Callback)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    steps: list[str] = []
    measured: dict[str, Any] = {}
    with sync_playwright() as playwright:
        browser = getattr(playwright, TASK["engine"]).launch()
        measured["version"] = browser.version
        # Without this option, the browser refuses the certificate of the test CA.
        context = browser.new_context(ignore_https_errors=True)
        remote: list[str] = []

        def with_address(route: Any) -> None:
            headers = route.request.headers | {"x-forwarded-for": TASK["address"]}
            route.continue_(headers=headers)

        def application(route: Any) -> None:
            remote.append(route.request.url)
            body = "<!doctype html><title>application</title>done"
            route.fulfill(body=body, content_type="text/html")

        context.route(f"{SITE}/**", with_address)
        context.route("https://client.example/**", application)
        page = context.new_page()

        def console(message: Any) -> None:
            # Firefox reports that the page's policy forbids its own search for an icon.
            if "FaviconLoader.sys.mjs" not in message.text:
                complaints.append(f"{message.type}: {message.text}")

        page.on("console", console)
        page.on("pageerror", lambda error: complaints.append(str(error)))

        state = start(page, LOOPBACK)
        assert page.is_checked("#read") and page.is_disabled("#read")
        assert page.is_checked("#organise") and not page.is_checked("#send")
        assert page.inner_text("#allow") == "Allow: read and organise"
        page.uncheck("#organise")
        assert page.inner_text("#allow") == "Allow: only read"
        page.check("#send")
        assert page.is_checked("#organise")  # done by the script of the page
        assert page.inner_text("#allow") == "Allow: read, organise and send"
        fill(page, TASK["wrong"])
        page.click("#allow")
        page.wait_for_selector("#error")
        assert page.input_value("#mailbox") == TASK["mailbox"]
        assert page.input_value("#password") == "" and page.is_checked("#send")
        # Browsers report the status 403 of this page in the console.
        complaints[:] = [each for each in complaints if "403" not in each]
        steps.append("wrong password")

        fill(page, TASK["password"])
        started = time.monotonic()
        page.click("#allow")
        page.wait_for_url(f"{LOOPBACK}*")
        measured["seconds"] = round(time.monotonic() - started, 2)
        assert page.title() == "application" and len(returned) == 1
        check(returned[0], state)
        assert context.cookies(SITE) == []
        steps.append("loopback")

        state = start(page, REMOTE)
        fill(page, TASK["password"])
        page.click("#allow")
        page.wait_for_url(f"{REMOTE}*")
        check(remote[-1], state)
        steps.append("https")

        state = start(page, REMOTE)
        assert not page.is_checked("#filters")
        help_text = page.inner_text("#filters-help")
        assert "keep working after the access has ended" in help_text
        page.check("#filters")
        assert page.inner_text("#allow") == "Allow: read and organise, manage filters"
        page.uncheck("#filters")
        assert page.inner_text("#allow") == "Allow: read and organise"
        fill(page, TASK["sieve"])
        page.click("#allow")
        page.wait_for_selector("#error")
        measured["outline"] = page.evaluate("getComputedStyle(filters).outline")
        link = page.locator("#error a")
        assert link.get_attribute("href") == "#filters"
        assert link.inner_text() == "Go to \u201cManage filters\u201d"
        link.click()
        assert urlsplit(page.url).fragment == "filters"
        assert page.locator("#filters").is_visible() and not page.is_checked("#filters")
        steps.append("missing tick")

        page.check("#filters")
        # As a user does it: keys, and at once the button, with nothing in between.
        page.focus("#password")
        page.keyboard.type(TASK["sieve"])
        page.locator("#allow").scroll_into_view_if_needed()
        box = page.locator("#allow").bounding_box()
        assert box
        page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        page.wait_for_url(f"{REMOTE}*")
        check(remote[-1], state)
        steps.append("filters")

        start(page, REMOTE)
        page.click("button[name=cancel]")
        page.wait_for_url(f"{REMOTE}*")
        assert parse_qs(urlsplit(remote[-1]).query)["error"] == ["access_denied"]
        steps.append("cancelled")
        browser.close()
    found = {"steps": steps, "private": private, "complaints": complaints, "measured": measured}
    print(json.dumps(found))


main()
