"""Taking over SOGo's rules with the real SOGo, after stack.sh sogo on.

The rules, the forwarding and the automatic reply are saved as the webmail saves them, so SOGo
writes its script itself. Every step is then tried with mail. test_sieve_compare.py compares such
a script with Dovecot, and test_filters.py has the take-over without SOGo.
"""

import asyncio
import secrets
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import books
import pytest
from helpers import ALICE, BOB, DOMAIN, MakeFolder, Password, api, find, wait_for
from mcp_site import data, error
from test_filters import quoted, scripts, server, sign_in  # noqa: F401
from test_server import Server

from mailcow_mcp.config import Settings
from mailcow_mcp.mail.compose import Outgoing, build
from mailcow_mcp.mail.imap import ImapSession
from mailcow_mcp.mail.sieve import ScriptSession
from mailcow_mcp.mail.smtp import SendResult, send

pytestmark = [
    pytest.mark.mailcow,
    pytest.mark.sogo,
    pytest.mark.usefixtures("postfix_after_reload"),
]

# What the webmail sends along while another script than its own is active, unless the user
# presses the button that activates SOGo's. Without it, SOGo activates its script on saving.
KEEP_OTHER = {"hasActiveExternalSieveScripts": True}
NOTHING: dict[str, object] = {
    "SOGoSieveFilters": [],
    "Forward": {"enabled": 0},
    "Vacation": {"enabled": 0},
}

type Save = Callable[[dict[str, object]], None]


@pytest.fixture
def webmail(credentials: dict[str, str], scripts: ScriptSession) -> Iterator[Save]:  # noqa: F811
    """Save alice's settings in SOGo. Afterwards there are none."""

    def save(preferences: dict[str, object]) -> None:
        books.save_preferences(ALICE, credentials["ALICE_SIEVE"], preferences)

    try:
        yield save
    finally:
        save(NOTHING)


@pytest.fixture(autouse=True)
def restore() -> Iterator[None]:
    yield
    books.restore()


def correspondent(settings: Settings) -> tuple[str, str]:
    """A new mailbox. SOGo's automatic reply comes only once in days to each sender, and Dovecot
    remembers it, so each look for it needs a sender that has not written before."""
    local = f"mcptest-{secrets.token_hex(4)}"
    mailbox, main = f"{local}@{DOMAIN}", Password(secrets.token_urlsafe(24) + "aA1")
    books.later(lambda: api(settings, "delete/mailbox", [mailbox]))
    new = {"local_part": local, "domain": DOMAIN, "name": "mcptest", "quota": 10, "active": 1}
    api(settings, "add/mailbox", new | {"password": main, "password2": main, "force_pw_update": 0})
    password = Password(secrets.token_urlsafe(24) + "aA1")
    app = {"username": mailbox, "app_name": "mail", "active": 1}
    app |= {"app_passwd": password, "app_passwd2": password}
    api(settings, "add/app-passwd", app | {"protocols": ["imap_access", "smtp_access"]})
    return mailbox, password


def write(settings: Settings, mailbox: str, password: str, subject: str) -> None:
    out = Outgoing(sender=mailbox, to=(ALICE,), subject=subject, text="text")
    message = build(out, None, datetime.now(UTC), settings)
    sent = asyncio.run(send(settings, mailbox, password, message, [ALICE]))
    assert sent is SendResult.SENT


def rule(word: str, folder: str) -> dict[str, object]:
    """A filter as the webmail stores it."""
    return {
        "name": word,
        "match": "any",
        "active": 1,
        "rules": [{"field": "subject", "operator": "contains", "value": word}],
        "actions": [{"method": "fileinto", "argument": folder}, {"method": "stop"}],
    }


def subjects(session: ImapSession, subject: str, folder: str) -> list[str | None]:
    return [message.subject for message in find(session, subject, folder)]


def arrived(session: ImapSession, subject: str, folder: str = "INBOX") -> None:
    """Wait for the mail with exactly this subject. find() alone looks only for its first word,
    which all mails of a test share, so it would be content with an older one."""
    deadline = time.monotonic() + 30
    while subject not in subjects(session, subject, folder):
        assert time.monotonic() < deadline, f"the mail did not arrive in {folder}"
        time.sleep(0.5)


def active(session: ScriptSession) -> list[str]:
    return [script.name for script in session.scripts() if script.active]


def forwarded_and_answered(
    settings: Settings,
    session: ImapSession,
    bob: ImapSession,
    subject: str,
) -> None:
    """A mail of a new sender stays with alice, is forwarded to bob and is answered."""
    sender, password = correspondent(settings)
    write(settings, sender, password, subject)
    wait_for(session, subject, sender)
    wait_for(bob, subject, sender)
    theirs = ImapSession.login(settings, sender, password)
    try:
        wait_for(theirs, subject, ALICE)
    finally:
        theirs.close()


def test_take_over(
    settings: Settings,
    server: Server,  # noqa: F811
    credentials: dict[str, str],
    scripts: ScriptSession,  # noqa: F811
    webmail: Save,
    session: ImapSession,
    bob: ImapSession,
    make_folder: MakeFolder,
    subject: str,
) -> None:
    token = subject.split()[0]
    by_rule, later = f"{subject} sort", f"{subject} later"  # what the filters look for
    sorted_to = make_folder(f"mcptest-{secrets.token_hex(4)}")
    mine = make_folder(f"mcptest-{secrets.token_hex(4)}")
    set_up: dict[str, object] = {
        "SOGoSieveFilters": [rule(by_rule, sorted_to)],
        "Forward": {"enabled": 1, "forwardAddress": [BOB], "keepCopy": 1},
        "Vacation": {
            "enabled": 1,
            "autoReplyText": f"I am away. {token}",
            "daysBetweenResponses": 1,
            "autoReplyEmailAddresses": [ALICE],
        },
    }
    webmail(set_up)
    assert active(scripts) == ["sogo"]
    theirs = scripts.get("sogo")
    assert f'redirect "{BOB}"' in theirs and "vacation" in theirs

    # What SOGo does by itself
    sender, password = correspondent(settings)
    write(settings, sender, password, f"{subject} sort")
    arrived(session, f"{subject} sort", sorted_to)
    forwarded_and_answered(settings, session, bob, f"{subject} before")

    # Without Send and without the right to forward: all that follows rests on SOGo's own rules.
    access = sign_in(server, credentials["ALICE_SIEVE"], "filters")

    def call(tool: str, **arguments: Any) -> Any:
        return server.call(access, tool, arguments)

    taken = data(call("take_over_sogo_rules", name="ai"))
    assert taken["forwardings"] == [BOB] and taken["auto_reply"] and not taken["not_taken"]
    assert scripts.get("ai") == theirs and active(scripts) == ["sogo"]
    head, end, rest = theirs.partition("];")
    own = f'\r\nif header :contains "subject" "{subject} mine" {{ fileinto {quoted(mine)}; stop; }}'
    changed = head + end + own + rest
    stored = data(call("put_sieve_script", name="ai", script=changed, replace=True))
    assert stored["status"] == "done" and not stored["new_forwardings"]

    asked = data(call("activate_sieve_script", name="ai"))
    assert asked["decision"] == "decision_needed"
    assert (asked["stops"], asked["forwardings"], asked["auto_reply"]) == (0, 1, True)
    assert active(scripts) == ["sogo"]
    done = data(call("activate_sieve_script", name="ai", sogo_rules="taken_over"))
    assert done["status"] == "done" and done["stops"] == 0 and not done["new_forwardings"]
    assert active(scripts) == ["ai"]

    # The same as before, and the new rule of the AI
    write(settings, sender, password, f"{subject} sort again")
    arrived(session, f"{subject} sort again", sorted_to)
    write(settings, sender, password, f"{subject} mine")
    arrived(session, f"{subject} mine", mine)
    forwarded_and_answered(settings, session, bob, f"{subject} after")

    # A later change in the webmail has no effect, and the list says so
    assert data(call("list_sieve_scripts"))["sogo_rules_missing"] == 0
    both = [rule(by_rule, sorted_to), rule(later, sorted_to)]
    webmail(set_up | KEEP_OTHER | {"SOGoSieveFilters": both})
    assert active(scripts) == ["ai"]
    listed = data(call("list_sieve_scripts"))
    assert listed["sogo_rules_missing"] == 1
    assert listed["sogo_forwardings"] == 0 and not listed["sogo_auto_reply"]

    # The way back
    back = data(call("activate_sieve_script", name="sogo"))
    assert back["status"] == "done" and back["untrusted_previous_name"] == "ai"
    assert active(scripts) == ["sogo"]
    write(settings, sender, password, f"{subject} later")
    arrived(session, f"{subject} later", sorted_to)
    unsorted = f"{subject} mine once more"  # the AI's rule would take it
    write(settings, sender, password, unsorted)
    arrived(session, unsorted)
    assert unsorted not in subjects(session, unsorted, mine)

    # The AI's script lacks the new rule now
    refused = error(call("activate_sieve_script", name="ai", sogo_rules="taken_over"))
    assert "1 of SOGo's rules" in refused and active(scripts) == ["sogo"]
    off = data(call("activate_sieve_script", name="ai", sogo_rules="switch_off"))
    assert off["status"] == "done" and off["stops"] == 1 and active(scripts) == ["ai"]

    # SOGo's button: the webmail saves without saying that another script is to stay
    webmail(set_up | {"SOGoSieveFilters": both})
    assert active(scripts) == ["sogo"]
