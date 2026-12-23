"""Build outgoing messages.

The caller is an AI client, and what it quotes was written by strangers. So headers are
written here as plain ASCII lines from checked values, and everything else goes into
encoded bodies. The standard library's address and header folding is not used for them: it
has a history of losing quotes and of encoding long message IDs.
"""

import base64
import email
import re
import secrets
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import parse
from mailcow_mcp.mail.errors import InvalidInput
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import Attachment, Message, Original

__all__ = ["Original", "Outgoing", "build", "check_address", "envelope_recipients"]

MAX_SUBJECT = 900  # characters; a line must stay below 998 bytes
MAX_NAME = 200
_MAX_REFERENCES = 2000  # characters
_MAX_LISTED = 20  # recipients in the header block of a forward
_LINE = 76

# Our headers are complete when they are added, so they must not be folded again.
_POLICY = policy.SMTP.clone(refold_source="none", cte_type="7bit")


@dataclass(frozen=True, slots=True, kw_only=True)
class Outgoing:
    """What the caller wants to send. Addresses are plain `local@domain`.

    Give at most one of in_reply_to and forward. Without a subject, a reply or forward
    gets the original's with a prefix. Bcc appears only in the envelope: not in the
    message, so neither in a draft nor in the copy in Sent.
    """

    sender: str = field(repr=False)
    sender_name: str | None = field(default=None, repr=False)
    to: tuple[str, ...] = field(default=(), repr=False)
    cc: tuple[str, ...] = field(default=(), repr=False)
    bcc: tuple[str, ...] = field(default=(), repr=False)
    subject: str | None = field(default=None, repr=False)
    text: str = field(default="", repr=False)
    in_reply_to: MessageId | None = None
    forward: MessageId | None = None


# --- Addresses

_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_LOCAL = re.compile(rf"{_ATOM}(?:\.{_ATOM})*")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+(?![0-9]+$){_LABEL}")


def _ascii_domain(domain: str) -> str:
    if domain.isascii():
        return domain.lower()
    domain = unicodedata.normalize("NFC", domain)
    try:
        result = domain.encode("idna").decode()
        # Python knows only the old rules, which turn "ß" into "ss": another domain.
        if result.encode().decode("idna") == domain.lower():
            return result.lower()
    except UnicodeError:
        pass
    raise InvalidInput(
        "A domain contains characters that cannot be converted. Write it in punycode (xn--)."
    )


def check_address(value: str) -> str:
    """Return a plain address with an ASCII domain in lower case, or raise InvalidInput."""
    local, _, domain = value.rpartition("@")
    if len(value) <= 1000 and local and "@" not in local and not local.isascii():
        raise InvalidInput(
            "The part of an address before the @ contains letters other than a-z, "
            "which the mail server does not support."
        )
    if len(value) <= 1000 and len(local) <= 64 and _LOCAL.fullmatch(local):
        domain = _ascii_domain(domain)
        if len(domain) <= 253 and _DOMAIN.fullmatch(domain):
            return f"{local}@{domain}"
    raise InvalidInput(
        "An address is not valid. Give one plain address like name@example.org for each "
        "recipient and for the sender, without a name, comment or group."
    )


def _addresses(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(map(check_address, values)))


def envelope_recipients(out: Outgoing, settings: Settings) -> tuple[str, ...]:
    """Return everyone who gets the message, Bcc included, for smtp.send()."""
    recipients = _addresses([*out.to, *out.cc, *out.bcc])
    if len(recipients) > settings.max_recipients:
        raise InvalidInput(
            f"A message can have at most {settings.max_recipients} recipients in total."
        )
    return tuple(recipients)


# --- Headers


def _line(value: str, limit: int) -> str:
    """Return a header value with single spaces. Refuse line breaks and other controls."""
    if re.search("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]", value):
        raise InvalidInput("The subject or a name contains a line break or control character.")
    if len(value) > limit:
        raise InvalidInput(f"The subject or a name is longer than {limit} characters.")
    return " ".join(value.split())


def _encoded_words(text: str) -> Iterator[str]:
    """Encode text as RFC 2047 words that fit into a line together with "Subject:"."""
    word = b""
    for char in [*text, ""]:
        data = char.encode()
        if not char or len(word) + len(data) > 39:
            yield f"=?utf-8?b?{base64.b64encode(word).decode()}?="
            word = b""
        word += data


def _clean(text: str) -> str:
    """Make one line of what a stranger wrote."""
    return " ".join(parse.clean_text(text).split())


def _is_plain(text: str) -> bool:
    return text.isascii() and "=?" not in text  # that would be decoded when read


def _name_words(name: str) -> list[str]:
    if not name:
        return []
    if not _is_plain(name):
        return list(_encoded_words(name))
    if all(re.fullmatch(_ATOM, word) for word in name.split()):
        return name.split()
    escaped = re.sub(r'(["\\])', r"\\\1", name)
    return [f'"{escaped}"']


def _header(name: str, words: Iterable[str]) -> str:
    """Return a header folded between words, or nothing if there are none."""
    lines = [f"{name}:"]
    empty = True
    for word in words:
        if not empty and len(lines[-1]) + 1 + len(word) > _LINE:
            lines.append("")
        lines[-1] += f" {word}"
        empty = False
    return "" if empty else "\r\n".join(lines) + "\r\n"


def _list_words(addresses: list[str]) -> list[str]:
    return [address + "," for address in addresses[:-1]] + addresses[-1:]


_REPLY = r"(?:re|aw|antw|sv)"
_FORWARD = r"(?:fwd|fw|wg)"


def _prefixed(prefix: str, pattern: str, subject: str) -> str:
    """Put a prefix before a stranger's subject, in place of those already there."""
    subject = re.sub(rf"(?i)^(?:{pattern}(?:\[\d{{1,4}}\])? ?: ?)+", "", _clean(subject))
    return f"{prefix} {subject[: MAX_SUBJECT - 10]}".strip()


def _references(original: Message) -> list[str]:
    """Return the References for a reply: the first, and as many of the last as fit."""
    parent = parse.message_ids(original.message_id or "")[:1]
    if not parent:
        return []
    earlier = parse.message_ids(" ".join(original.references or (original.in_reply_to or "",)))
    known = [known_id for known_id in dict.fromkeys(earlier) if known_id != parent[0]]
    left = _MAX_REFERENCES - len(parent[0])
    first, rest = known[:1], known[1:]
    if first and len(first[0]) < left:
        left -= len(first[0])
    else:
        first = []
    kept: list[str] = []
    for known_id in reversed(rest):
        left -= len(known_id)
        if left < 0:
            break
        kept.insert(0, known_id)
    return [*first, *kept, *parent]


# --- Text


def _own_text(text: str) -> str:
    if re.search("[\0\ud800-\udfff]", text):
        raise InvalidInput("The text contains characters that cannot be sent.")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _shown(address: parse.Address) -> str:
    name, mail = _clean(address.name), _clean(address.email)
    return f"{name} <{mail}>" if name and mail else name or mail


def _date(message: Message) -> str:
    date = message.summary.date or message.summary.received
    return f"{date:%Y-%m-%d %H:%M %z}".strip()


def _original_text(message: Message) -> str:
    text = parse.clean_text(message.body).strip("\n")
    if message.next_offset is not None or message.partial:
        text += "\n[The original text was shortened.]"
    return text


def _quoted(message: Message) -> str:
    sender = _shown(message.summary.sender) if message.summary.sender else ""
    lines = [f"On {_date(message)}, {sender or 'unknown'} wrote:"]
    for line in _original_text(message).split("\n"):
        lines.append(f">{line}" if line.startswith(">") else f"> {line}".rstrip())
    return "\n".join(lines)


def _forwarded(message: Message) -> str:
    summary = message.summary

    def people(addresses: tuple[parse.Address, ...]) -> str:
        text = ", ".join(map(_shown, addresses[:_MAX_LISTED]))
        more = len(addresses) - _MAX_LISTED
        return f"{text} and {more} more" if more > 0 else text

    fields = [
        ("From", people((summary.sender,) if summary.sender else ())),
        ("Date", _date(message)),
        ("Subject", _clean(summary.subject)),
        ("To", people(summary.to)),
        ("Cc", people(summary.cc)),
    ]
    head = [f"{name}: {value}" for name, value in fields if value]
    return "\n".join(
        ["---------- Forwarded message ----------", *head, "", _original_text(message)]
    )


# --- Message


def _attach(message: EmailMessage, attachment: Attachment) -> None:
    if attachment.damaged:
        raise InvalidInput("An attachment of the original is damaged and cannot be forwarded.")
    kind = attachment.content_type.lower()
    # EmailMessage would decode an encoded word in the name.
    name = parse.clean_filename((attachment.filename or "").replace("=?", "=_")) or "attachment"
    if kind == "message/rfc822" and not name.lower().endswith(".eml"):
        name += ".eml"
    # Messages must not be base64 encoded, and unencoded they could contain anything.
    if not re.fullmatch(r"[a-z0-9.+_-]{1,100}/[a-z0-9.+_-]{1,100}", kind) or kind.startswith(
        ("message/", "multipart/")
    ):
        kind = "application/octet-stream"
    maintype, _, subtype = kind.partition("/")
    charset = attachment.charset or ""
    known = maintype == "text" and re.fullmatch(r"[A-Za-z0-9._:-]{1,40}", charset)
    message.add_attachment(
        attachment.data,
        maintype=maintype,
        subtype=subtype,
        filename=name,
        params={"charset": charset} if known else None,
    )


def build(
    out: Outgoing, original: Original | None, now: datetime, settings: Settings
) -> EmailMessage:
    """Return the message, ready for smtp.send() and, as bytes, for ImapSession.append().

    `original` is the message named by out.in_reply_to or out.forward. The recipients are
    not required here, so that a draft can do without; see envelope_recipients().
    """
    if out.in_reply_to and out.forward:
        raise InvalidInput("A message can be a reply or a forward, not both.")
    if (original and original.message.summary.id) != (out.in_reply_to or out.forward):
        raise ValueError("the original is not the message that was asked for")

    sender = check_address(out.sender)
    envelope_recipients(out, settings)
    subject = None if out.subject is None else _line(out.subject, MAX_SUBJECT)
    text = _own_text(out.text)
    references: list[str] = []
    if original:
        message = original.message
        if out.in_reply_to:
            prefix, pattern, quote = "Re:", _REPLY, _quoted
            references = _references(message)
        else:
            prefix, pattern, quote = "Fwd:", _FORWARD, _forwarded
        if subject is None:
            subject = _prefixed(prefix, pattern, message.summary.subject)
        text = "\n\n".join(part for part in (text.rstrip("\n"), quote(message)) if part)
    subject = subject or ""

    head = "".join(
        [
            _header("Date", [format_datetime(now.astimezone(UTC))]),
            _header("From", [*_name_words(_line(out.sender_name or "", MAX_NAME)), f"<{sender}>"]),
            _header("To", _list_words(_addresses(out.to))),
            _header("Cc", _list_words(_addresses(out.cc))),
            _header("Subject", subject.split() if _is_plain(subject) else _encoded_words(subject)),
            _header("Message-ID", [f"<{secrets.token_hex(16)}@{settings.mail_hostname}>"]),
            _header("In-Reply-To", references[-1:]),
            _header("References", references),
        ]
    )
    result = email.message_from_string(head, _class=EmailMessage, policy=_POLICY)
    result.set_content(text)
    if out.forward and original:
        for attachment in original.attachments:
            _attach(result, attachment)
    return result
