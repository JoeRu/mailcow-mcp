"""Message and contact IDs as the AI client sees them.

An ID names folder, UIDVALIDITY and UID, or an address book and a card. It is not secret and
grants nothing: the mailbox comes from the connection. The checksum only catches IDs that a
client shortened or changed by mistake.

A contact ID begins with four zero bytes, where a message ID has its UIDVALIDITY, which is never
0. So neither is taken for the other. An event ID has a byte after them with which no name of an
address book begins.
"""

import base64
import hashlib
import re
import struct
from dataclasses import dataclass, field

from mailcow_mcp.mail.errors import InvalidInput

_NUMBERS = struct.Struct(">II")
_CHECKSUM = 8
_MAX_FOLDER = 4096  # bytes; Dovecot's limit
_MAX_TEXT = (_CHECKSUM + _NUMBERS.size + _MAX_FOLDER) * 4 // 3 + 1
_CONTACT = bytes(4)
_EVENT = _CONTACT + b"\1"
_MAX_CONTACT = 2000  # bytes of book and card
_UNFIT = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_BAD_CONTACT = "The contact ID is not valid. Use an ID exactly as it was returned."
_BAD_EVENT = "The event ID is not valid. Use an ID exactly as it was returned."


@dataclass(frozen=True)
class MessageId:
    folder: str = field(repr=False)
    uidvalidity: int
    uid: int


@dataclass(frozen=True)
class ContactId:
    book: str = field(repr=False)
    card: str = field(repr=False)


@dataclass(frozen=True)
class EventId:
    calendar: str = field(repr=False)
    event: str = field(repr=False)  # of the resource, which need not be the UID


def to_text(data: bytes) -> str:
    """Encode data with a checksum, URL-safe and without padding."""
    checked = hashlib.sha256(data).digest()[:_CHECKSUM] + data
    return base64.urlsafe_b64encode(checked).rstrip(b"=").decode()


def from_text(text: str) -> bytes | None:
    """Reverse to_text(). Return None for anything it cannot have produced."""
    if len(text) > _MAX_TEXT or not re.fullmatch(r"[A-Za-z0-9_-]+", text) or len(text) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))[_CHECKSUM:]
    # Comparing the text also rejects unused bits in the last character.
    return data if to_text(data) == text else None


def folder_bytes(folder: str) -> bytes:
    """Return a folder name as UTF-8, or raise InvalidInput if no folder can have it."""
    data = folder.encode("utf-8", "replace")
    if not data or len(data) > _MAX_FOLDER or re.search(r"[\0\r\n\ud800-\udfff]", folder):
        raise InvalidInput("The folder name is not valid.")
    return data


def encode(m: MessageId) -> str:
    folder = folder_bytes(m.folder)
    if not (0 < m.uidvalidity < 2**32 and 0 < m.uid < 2**32):
        raise InvalidInput("The message ID is not valid.")
    return to_text(_NUMBERS.pack(m.uidvalidity, m.uid) + folder)


def decode(s: str) -> MessageId:
    data = from_text(s)
    if data is not None and len(data) > _NUMBERS.size:
        uidvalidity, uid = _NUMBERS.unpack_from(data)
        folder = data[_NUMBERS.size :].decode("utf-8", "replace")
        mid = MessageId(folder, uidvalidity, uid)
        # Encoding again applies every rule above, including valid UTF-8.
        if uidvalidity and uid and "\0" not in folder and encode(mid) == s:
            return mid
    raise InvalidInput("The message ID is not valid. Use an ID exactly as it was returned.")


def _encode_steps(prefix: bytes, steps: tuple[str, str]) -> str | None:
    """Both names are used as one step of a path each. A quotation mark is left to the session."""
    if all(step not in ("", ".", "..") and not _UNFIT.search(step) for step in steps):
        data = "\0".join(steps).encode()
        if len(data) <= _MAX_CONTACT:
            return to_text(prefix + data)
    return None


def _decode_steps(prefix: bytes, s: str) -> tuple[str, str] | None:
    data = from_text(s)
    if data is not None and data.startswith(prefix):
        first, _, second = data[len(prefix) :].decode("utf-8", "replace").partition("\0")
        # Encoding again applies every rule above, including valid UTF-8.
        if _encode_steps(prefix, (first, second)) == s:
            return first, second
    return None


def encode_contact(c: ContactId) -> str:
    if text := _encode_steps(_CONTACT, (c.book, c.card)):
        return text
    raise InvalidInput(_BAD_CONTACT)


def decode_contact(s: str) -> ContactId:
    if steps := _decode_steps(_CONTACT, s):
        return ContactId(*steps)
    raise InvalidInput(_BAD_CONTACT)


def encode_event(e: EventId) -> str:
    if text := _encode_steps(_EVENT, (e.calendar, e.event)):
        return text
    raise InvalidInput(_BAD_EVENT)


def decode_event(s: str) -> EventId:
    if steps := _decode_steps(_EVENT, s):
        return EventId(*steps)
    raise InvalidInput(_BAD_EVENT)
