"""Event log: one JSON object per line on stdout (spec 6)."""

import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

# The reasons are a public interface, like the event names. Those of signin_failed are in
# signin/method.py, those of oauth_rejected in oauth/errors.py.
RequestReason = Literal[
    # Any request
    "host_refused",
    "origin_refused",
    "method_refused",
    "request_too_large",
    "server_busy",
    "answer_not_read",
    # The sign-in page
    "request_malformed",
    "csrf_failed",
    "permission_refused",
    "signin_unknown",
    "signin_expired",
    "signin_busy",
]
TokenReason = Literal["token_invalid"]
EndReason = Literal["credentials_rejected", "revoked", "code_reused", "refresh_reused", "expired"]
StorageReason = Literal["registrations", "signins"]
PurgeReason = Literal["blocked", "failed"]
ForwardingReason = Literal["not_trusted", "certificate", "check_failed"]
GateReason = Literal["address_refused", "request_malformed", "wrong_side", "busy"]
GateTarget = Literal["addon", "dovecot", "postfix", "nginx", "internet"]
ContactsReason = Literal["no_gate", "write_without_contacts"]
CalendarReason = Literal["no_gate"]
Outcome = Literal[
    "ok",
    "partial",  # some messages could not be changed
    "sent_copy_failed",
    "uncertain",  # a message may have been sent, or a change made
    "cancelled",
    "unknown_tool",
    "permission_denied",
    "invalid_input",
    "shared_folder_refused",
    "folder_exists",
    "filter_refused",  # the script contains something that is not allowed
    "script_exists",
    "sieve_not_allowed",  # by the app password
    "dav_not_allowed",  # by the app password
    "contacts_unavailable",  # this mailbox has none
    "calendar_not_allowed",  # by the app password
    "calendar_unavailable",  # this mailbox has none
    "changed_meanwhile",  # the appointment is not the one that was read
    "scope_needed",  # one time of a series, or all of it?
    "series_has_exceptions",  # so its times cannot be changed as a whole
    "has_participants",  # SOGo could send mail to them
    "unsupported_event",  # an unusual form of an appointment
    "foreign_calendar",  # not an own calendar, without the right for others
    "not_writable",  # not an own address book
    "address_change_forbidden",
    "conflict",  # changed since it was read, or exists already
    "rejected",  # SOGo forbade the write
    "signed_out",
    "not_found",
    "stale_id",
    "too_large",
    "over_quota",
    "send_limit",
    "rate_limited",
    "sender_refused",
    "recipient_refused",
    "refused",
    "temporary",
    "busy",  # no room in this server at the moment
    "too_many_this_hour",  # the quota of changes through selections
    "change_limit",  # the quota of calendar changes, per hour or day
    "certificate",
    "storage_unavailable",
    "internal_error",
]

# An allowlist, so that logging a subject or password fails visibly.
_FIELDS = frozenset(
    {
        "ip",
        "mailbox",
        "reason",
        "client_id",
        "connection",
        "tool",
        "count",
        "outcome",
        "duration_ms",
        "version",
        "detail",
        "permission",
        "filters",
        "contacts",
        "contacts_write",
        "contacts_write_address",
        "contacts_write_delete",
        "calendar",
        "calendar_shared",
        "calendar_invite",
        "client",
        "size",
        "recipient_count",
        # The gate
        "target",
        "gate",
        # Settings
        "max_permission",
        "require_app_password",
        "allow_dcr",
        "allow_filters",
        "allow_contacts",
        "allow_contact_write",
        "allow_calendar",
        "allow_calendar_shared",
        "allow_calendar_invite",
        "allow_forward",
        "allow_delete",
        "allow_shared",
        "send_limit_per_hour",
        "max_recipients",
        "attachment_max_mb",
        "forward_max_mb",
        "refresh_token_days",
    }
)
_MAX_VALUE = 300  # characters. Addresses, host names and IDs are shorter.


def log_event(event: str, /, **fields: str | int | float | bool | None) -> None:
    """Write one event. Keys are `event`, the fields as given, then `time` (UTC).

    The order and compact form are public: the CrowdSec parser reads them.
    Values must be fixed strings, identifiers or numbers, never exception text or
    mail server responses.
    """
    unknown = fields.keys() - _FIELDS
    if unknown:
        raise ValueError(f"field not allowed in the log: {', '.join(sorted(unknown))}")
    values = {
        name: value[:_MAX_VALUE] if isinstance(value, str) else value
        for name, value in fields.items()
    }
    time = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    record = {"event": event, **values, "time": time}
    # ensure_ascii (the default) also escapes U+2028 and other Unicode line breaks.
    line = json.dumps(record, separators=(",", ":"), allow_nan=False)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def log_internal_error(error: BaseException) -> None:
    """Report a mistake in our code: where it happened and its type, but not its text."""
    trace = error.__traceback__
    while trace and trace.tb_next:
        trace = trace.tb_next
    place = f"{Path(trace.tb_frame.f_code.co_filename).stem}:{trace.tb_lineno}" if trace else "?"
    log_event("internal_error", detail=f"{type(error).__name__} in {place}")


_TOO_MANY_CONNECTIONS = ("uvicorn.error", "Exceeded concurrency limit.")
"""What uvicorn warns of when it refuses a request because of limit_concurrency."""


class _LibraryHandler(logging.Handler):
    """Reports that a library logged an error, without its text, which may contain mail,
    credentials or requests."""

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno < logging.ERROR:
            if (record.name, record.msg) == _TOO_MANY_CONNECTIONS:
                busy: RequestReason = "server_busy"
                log_event("request_rejected", ip=None, reason=busy)
            return
        log_event("internal_error", detail=record.name.partition(".")[0])


def replace_library_logs() -> None:
    """Send the log of all libraries to our own. Nothing they say about a request gets out."""
    logging.raiseExceptions = False  # would print the record if a handler fails
    root = logging.getLogger()
    root.handlers = [_LibraryHandler(logging.WARNING)]
    root.setLevel(logging.WARNING)
    for name in list(logging.root.manager.loggerDict):
        logging.getLogger(name).handlers.clear()
