"""Event log: one JSON object per line on stdout (spec 6)."""

import json
import sys
from datetime import UTC, datetime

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
    }
)


def log_event(event: str, /, **fields: str | int | float | bool | None) -> None:
    """Write one event. Keys are `event`, the fields as given, then `time` (UTC).

    The order and compact form are public: the CrowdSec parser reads them.
    Values must be fixed strings, identifiers or numbers, never exception text or
    mail server responses.
    """
    unknown = fields.keys() - _FIELDS
    if unknown:
        raise ValueError(f"field not allowed in the log: {', '.join(sorted(unknown))}")
    time = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    record = {"event": event, **fields, "time": time}
    # ensure_ascii (the default) also escapes U+2028 and other Unicode line breaks.
    line = json.dumps(record, separators=(",", ":"), allow_nan=False)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()
