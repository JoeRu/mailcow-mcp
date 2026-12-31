"""Tools for calendars (docs/superpowers/specs/2026-12-26-calendar-design.md).

What others can write, such as the title of a calendar, is in a field whose name begins with
"untrusted_". A failure is never shown as "no calendars".
"""

from typing import Any

from mcp_types import ToolAnnotations

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.dav.client import Calendar
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import Call, Tool
from mailcow_mcp.tools.results import Answer, Arguments

_MAX_TITLE = 500
_NO_WRITE = "This connection may only read calendars."
_NOT_SHARED = "This connection may not write into calendars that belong to others."


class NoArguments(Arguments):
    pass


def _item(calendar: Calendar, grant: Grant) -> results.CalendarItem:
    """Writable is what the server and the rights of the connection both allow."""
    reason = calendar.reason
    if reason is None and grant.calendar != "write":
        reason = _NO_WRITE
    if reason is None and calendar.kind != "own" and not grant.calendar_shared:
        reason = _NOT_SHARED
    return results.CalendarItem(
        name=calendar.name,
        untrusted_title=results.cut(calendar.title, _MAX_TITLE),
        kind=calendar.kind,
        writable=reason is None,
        reason=reason,
    )


async def list_calendars(call: Call, arguments: NoArguments) -> Answer:
    found = await call.calendar(lambda session: session.calendars())
    items = [_item(each, call.grant) for each in found]
    result = results.Calendars(calendars=items, notes=[results.UNTRUSTED])
    return Answer(result=result, count=len(items))


TOOLS: list[Tool[Any]] = [
    Tool(
        name="list_calendars",
        title="List calendars",
        description=(
            "List the user's calendars in SOGo, the webmail: the own ones and those shared with "
            "the user, and whether this connection may write into each."
        ),
        permission=Permission.READ,
        calendar=True,
        arguments=NoArguments,
        result=results.Calendars,
        run=list_calendars,
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
    ),
]
