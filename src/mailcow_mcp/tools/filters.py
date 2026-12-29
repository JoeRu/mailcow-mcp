"""Tools for mail filters (docs/superpowers/specs/2026-12-25-sieve-filters-design.md).

A filter works for every future mail and stays when the access has ended. So no script is stored
or activated before our own rules have checked exactly the text that is used, whoever asks for it.
The only exception is SOGo's own script, which the user has set up there: it can be activated
and copied to an inactive script as it is.
"""

from collections.abc import Callable
from contextlib import suppress
from typing import Annotated, Any

from mcp_types import ToolAnnotations
from pydantic import Field

from mailcow_mcp.config import Permission
from mailcow_mcp.logging import log_event, log_internal_error
from mailcow_mcp.mail.errors import (
    InvalidInput,
    MailError,
    NotFound,
    ScriptExists,
    TooLarge,
    Uncertain,
)
from mailcow_mcp.mail.sieve import ScriptSession
from mailcow_mcp.mail.sieve_rules import (
    MAX_SCRIPT,
    ScriptRefused,
    available,
    check_script,
    read_forwards,
    read_script,
    survey,
)
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import Call, ConnectionEnded, Tool
from mailcow_mcp.tools.results import Answer, Arguments, ChangedScript

_NOTHING = "Nothing was changed."
_SOGO = "sogo"
_MAX_NAME = 128  # A longer name is refused by ScriptSession, also with the mark of cut().
_MAX_PROBLEM = 2000  # characters of the server's message

_UNKNOWN = (
    "The connection ended before the mail server confirmed the change. Call list_sieve_scripts and "
    "get_sieve_script to see whether it was made before trying again."
)
_IF_MADE = "The following applies if the change was made."
_MORE = "Only 100 scripts are listed, the active one among them. There are more."
_NOT_ACTIVE = "The script is stored but not active. To use it, call activate_sieve_script."
_NOT_FORWARDING = (
    "The script is not active, so it forwards nothing yet. The forwarding takes effect when it is "
    "activated with activate_sieve_script."
)
_AT_ONCE = "This is the active script, so the change takes effect at once, for all new mail."
_KEEP_TEXT = "untrusted_previous_script is the only copy of the old text. Show it to the user."
_SWITCHED = (
    "Only one script is active at a time. The one that was active before no longer runs, including "
    "an automatic reply in it. If it cannot be activated here again, the user can do that in "
    "webmail or another mail program."
)
_SOGO_OFF = (
    "The script that was active before belongs to SOGo, the webmail. Filters, forwarding and the "
    "vacation message that are set up there do not work until it is active again. Tell the user."
)
_SOGO_UNCHECKED = (
    "The script sogo was not checked. It has what the user set up in SOGo, the webmail, and may "
    "contain a forwarding. get_sieve_script shows it. Tell the user."
)
_COPIED = (
    "The script is a copy of the rules set up in SOGo, the webmail, and is not active. sogo was "
    "not changed and keeps running as before. To use the copy, call activate_sieve_script."
)
_NOT_COPIED = (
    "Nothing was created: the webmail rules use the parts in not_taken, which this server never "
    "accepts. The user can change these rules in SOGo."
)
_STAYS = "The filter keeps working after the access of this AI application has ended."
_RULES = (
    "fileinto works only with existing folders of the user, named as in list_folders. To delete "
    'mail, use fileinto "Trash". '
    ":regex takes POSIX extended expressions without regard to ASCII case: . ^ $ ( | ) * + ? "
    r"{n,m} [a-z] [^a-z] [[:alnum:]], and \ only before punctuation. Not \d \w \s \b, (?...), "
    "a+? or \\1. In a script in quotation marks, write each \\ twice. Letters that are not ASCII "
    "are several characters there: write (u|ü) instead of [uü]; [äöüß]+ also finds other "
    "letters, such as é. ^ and $ are the beginning and end of the whole text, not of a line: in a "
    "body, look for (^|[[:space:]])word. Write \\$ for a dollar sign. Prefer :contains or "
    ":matches for simple searches."
)
_REPLIES = 'vacation needs ":days" with at least 1.'
_NO_REPLIES = "vacation, an automatic reply, needs the permission 'Send', too."
_CRITICAL = (
    "To forward mail (redirect) or to delete or reject it (discard, reject, ereject), the user "
    "must have ticked the box for it at sign-in: 'Filters may forward mail to others', only to "
    "the addresses listed there, or 'Filters may delete or reject mail'. The administrator can "
    "switch the boxes off (MCP_ALLOW_FILTER_FORWARD, MCP_ALLOW_FILTER_DELETE)."
)


# --- What applies to several tools


def _is_sogo(name: str) -> bool:
    return name.casefold() == _SOGO


def _refuse_sogo(*names: str) -> None:
    if any(map(_is_sogo, names)):
        raise InvalidInput(
            "The script with the name sogo belongs to SOGo, the webmail, which would overwrite "
            f"changes. The user can change these filters there. {_NOTHING}"
        )


def _may_send(call: Call) -> bool:
    return call.grant.permission >= Permission.SEND


def _check_text(call: Call, script: str, folders: frozenset[str]) -> None:
    check_script(
        script,
        folders,
        may_send=_may_send(call),
        allow_delete=call.grant.delete,
        forward_to=call.grant.forward_to,
    )


async def _check(call: Call, script: str) -> None:
    """Raise ScriptRefused unless this connection may store the script. Sends nothing of it."""
    await call.mailbox(lambda session: _check_text(call, script, session.own_folders()))


def _new_forwardings(script: str, old: str | None) -> tuple[tuple[str, ...], bool]:
    """Return the addresses that script forwards to and old does not, and whether for one of
    them no copy stays. script must have passed the check, so each address is a listed one.

    An old text that cannot be read counts as one without forwardings: better to name too many.
    """
    known = set[str]()
    if old is not None:
        with suppress(ScriptRefused):
            known = {address.lower() for address, _ in read_forwards(old)}
    new = [(a.lower(), stays) for a, stays in read_forwards(script) if a.lower() not in known]
    return tuple(dict.fromkeys(a for a, _ in new)), not all(stays for _, stays in new)


def _log_forwarding(call: Call, new_forwardings: tuple[str, ...]) -> None:
    """Record that a change added forwardings: how many, never to which addresses."""
    if new_forwardings:
        log_event(
            "forwarding_added",
            connection=call.credentials.connection_id,
            mailbox=call.credentials.mailbox,
            count=len(new_forwardings),
        )


def _find(session: ScriptSession, name: str) -> str | None:
    """Return the text of a script, or None if there is none. An unreadable one is an error."""
    # Not with scripts(), which leaves some out.
    try:
        return session.get(name)
    except NotFound:
        return None


def _active(session: ScriptSession) -> str | None:
    return next((script.name for script in session.scripts() if script.active), None)


def _refuse_foreign(call: Call, text: str) -> None:
    """Refuse to change a script that this connection could not have stored.

    Its folders may be gone, which is no reason to keep it.
    """
    try:
        script = read_script(text, allow_delete=call.grant.delete, forward_to=call.grant.forward_to)
        if not script.replies or _may_send(call):
            return
        reason = f"It sends automatic replies. {_NO_REPLIES}"
    except ScriptRefused as error:
        reason = error.user_message
    raise ScriptRefused(
        "The existing script contains something that is not allowed here, so the user must have "
        "set it up elsewhere. Only the user can change it, in webmail or another mail program. "
        f"{reason} {_NOTHING}"
    )


def _uncertain(call: Call, result: ChangedScript) -> None:
    """Say what to answer if the result of the change that is sent next remains unknown.

    To be called right before that: until then, a call that is given up changes nothing any more,
    and from then on, its answer has the old text.
    """
    call.begin(Answer(result=result, count=0, outcome="uncertain"))


async def _change[R: results.Result](call: Call, change: Callable[[ScriptSession], R]) -> Answer:
    try:
        result = await call.sieve(change)
    except Uncertain:
        if call.known.answer is None:
            raise
        return call.known.answer
    except (MailError, ConnectionEnded):  # nothing was changed
        raise
    except Exception as error:
        if call.known.answer is None:
            raise
        log_internal_error(error)
        return call.known.answer  # an error would lose the old text
    return Answer(result=result, count=1)


# --- Reading


class NoArguments(Arguments):
    pass


async def list_sieve_scripts(call: Call, _: NoArguments) -> Answer:
    found, more = await call.sieve(lambda session: (session.scripts(), session.more_scripts))
    items = [
        results.ScriptItem(
            untrusted_name=results.cut(script.name, _MAX_NAME),
            active=script.active,
            managed_by_sogo=_is_sogo(script.name),
        )
        for script in found
    ]
    notes = [results.UNTRUSTED, _MORE] if more else [results.UNTRUSTED]
    return Answer(result=results.Scripts(scripts=items, notes=notes), count=len(items))


ScriptName = Annotated[
    str,
    # ScriptSession knows the rules for names. This only keeps the schema bounded.
    Field(
        min_length=1,
        max_length=1000,
        description="Name of the script. At most 128 characters and 200 bytes.",
    ),
]
ScriptText = Annotated[
    str,
    Field(
        # check_script has the real limit, which is in bytes.
        max_length=500_000,
        description=(
            f"The whole Sieve script (RFC 5228), at most {MAX_SCRIPT // 1024} KB. :regex takes "
            r"POSIX extended expressions with [0-9] and [[:alnum:]_] instead of \d and \w, without "
            "references such as \\1 and without a+?."
        ),
    ),
]


class OneScript(Arguments):
    name: ScriptName


async def get_sieve_script(call: Call, arguments: OneScript) -> Answer:
    name = arguments.name
    text, active = await call.sieve(lambda session: (session.get(name), _active(session) == name))
    result = results.Script(
        untrusted_name=name, untrusted_script=text, active=active, notes=[results.UNTRUSTED]
    )
    return Answer(result=result, count=1)


class CheckScript(Arguments):
    script: ScriptText


async def check_sieve_script(call: Call, arguments: CheckScript) -> Answer:
    try:
        await _check(call, arguments.script)
    except ScriptRefused as error:
        refused = results.CheckedScript(valid=False, problem=error.user_message)
        return Answer(result=refused, count=1)
    problem = await call.sieve(lambda session: session.check(arguments.script))
    if problem is None:
        return Answer(result=results.CheckedScript(valid=True), count=1)
    result = results.CheckedScript(
        valid=False,
        untrusted_problem=results.cut(problem, _MAX_PROBLEM),
        notes=[results.UNTRUSTED],
    )
    return Answer(result=result, count=1)


async def get_sieve_capabilities(call: Call, _: NoArguments) -> Answer:
    offered = await call.sieve(lambda session: session.extensions())
    found = available(
        offered,
        may_send=_may_send(call),
        allow_delete=call.grant.delete,
        can_forward=call.grant.forward,
    )
    result = results.SieveCapabilities(
        extensions=found.extensions,
        commands=found.commands,
        tests=found.tests,
        not_allowed=found.refused,
        notes=[_RULES, _REPLIES if _may_send(call) else _NO_REPLIES, _CRITICAL],
    )
    return Answer(result=result, count=1)


# --- Changing


class PutScript(Arguments):
    name: ScriptName
    script: ScriptText
    replace: Annotated[
        bool, Field(description="true: overwrite a script with this name if there is one.")
    ] = False


async def put_sieve_script(call: Call, arguments: PutScript) -> Answer:
    name, script = arguments.name, arguments.script
    _refuse_sogo(name)
    await _check(call, script)

    def put(session: ScriptSession) -> ChangedScript:
        try:
            previous = _find(session, name)
        except TooLarge:
            raise TooLarge(
                "There is a script with this name that is too large to be read here, so it cannot "
                f"be replaced. {_NOTHING}"
            ) from None
        if previous is not None:
            if not arguments.replace:
                raise ScriptExists(
                    f"{ScriptExists.default} To overwrite it, set replace to true after the user "
                    "has agreed."
                )
            _refuse_foreign(call, previous)
        new_forwardings, no_copy = _new_forwardings(script, previous)
        active = _active(session) == name
        notes = [_AT_ONCE, _STAYS] if active else [_STAYS]
        if previous is not None:
            notes += [_KEEP_TEXT, results.UNTRUSTED]
        if new_forwardings and not active:
            notes.insert(0, _NOT_FORWARDING)
        _uncertain(
            call,
            results.StoredScript(
                status="uncertain",
                active=active,
                untrusted_previous_script=previous,
                new_forwardings=new_forwardings,
                no_copy=no_copy,
                notes=[_UNKNOWN, _IF_MADE, *notes],
            ),
        )
        # Another program could still store a script with this name now. ManageSieve has no
        # command that prevents it.
        try:
            session.put(name, script)
        except MailError as error:
            if type(error) is not MailError:
                raise
        else:
            _log_forwarding(call, new_forwardings)
            return results.StoredScript(
                status="done",
                active=active,
                untrusted_previous_script=previous,
                new_forwardings=new_forwardings,
                no_copy=no_copy,
                notes=notes if active else [_NOT_ACTIVE, *notes],
            )
        raise MailError(
            "The mail server refused the script, so nothing was stored. check_sieve_script returns "
            "what it says about the script."
        )

    return await _change(call, put)


async def activate_sieve_script(call: Call, arguments: OneScript) -> Answer:
    name = arguments.name
    # Only this spelling is SOGo's. It has what the user set up there, also a forwarding.
    is_sogos = name == _SOGO
    folders = (
        frozenset[str]() if is_sogos else await call.mailbox(lambda session: session.own_folders())
    )

    def activate(session: ScriptSession) -> ChangedScript:
        active = _active(session)
        previous = None if active is None else results.cut(active, _MAX_NAME)
        new_forwardings: tuple[str, ...] = ()
        no_copy = False
        if not is_sogos:
            script = session.get(name)
            _check_text(call, script, folders)
            # What begins: compared with the script that was active until now. It is only read
            # if there is something to compare.
            if active != name and read_forwards(script):
                old = None
                if active is not None:
                    try:
                        old = session.get(active)
                    except MailError as error:  # a text that cannot be read
                        if type(error) not in (MailError, TooLarge):
                            raise
                new_forwardings, no_copy = _new_forwardings(script, old)
        notes = [_SOGO_UNCHECKED, _STAYS] if is_sogos else [_STAYS]
        if active is not None and active != name:
            notes += [_SWITCHED, results.UNTRUSTED]
            if _is_sogo(active):
                notes.insert(0, _SOGO_OFF)
        _uncertain(
            call,
            results.ActivatedScript(
                status="uncertain",
                untrusted_previous_name=previous,
                new_forwardings=new_forwardings,
                no_copy=no_copy,
                notes=[_UNKNOWN, _IF_MADE, *notes],
            ),
        )
        # What remains: another program with a password of the user could replace the script
        # between our check and this command, because ManageSieve activates by name. Our own
        # calls cannot, because those for one mailbox take turns.
        session.activate(name)
        _log_forwarding(call, new_forwardings)
        return results.ActivatedScript(
            status="done",
            untrusted_previous_name=previous,
            new_forwardings=new_forwardings,
            no_copy=no_copy,
            notes=notes,
        )

    return await _change(call, activate)


async def delete_sieve_script(call: Call, arguments: OneScript) -> Answer:
    name = arguments.name
    _refuse_sogo(name)

    def delete(session: ScriptSession) -> ChangedScript:
        text = session.get(name)
        if _active(session) == name:
            raise InvalidInput(
                f"The active script cannot be deleted. Activate another one first. {_NOTHING}"
            )
        _refuse_foreign(call, text)
        _uncertain(
            call,
            results.DeletedScript(
                status="uncertain",
                untrusted_previous_script=text,
                notes=[_UNKNOWN, _KEEP_TEXT, results.UNTRUSTED],
            ),
        )
        session.delete(name)
        return results.DeletedScript(
            status="done", untrusted_previous_script=text, notes=[_KEEP_TEXT, results.UNTRUSTED]
        )

    return await _change(call, delete)


class RenameScript(Arguments):
    name: ScriptName
    new_name: ScriptName


async def rename_sieve_script(call: Call, arguments: RenameScript) -> Answer:
    name, new_name = arguments.name, arguments.new_name
    _refuse_sogo(name, new_name)

    def rename(session: ScriptSession) -> ChangedScript:
        _refuse_foreign(call, session.get(name))
        if _find(session, new_name) is not None:
            raise ScriptExists
        _uncertain(call, ChangedScript(status="uncertain", notes=[_UNKNOWN]))
        session.rename(name, new_name)
        return ChangedScript(status="done")

    return await _change(call, rename)


class TakeOver(Arguments):
    name: ScriptName


async def take_over_sogo_rules(call: Call, arguments: TakeOver) -> Answer:
    name = arguments.name
    _refuse_sogo(name)

    def take_over(session: ScriptSession) -> results.TakenOver:
        text = _find(session, _SOGO)
        if text is None:
            raise NotFound(
                "There are no webmail rules, so there is nothing to take over. " + _NOTHING
            )
        if _find(session, name) is not None:
            raise ScriptExists
        try:
            found = survey(text)
        except ScriptRefused as error:
            raise ScriptRefused(
                f"The webmail rules cannot be taken over. {error.user_message} {_NOTHING}"
            ) from None
        result = results.TakenOver(
            name=name,
            rule_count=found.rules,
            forwardings=tuple(results.cut(a, results.MAX_ADDRESS) for a in found.forwards),
            auto_reply=found.replies,
            not_taken=list(found.not_taken),
            notes=[_NOT_COPIED] if found.not_taken else [_COPIED],
        )
        if found.not_taken:
            return result
        unknown = result.model_copy(update={"notes": [_UNKNOWN, _IF_MADE, *result.notes]})
        call.begin(Answer(result=unknown, count=0, outcome="uncertain"))
        session.put(name, text)
        _log_forwarding(call, found.forwards)
        return result

    return await _change(call, take_over)


# --- The list


_READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)


def _hints(*, destructive: bool = True, idempotent: bool = False) -> ToolAnnotations:
    return ToolAnnotations(
        read_only_hint=False,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=False,
    )


TOOLS: list[Tool[Any]] = [
    Tool(
        name="list_sieve_scripts",
        title="List filter scripts",
        description=(
            "List the mailbox's filter scripts (Sieve) and which one is active. Only one is active "
            "at a time. The script sogo contains the filters, forwarding and vacation message that "
            "the user set up in SOGo, the webmail."
        ),
        permission=Permission.READ,
        filters=True,
        arguments=NoArguments,
        result=results.Scripts,
        run=list_sieve_scripts,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="get_sieve_script",
        title="Read a filter script",
        description="Get the text of a filter script, and whether it is active.",
        permission=Permission.READ,
        filters=True,
        arguments=OneScript,
        result=results.Script,
        run=get_sieve_script,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="check_sieve_script",
        title="Check a filter script",
        description=(
            "Check whether a filter script would be accepted, first by the rules of this server, "
            "then by the mail server. Stores and changes nothing. get_sieve_capabilities lists "
            "what is allowed."
        ),
        permission=Permission.READ,
        filters=True,
        arguments=CheckScript,
        result=results.CheckedScript,
        run=check_sieve_script,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="get_sieve_capabilities",
        title="List what filters can do",
        description=(
            "List the extensions, commands and tests that a filter script can use here, and what "
            "is not allowed, such as forwarding, rejecting or deleting mail without the right for "
            "it. Also how to write regular expressions."
        ),
        permission=Permission.READ,
        filters=True,
        arguments=NoArguments,
        result=results.SieveCapabilities,
        run=get_sieve_capabilities,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="put_sieve_script",
        title="Store a filter script",
        description=(
            "Store a filter script under a name. Show it to the user before. A new script does "
            "nothing until it is activated; overwriting the active one takes effect at once, and "
            "the filter keeps working after the access of this AI application has ended. "
            "An existing script is overwritten only with replace = true, and its old text is "
            "returned. Forwarding, rejecting and deleting mail are refused unless the user has "
            "allowed it at sign-in, see get_sieve_capabilities. The script sogo "
            "cannot be overwritten. mailcow puts spam into Junk only after this script, and not "
            "if fileinto has moved the mail: so use fileinto only if "
            'not header :contains "X-Spam-Flag" "YES", unless the user wants spam there, too.'
        ),
        permission=Permission.READ,
        filters=True,
        changes=True,
        arguments=PutScript,
        result=results.StoredScript,
        run=put_sieve_script,
        annotations=_hints(),
        not_done=_NOTHING,
    ),
    Tool(
        name="activate_sieve_script",
        title="Activate a filter script",
        description=(
            "Make a stored script the active one, for all new mail. It keeps working after the "
            "access of this AI application has ended: say so when you show it to the user before. "
            "Only one script is active at a time: the one that was active before is switched off, "
            "including an automatic reply in it, and its name is returned. If that was sogo, the "
            "filters, forwarding and vacation message set up in SOGo stop working."
        ),
        permission=Permission.READ,
        filters=True,
        changes=True,
        arguments=OneScript,
        result=results.ActivatedScript,
        run=activate_sieve_script,
        annotations=_hints(idempotent=True),
        not_done=_NOTHING,
    ),
    Tool(
        name="delete_sieve_script",
        title="Delete a filter script",
        description=(
            "Delete a filter script for good and return its text. The active script and the script "
            "sogo cannot be deleted."
        ),
        permission=Permission.READ,
        filters=True,
        changes=True,
        arguments=OneScript,
        result=results.DeletedScript,
        run=delete_sieve_script,
        annotations=_hints(),
        not_done=_NOTHING,
    ),
    Tool(
        name="rename_sieve_script",
        title="Rename a filter script",
        description=(
            "Rename a filter script. It stays active if it is. A name that exists already and the "
            "name sogo are refused."
        ),
        permission=Permission.READ,
        filters=True,
        changes=True,
        arguments=RenameScript,
        result=ChangedScript,
        run=rename_sieve_script,
        annotations=_hints(),
        not_done=_NOTHING,
    ),
    Tool(
        name="take_over_sogo_rules",
        title="Take over the webmail rules",
        description=(
            "Copy the script sogo, with the filters, forwarding and vacation message set up in "
            "SOGo, the webmail, unchanged into a new script, so that it can be managed here. The "
            "copy is not active and sogo stays as it is. A name that exists already is refused. "
            "If sogo uses variables, encoded-character or include, nothing is created."
        ),
        permission=Permission.READ,
        filters=True,
        changes=True,
        arguments=TakeOver,
        result=results.TakenOver,
        run=take_over_sogo_rules,
        annotations=_hints(destructive=False),
        not_done=_NOTHING,
    ),
]
