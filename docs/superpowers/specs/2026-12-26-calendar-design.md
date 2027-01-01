# Calendar, reading and writing: design

- **Date:** 2026-12-26
- **Status:** approved on 2026-12-27; updated on 2026-12-31 with the first measurements in a real SOGo
- **Planned for:** 0.6
- **Extends:** [the add-on](2026-12-23-mailcow-mcp-design.md), [the gate](2026-12-26-gate-design.md) and [contacts](2026-12-26-contacts-design.md). The way to SOGo, the bans and the rule for quotation marks in paths are those of the contacts

**The core was measured** on 2026-12-30 with mailcow 2026-12a and SOGo 5.12.14, with a script that spoke CalDAV directly, not through the add-on. It confirmed the design for reading and for writing without participants. Section 9 lists what was measured and what is still open; the rest was read in the source. If a test fails, this design changes first.

## 1. Purpose

"What is on tomorrow?", "Enter the dentist on Friday at 10", "Move the meeting to 3 pm."

**Success criteria**

1. Without the critical rights, no action of the AI makes the server send mail or write into another person's calendar, whatever a hostile mail says.
2. A change never loses parts of an appointment that the add-on does not know.
3. Reaching a limit is reported, never shown as "no appointments" or as free time.
4. Existing connections get nothing new.

**Not included:** tasks, accepting and declining invitations, "this and all following", new calendars, sharing calendars, free time of other people.

## 2. The central risk

**SOGo sends mail by itself.** If a future event with participants is stored, changed or deleted over CalDAV, SOGo mails invitations, updates or cancellations to all of them, to any address. mailcow switches this on. It also writes into the calendars of participants on the same server. These mails do not pass the add-on's limits for sending. Even `DELETE` does it, and SOGo does not check there who the organizer is. SOGo's own switches stop only a part.

**Measured:**

- Storing an event without participants sends no mail.
- With participants, storing sends invitations, a new time sends updates, and deleting sends cancellations, to every participant.
- **A missing organizer is no protection:** an event with participants and no organizer sends nothing when stored, but deleting it still sends cancellations. So the check looks for a participant **or** an organizer.
- `If-Match` works for `PUT`, and `DELETE` ignores it: the event is gone and the cancellations are sent.
- **`PUT` with the old `ETag` of a deleted event creates it again.**
- mailcow's limit for sending counts SOGo's mails and rejects those over it, **but SOGo still reports success.** The CalDAV client does not learn that mails were dropped.
- With SOGo's `SOGoAppointmentSendEMailNotifications=NO`, a setting of the administrator for the whole server, no step sent mail. The add-on does not rely on it.

**So without the right to invite:**

- The add-on writes no participants and no organizer. There is no field for them, and none for raw calendar text.
- An event that has a participant or an organizer can be read, but not changed or deleted (`has_participants`).
- The last check is in the DAV client, on the finished text directly before it is sent, so that no tool can forget it. It reads as tolerantly as SOGo. An event with an unusual form, for example control characters or lines without a name, is not changed either (`unsupported_event`).
- A change always has `If-Match`. If somebody adds participants meanwhile, SOGo refuses before it sends mail.
- **A gap remains for changing:** if the event is deleted between the last read and the `PUT`, SOGo creates it again. Without participants this sends no mail.
- A new event gets a random name. The add-on does not rely on `If-None-Match` to protect an existing one (not measured for calendars; SOGo ignored it for contacts).
- **A gap remains for deleting:** SOGo ignores `If-Match` there. The add-on reads the event again directly before. Within that moment, somebody could add participants, who would then get a cancellation.
- The client knows only `PROPFIND`, `REPORT`, `GET`, `PUT` and `DELETE`, the last two only for a single event.

**Never written:** alarms by mail, attachments, links. Links in existing events are returned as untrusted, and never opened.

**Colleagues can read more than one thinks.** By mailcow's defaults, everybody in the domain can read normal events of the others, and sees only the time of private ones. So **new events are private.** With a changed event, the class stays, and the result says who may be able to read it.

## 3. Permissions

| Scope | Box | Needs |
|---|---|---|
| `calendar:read` | Read calendars | Read |
| `calendar:write` | Create, change and delete appointments | `calendar:read` |
| `calendar:shared`, critical | Write into calendars that belong to others | `calendar:write` |
| `calendar:invite`, critical | Invite people. The server sends mail to them | `calendar:write` and Send |

None is ticked by default. The app password needs DAV; the sign-in checks it as for contacts.

**For administrators:** `MCP_ALLOW_CALENDAR` = `no` (default), `read` or `write`, needs the gate. `MCP_ALLOW_CALENDAR_SHARED` (`true` by default) and `MCP_ALLOW_CALENDAR_INVITE` (`false` until a tool can invite, then `true`) only show the boxes.

**With the right to invite:**

- `create_event` and `change_event` take `invite`, at most 10 addresses, only in calendars of the user's own
- Events with participants can be changed and deleted if the user is the organizer
- Each address counts as a recipient in the add-on's limit for sending, before anything is sent
- The result names each address and says that the server sends mail. **It does not say that the mail arrived:** mailcow can drop it at its limit without telling. The log has the number
- A change to an event with participants that was deleted meanwhile would create it again, and probably invite again. The tests for this right must measure it
- **This right is built last.** If tests 1 to 10 show that it cannot be kept within these rules, it is left out of 0.6, and the user is told

## 4. Tools

| Tool | Right | Input | Output |
|---|---|---|---|
| `list_calendars` | read | | Calendars, own or shared, writable or why not |
| `find_events` | read | `from`, `to` (at most 92 days), `query`, `calendar`, `limit` up to 50 | Occurrences by start, with `recurring`, `visibility`, `has_participants` |
| `get_event` | read | `id`, `occurrence` | Everything, also description, rule, exceptions, participants, links, `version`, `changeable` or why not |
| `find_free_time` | read | `from`, `to` (at most 31 days), `minutes`, hours of the day, `time_zone` | Up to 20 gaps in the user's own calendars |
| `create_event` | write | `title`, `start`, `end` or `all_day`, `time_zone`, `location`, `description`, `reminder_minutes`, `repeat`, `calendar` | The event |
| `change_event` | write | `id`, `version`, `scope`, `occurrence`, the fields to change | The event, and `previous` |
| `delete_event` | write | `id`, `version`, `scope`, `occurrence` | `previous` |

All texts from a calendar are labelled as untrusted. `change_event` and `delete_event` are marked as destructive.

**One occurrence or the series:** for a series, `scope` must be `this` or `all`. If it is missing, the answer is `scope_needed`, and nothing changes. The time of a whole series cannot be changed if it has exceptions (`series_has_exceptions`). A new start for the whole series at or after its second time is refused, also with a new rule: the times before would be lost.

**Time:** local time plus the name of a time zone. The default is the user's zone in SOGo. All-day events include their last day. An unknown zone in an event is reported, never guessed.

**Unknown parts survive:** the event is kept line by line, and only the lines of the changed fields are replaced. After writing, it is read again and compared.

**Conflicts:** if the event was changed since it was read, the answer is `changed_meanwhile`, and nothing is written. If it was deleted, the add-on reads that before writing and writes nothing; only a deletion within that moment is undone (section 2). If the connection breaks after sending, the result is `uncertain`.

**A deleted event cannot be restored completely.** `previous` has all fields that the tools can set, and names what would be lost.

## 5. Series

SOGo returns every series that has not ended, and does not calculate its occurrences. So the add-on does.

- Daily to yearly rules with interval, count, end, weekdays, days of the month, months, positions, and exceptions. Anything else is returned with its rule as `not_expanded`, not left out.
- Every loop has a limit of steps. **Reason:** the common library `python-dateutil` 2.9.0 did not end within 5 seconds with interval 0 or with a day that never comes. Such a rule can come from a stranger's invitation.
- So reader and calculation are written by us. The only new package is `tzdata`.
- **Writing, as for contacts:** `vobject`, which the add-on already has, makes new events and new lines. It never serialises an existing event as a whole, and **it never reads or expands a rule from the server.** `vobject` brings `python-dateutil` with it, so this is a rule for our code, not something the dependencies prevent. The tests compare our calculation with `python-dateutil`.
- SOGo stored rules that never come true and still answered searches in under a second. So such events can be changed; only our own calculation needs the limit of steps.

## 6. Limits

| Limit | Value |
|---|---|
| Requests to SOGo at a time | 1 for each mailbox, 4 for the server, together with contacts |
| A call | 30 s |
| Calendars in a call; answer of one | 20; 20 MB |
| An event when reading; when writing | 1 MB; 256 KB |
| Steps for a series; occurrences in a call | 20,000; 2,000 |
| A rule that we write | 730 times, or an end within 10 years, or no end |
| Title and place; description | 500; 10,000 characters |
| Changes for each mailbox | 30 per hour, 100 per day |

## 7. Log

A `tool_call` as with the other tools, without texts or addresses. New outcomes: the errors named above. An invitation has an event of its own with the number of addresses.

## 8. Risks

| Risk | Answer |
|---|---|
| SOGo sends mail in a case that we do not know | Tests 1 to 10 look at every outgoing mail. Without the right, there are no participants at all |
| The AI fills or empties the calendar | Limits for changes, `previous`, destructive mark |
| A hostile invitation has instructions for the AI | Texts are untrusted; no right grows by reading |
| SOGo gets slow | Section 6 |
| An update of SOGo changes its behaviour | The tests run before each release against the version in mailcow |

## 9. Tests with a real SOGo, before building

**State on 2027-01-01.** Tests that need the add-on run when it exists; those for inviting and sharing before these rights are built.

| Tests | State |
|---|---|
| 2, 10, 17 | Measured |
| 1 | Invitation, change and cancellation seen. Inside and outside the server: not recorded |
| 3 | No organizer: measured. Foreign organizer: open |
| 5, 6 | Through the add-on: no mail in the two test mailboxes and no entry in the other calendar. Mail to other addresses: not yet watched. `Watch` now also reads Postfix's log for any new message, but that has not run yet |
| 7 | SOGo's side measured (`If-Match`). Through the add-on: open |
| 11 | Stale `PUT` and `PUT` after deleting: measured. Existing name or `UID`: open |
| 12 | An unknown `X-` property survives. Other unknown parts: open |
| 15 | An app password with DAV works; a main password of a mailbox made by the API got 403 (cause unknown). Without DAV and unusual characters in names: open |
| 4, 8, 9, 13, 14, 16 | Open |
| Runs on the test server, 2027-01-01 | Calendar through the real gate 5/5, `test_calendar.py` 19/19 |

Two users of one domain, one of another, a trap for outgoing mail. **First, a normal invitation must arrive in the trap,** so that the tests can see the danger.

1. Invitation, change and cancellation, inside and outside the server
2. The same with SOGo's own switches
3. Participants without an organizer, or with a foreign one
4. The user as a participant: delete, exclude one occurrence, change the title
5. All of this through the add-on without the right: no mail, no foreign entry
6. All writing tools without participants: no mail
7. Participants added between reading and writing
8. Participants in unusual spelling
9. Alarms by mail
10. Whether mailcow's limit for sending counts SOGo's mails
11. Two changes at once; changing an event that was deleted; an existing name or `UID`
12. What SOGo changes in an event with unknown parts
13. Exceptions and summer time, compared with the webmail and Thunderbird
14. Shared calendars with each kind of right; what a colleague sees of normal and private events
15. App password with and without DAV on this path; unusual characters in names
16. 5,000 events, 300 series; four searches at once while phones are waiting
17. Whether SOGo itself hangs with a rule that never comes true. If so, such events are not changed

## 10. Questions for the review

| | Question | Recommendation |
|---|---|---|
| 1 | Inviting as a critical right in 0.5.0, if the tests allow it? | Yes. The research would leave it for later, because it doubles the tests |
| 2 | Are new events private? | Yes. Whoever wants it otherwise changes it in the webmail |
| 3 | Is the calendar off for the whole server by default? | Yes, like contacts |
