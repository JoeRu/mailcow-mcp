# Calendar, reading and writing: design

- **Date:** 2026-12-26
- **Status:** approved on 2026-12-27
- **Planned for:** 0.5.0, the large release after the gate
- **Extends:** [the add-on](2026-12-23-mailcow-mcp-design.md), [the gate](2026-12-26-gate-design.md) and [contacts](2026-12-26-contacts-design.md). The way to SOGo, the bans and the rule for quotation marks in paths are those of the contacts

**Nothing here was tried yet.** SOGo's behaviour was read in the source of 5.12.14 and in mailcow 2026-12a. Section 9 lists what a real SOGo must confirm before the tools are built. If a test fails, this design changes first.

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

**So without the right to invite:**

- The add-on writes no participants and no organizer. There is no field for them, and none for raw calendar text.
- An event that has a participant or an organizer can be read, but not changed or deleted (`has_participants`).
- The last check is in the DAV client, on the finished text directly before it is sent, so that no tool can forget it. It reads as tolerantly as SOGo. An event with an unusual form, for example control characters or lines without a name, is not changed either (`unsupported_event`).
- A change always has `If-Match`. If somebody adds participants meanwhile, SOGo refuses before it sends mail.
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

**For administrators:** `MCP_ALLOW_CALENDAR` = `no` (default), `read` or `write`, needs the gate. `MCP_ALLOW_CALENDAR_SHARED` and `MCP_ALLOW_CALENDAR_INVITE`, `true` by default, only show the boxes.

**With the right to invite:**

- `create_event` and `change_event` take `invite`, at most 10 addresses, only in calendars of the user's own
- Events with participants can be changed and deleted if the user is the organizer
- Each address counts as a recipient in the add-on's limit for sending, before anything is sent
- The result names each address and says that the server sends mail. The log has the number
- **This right is built last.** If tests 1 to 10 show that it cannot be kept within these rules, it is left out of 0.5.0, and the user is told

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

**One occurrence or the series:** for a series, `scope` must be `this` or `all`. If it is missing, the answer is `scope_needed`, and nothing changes. The time of a whole series cannot be changed if it has exceptions (`series_has_exceptions`).

**Time:** local time plus the name of a time zone. The default is the user's zone in SOGo. All-day events include their last day. An unknown zone in an event is reported, never guessed.

**Unknown parts survive:** the event is kept line by line, and only the lines of the changed fields are replaced. After writing, it is read again and compared.

**Conflicts:** if the event was changed since it was read, the answer is `changed_meanwhile`, and nothing is written. If the connection breaks after sending, the result is `uncertain`.

**A deleted event cannot be restored completely.** `previous` has all fields that the tools can set, and names what would be lost.

## 5. Series

SOGo returns every series that has not ended, and does not calculate its occurrences. So the add-on does.

- Daily to yearly rules with interval, count, end, weekdays, days of the month, months, positions, and exceptions. Anything else is returned with its rule as `not_expanded`, not left out.
- Every loop has a limit of steps. **Reason:** the common library `python-dateutil` 2.9.0 did not end within 5 seconds with interval 0 or with a day that never comes. Such a rule can come from a stranger's invitation.
- So reader and calculation are written by us. The only new package is `tzdata`. `python-dateutil` serves in the tests for comparison.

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
