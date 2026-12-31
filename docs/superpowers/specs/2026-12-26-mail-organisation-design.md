# Organising many mails: design

- **Date:** 2026-12-26
- **Status:** approved on 2026-12-27
- **Planned for:** 0.5.0, the large release after the gate. In 0.4.0 already: section 6, and the first gap of section 4.1 (moving out of a shared folder is refused until the right exists)
- **Extends:** [the add-on](2026-12-23-mailcow-mcp-design.md), [filter rules](2026-12-25-sieve-filters-design.md) and [critical rights](2026-12-26-sogo-rules-design.md)

**Read** means found in the source of Dovecot 2.3.21, SOGo 5.12.14 or mailcow. **Measured** means by this project, earlier. Section 9 lists what must be measured before building.

## 1. Purpose

"Move all newsletters of this year into the archive", also with 800 messages in a folder with 50,000. Six parts: many messages at once, shared folders, labels, large folders, a limit for filters, recognising main passwords.

**Success criteria**

1. Up to 1,000 messages can be moved or marked in one step, with their number known before, and a way back.
2. Private mail gets into a folder that others read only with the critical right.
3. A slow search returns what it has found.
4. The work that a filter may make for Dovecot has a limit (in 0.4.0 already).

## 2. Many messages at once

Today, 50 messages per call. A longer list would not help: 1,000 names are about 40,000 characters that the AI would have to write without a mistake.

**A new tool, `select_messages`,** needs Organise and changes nothing:

- Input: a folder and the criteria of `search_messages` without the text of mails
- The add-on compares the found headers itself. With full-text search, Dovecot finds more than was asked for (section 5)
- Output: a short name for the selection, the number of messages and of unread ones, the period, the 10 most frequent senders, the 5 newest and 5 oldest messages
- The selection is fixed. New mail is not added. It is kept in memory for 15 minutes

**`move_messages`, `trash_messages` and `set_flags`** take a list of ids, as today, or a selection. Then they also need the source folder and the expected number. If these do not match, nothing happens. **They are for the user:** many applications show the input before a call, and "812 from INBOX to Archive" can be judged.

**The answer** has the number of messages that were changed, not changed, and unknown, and up to two new selections:

- `rest`: what was not started, to go on with
- `undo`: exactly the changed messages, for the way back, for 24 hours or until the add-on restarts

| Limit | Value |
|---|---|
| Messages in a selection | 1,000. `MCP_BULK_MAX` lowers it, 0 switches selections off |
| Into or out of Junk | 100, because mailcow then asks Rspamd three times for each message (read) |
| Changed through selections | 5,000 per mailbox and hour |
| Calls with a selection | One at a time for each mailbox |

It works in blocks of 200. If the connection breaks, finished blocks are certain. For the block in between, the add-on looks once more what is still in the source. Dovecot finishes a move that has begun, even if the connection is gone (read). Nothing is repeated.

## 3. Labels

Labels are IMAP keywords. There are five that SOGo and Thunderbird both know: important, work, personal, to do, later.

- Reading and searching tools show labels and can search for them
- `list_labels` shows those of a folder
- `set_labels` (Organise) adds and removes: **the five standard ones, and those that the folder already has.** No new ones: Thunderbird would not show them, SOGo would show a raw word, and a folder has room for only 26 (read)
- Users can rename labels in their program. The add-on does not see these names, and says so

## 4. Shared folders

### 4.1 Two gaps of today

**Read in our code and Dovecot's, not tried:**

1. **With Organise, the AI can move messages out of a shared folder** or into the trash, if the user may do so. They are then gone for all others.
2. **A folder of the user's own can be shared with others.** Moving into it gives messages away. A filter with `fileinto` does so permanently.

**The aim is that both need `mail:shared`; 0.6 does this for the first only (see below).** For the second, the add-on asks Dovecot who can read the target. The right is needed if somebody can read it who cannot read the source; for a filter, the inbox is compared. Read marks and flags in shared folders stay possible with Organise. **Existing connections lose something here.** The changelog says so.

**In 0.6, gap 2 is deliberately not closed.** Mail can be moved into a folder of the user's own that others can read, by IDs or with a selection, and filed there by a filter with `fileinto`, without `mail:shared` and without asking who can read it. This is an accepted, known limitation of 0.6, so success criterion 2 does not hold for such folders yet. Closing it is planned for a later version.

### 4.2 With the right

- `move_messages` accepts shared folders as a target
- At most 50 messages, only with ids, never a selection. Nobody can call back what somebody has read
- The user needs the rights to insert and to read there. Otherwise neither result nor way back would be known (`folder_right_missing`)
- The answer names the full folder and says that others may be able to read the messages now
- Creating, renaming and deleting shared folders stays impossible

## 5. Large folders

- **Search in periods.** With sender, recipient, subject or text, the add-on first searches the last 30 days, then periods that double. After 25 seconds it returns what it has, how far back it searched, and a cursor to go on. Today, nothing is returned then
- `total` is given only if everything was searched. **This changes an output field**
- **Conversations:** steps of 1,000 messages outwards, up to 10,000 or 20 seconds. Today 1,000
- **The description is corrected.** With mailcow's full-text search, which new installations have, sender and subject are found only by the beginning of a word: `voice` does not find "Invoice" (documented)
- No index of our own: the add-on stores no mail

## 6. A limit for filters

**Built in 0.4.0.** 0.3.0 had no limit for the work that a filter makes for Dovecot. The limits and the reasons for them are in the [design of the filter rules](2026-12-25-sieve-filters-design.md).

They apply to rules taken over from SOGo, too: such rules are accepted unchanged, like the other exceptions there.

## 7. Recognising main passwords

A main password is recognised because it opens a protocol that the app password should not. Without filters, Sieve is asked, and with filters, POP3. If that one is switched off for the mailbox, a main password gets through.

- **In future, both are asked if filters are not ticked.** Then the gap is left only if both are switched off. With filters, it stays as it is
- **A consequence:** an app password with POP3 is refused at a new sign-in, with a message that says what to change. Existing connections stay
- The sign-in page always says that a main password cannot be recognised in every case
- **Not done:** signing in to mailcow's website as a test. It would always work, but each good sign-in would be a failed one in mailcow's log, and it could change the state of a two-factor sign-in

## 8. Risks

| Risk | Answer |
|---|---|
| A hostile mail makes the AI move 1,000 messages | Possible today with 20 calls. New: number and source must be stated, limit per hour, way back, own folders only |
| Private mail in a shared folder | The right is off by default, 50 at a time, and the answer names the folder |
| Everything is marked as read, and new mail overlooked | The preview names the number of unread messages, `undo` marks exactly these |
| The large release gets too large | Labels are left out first, then the longer conversations |

## 9. To measure before building

- Moving and marking 200 and 1,000 messages, with and without full-text search; 100 into Junk; delivery meanwhile
- Who can read a folder, for each kind of sharing in mailcow and SOGo
- Search in 20,000 and 100,000 messages: first page, rare sender, no match
- That the additional question to POP3 does not count towards a ban
- Labels in a real SOGo and Thunderbird

## 10. Questions for the review

| | Question | Recommendation |
|---|---|---|
| 1 | Sections 6 and 4.1, gap 1, already in 0.4.0? | Yes. Both are small, and concern the version in use |
| 2 | Is Organise enough for 1,000 messages? | Yes, only own folders and with a way back |
| 3 | May app passwords with POP3 be refused at new sign-ins? | Yes |
