# Changelog

## 0.6.0 - 2027-01-04

- **Three new rights, each with a box of its own on the sign-in page, none ticked:** filters may forward mail (only to addresses that the user lists there), filters may delete or reject mail (`discard`, `reject`, `ereject`), and mail may be moved into and out of shared folders. Existing connections get none of them; they need a new sign-in. `reject` and `ereject` make the mail server send a bounce, also without **Send**
- Into a shared folder, messages are moved only by their IDs, at most 50 per call, and only if the user may add and read messages there (`folder_right_missing`). The answer names the folder and says that others may read the messages now
- **Known limitation:** this applies to folders of other people only. Into a folder of your own that others can read, messages can be moved, also with a selection, and filters can file them there, without the shared right and without a warning. A check of who reads along is planned for a later version
- **The boxes are offered after the update without any change.** To remove one, set `MCP_ALLOW_FILTER_FORWARD`, `MCP_ALLOW_FILTER_DELETE` or `MCP_ALLOW_SHARED_FOLDERS` to `false`. An older Compose file needs a line for each first, see "New settings" in the README
- **Webmail (SOGo) filters can be taken over.** A new tool, `take_over_sogo_rules`, copies the script `sogo` into a new, inactive script. `sogo` is not changed
- **This also changes existing connections with Manage filters:** while `sogo` is active, `activate_sieve_script` for another script changes nothing and answers `decision_needed`, until it is called again with `sogo_rules`. `list_sieve_scripts` says how many of SOGo's rules the active script lacks
- A rule that forwards, rejects or deletes is accepted without the right if exactly the same rule is in `sogo` or in the active script
- The sign-in page says at **Manage filters** that filters of the application come before those of the webmail
- **Many messages at once.** A new tool, `select_messages`, fixes a set of messages of one folder by the filters of a search and says how many there are, without changing anything. `move_messages`, `trash_messages`, `set_flags` and `set_labels` take such a selection with its folder and expected number, and answer with numbers, a selection for the way back (`undo`) and one for what was not begun (`rest`). At most 1,000 messages per selection, 100 into or out of Junk, 5,000 per mailbox and hour, one such call at a time; never into or out of folders of other people
- **This also changes existing connections with Organise:** they get selections without a new sign-in. To lower the limit or switch selections off, set `MCP_BULK_MAX` (`0` is off). An older Compose file needs a line for it first, see "New settings" in the README
- **Labels.** `set_labels` adds and removes the five standard labels (important, work, personal, to do, later) and those that a folder has already; new ones are not created. `list_labels` lists them, and search and reading tools show them and can search by them
- New in the log: the outcome `too_many_this_hour` of `tool_call`. A change through a selection is an ordinary `tool_call` line with the number of changed messages in `count`, never IDs
- **Large folders:** a search for sender, recipient, subject or text now returns what it found after 25 seconds instead of failing, with `reached_back` and a `next_cursor`. **This changes an output field:** `total` of `search_messages` is only given once the whole folder has been searched. Conversations are searched among up to 10,000 messages (before: 1,000)
- New in the log: the event `forwarding_added` with a count, never an address, and `allow_forward`, `allow_delete`, `allow_shared` in `started`
- **A cut connection no longer disturbs others.** A connection to mailcow that broke while it was used could make the next request on another one fail once, also that of another user. Nothing was lost, and a second try worked
- **The sign-in page groups the boxes** under Mail, Filters, Contacts and Calendar. The rights themselves are the same
- **Main passwords are recognised in more cases.** The sign-in now tries POP3 as well as Sieve also without **Manage filters**. **This changes new sign-ins:** an app password that allows POP3 is now refused without the tick, too, so create it without POP3. A main password still gets in if both Sieve and POP3 are disabled for the mailbox (with the tick: if POP3 is disabled). The sign-in page says that a main password cannot be recognised in every case. Existing connections are not affected. New reason of `signin_failed`: `pop3_main_password`
- **Contacts can be written.** Three new tools, `create_contact`, `update_contact` and `delete_contact`, work only in the user's own address books. The address list of the domain and shared books stay read-only
- **Off by default.** It needs the new setting `MCP_ALLOW_CONTACT_WRITE=true` with contacts switched on, and the new tick **Write contacts**. **Changing or removing an existing e-mail address and deleting a contact each need a box of their own.** Existing connections get none of this; they need a new sign-in
- A change never silently replaces an address, and is only written if the contact did not change while the add-on was writing it. A change made in SOGo after the AI last read the contact is not detected, so read it again just before changing a list: the whole list is replaced
- To switch writing on with an older Compose file, one new line is needed for `mailcow-mcp` in `docker-compose.mailcow-mcp.yml`, see "Switching writing on" in the README. The gate does not change
- **Limits:** editing a contact with more than 20 phone numbers or postal addresses can lose those beyond 20, so edit it in SOGo. A change to an e-mail address beyond the first 20 may not show in the result
- New in the log: `contacts_write`, `contacts_write_address`, `contacts_write_delete` in `connection_created`, `allow_contact_write` in `started`, the reason `write_without_contacts` of `contacts_inactive`, and the outcomes `not_writable`, `address_change_forbidden`, `conflict` and `rejected`. nginx's log gets the writes, too
- **Calendars.** Seven new tools: `list_calendars`, `find_events`, `get_event` and `find_free_time` read, and `create_event`, `change_event` and `delete_event` write into the user's own calendars in SOGo. New appointments are private
- **Off by default.** It needs the new setting `MCP_ALLOW_CALENDAR` (`no`, `read` or `write`), the gate, new ticks on the sign-in page and an app password with DAV. Writing into calendars that belong to others is a critical right with a box of its own; `MCP_ALLOW_CALENDAR_SHARED=false` removes it. Existing connections get none of this
- **Nobody can be invited.** SOGo sends mail to participants by itself, so an appointment with participants or an organizer can be read, but not changed or deleted. The right to invite exists, but no tool uses it yet, so the sign-in page does not offer it (`MCP_ALLOW_CALENDAR_INVITE`, default `false`)
- To switch calendars on with an older Compose file, new lines are needed, for the gate, too: `MCP_ALLOW_CALENDAR` and `HTTPS_PORT`. See "New settings" and "Switching calendars on" in the README
- **Limits:** 30 changes per hour and 100 per day for each mailbox, counted again from zero after a restart. A monthly series of more than 656 times is refused; use an end date instead
- **Known limitations:** calendars have been tried only in a test mailcow, not on a live server or with a real AI application. A time that the change to summer time skips is shown differently by SOGo. A private appointment of somebody else may be reported as public, and a calendar with the role "create only" is listed as writable
- New in the log: `calendar`, `calendar_shared` and `calendar_invite` in `connection_created`, `allow_calendar`, `allow_calendar_shared` and `allow_calendar_invite` in `started`, the event `calendar_inactive`, and the outcomes `calendar_not_allowed`, `calendar_unavailable`, `changed_meanwhile`, `scope_needed`, `series_has_exceptions`, `has_participants`, `unsupported_event`, `foreign_calendar` and `change_limit`

## 0.5.0 - 2026-12-28

- **You do not have to do anything after the update, and nothing changes without the new setting.** The sign-in page
  and the tools stay as before
- **Contacts, read only.** Two new tools, `find_contacts` and `get_contact`, find people in the user's address books
  in SOGo and in the address list of the domain. Nothing can be added, changed or deleted
- **Off by default.** It needs the new setting `MCP_ALLOW_CONTACTS=true`, the gate, the new tick **Read contacts** and
  an app password with DAV. **DAV also opens the calendar**
- **The address list of the domain contains all active mailboxes, and what is found goes to the provider of the AI.**
  Read "Switching contacts on" in the README before you allow it
- With contacts, the gate also leads to mailcow's website, through nginx
- To switch contacts on with an older Compose file, three new lines are needed in `docker-compose.mailcow-mcp.yml`,
  see "Switching contacts on" in the README
- **An old gate with the new add-on:** contacts answer "try again" until the gate is updated, too. Mail works
- New in the log: the field `contacts` in `connection_created`, `allow_contacts` in `started`, the event
  `contacts_inactive`, the outcomes and sign-in reasons `dav_not_allowed` and `contacts_unavailable`, and the target
  `nginx` in the gate's log. nginx's own log gets the mailbox and, for one contact, the name of its card.
  `docs/logs.md` has a command to count the searches

## 0.4.1 - 2026-12-27

- **The network check before the gate now proves that two containers can really reach each other,** not only that the
  isolated network can be created. On some hosts a strict reverse-path filter together with
  `net.bridge.bridge-nf-call-iptables=1` lets the network be created but drops the traffic inside it, so the gate
  could pass nothing on and `/mcp` answered 503. The check in the README catches this before you switch. If it does,
  install without the gate, or add a narrow exception on the host for the inner subnet

## 0.4.0 - 2026-12-27

- **The add-on can no longer reach mailcow's internal services.** It gets a network of its own, and a second small
  container from the same image, the gate, is its only way out. The gate passes on IMAP, Sieve and POP3 to Dovecot,
  mail to Postfix with a password, and HTTPS to public addresses. So somebody who takes over the add-on does not
  reach mailcow's internal services. "Architecture" in the README says why, and "Security notes" what remains
- **You do not have to do anything after the update.** Without a change of your Compose file, nothing changes: the
  new image works with the old file as before, but without the protection of the gate
- **To get the gate, follow "Switching to the gate" in the README.** `/mcp` is away for about ten seconds then,
  nobody has to sign in again, and there is a way back. New installations have the gate from the beginning
- **The gate needs Docker 28 or later and Docker Compose 2.20.3 or later.** For an older Docker, there is
  `docker-compose.without-gate.yml`
- The gate needs about 15 MB of memory when idle, and at most 512 MB
- **If you use the update hook, copy the new one when you switch.** The old one updates only the add-on, not the gate
- New files: `docker-compose.mailcow-mcp.yml` has the add-on and its gate, and `docker-compose.override.yml` only
  names it. Changes of your own belong in a third file, see "Settings" in the README
- **Do not copy the new `docker-compose.override.yml` alone.** Without the other file, all of mailcow does not start.
  Follow "Switching to the gate"
- New setting `MCP_INNER_NETWORK`: the subnet between the add-on and its gate, if another network uses the default,
  `10.222.211.0/28`
- With the gate, `MCP_IPV4_ADDRESS` is the gate's address. `extra.conf` and the files for nginx stay as they are
- New in the log: the field `gate` in `started` says which kind you have. The gate has a log of its own with the
  events `gate_started`, `gate_stopped`, `gate_connected`, `gate_refused`, `gate_unreachable` and `internal_error`.
  The commands in `docs/logs.md` have changed: with the gate, copy them again
- **Filters: a new limit for what a script compares with headers and flags.** In 0.3.0, a filter could overload
  Dovecot. Normal filters are far below: about 1,000 addresses in three headers still fit, or 200 rules with three
  headers. There is a limit for flags, too. The README says what helps if a filter is refused
- **Filters that are stored already and above these limits keep running.** But the AI can change or activate them only
  when they are within the limits, for example with `:is` and whole addresses instead of `:contains`, or with fewer
  headers. It can still read, rename and delete them
- Filters: a term of `:matches` that ends with a single backslash is refused, because it means nothing. Write the
  backslash twice to look for one
- **Messages can no longer be moved out of folders that other people share, also not to the trash.** They would be
  gone for everybody who uses the folder. 0.1.0 to 0.3.0 allowed this with "Organise", if the user may delete
  messages there. If one message of a call is in such a folder, nothing is moved. Reading and marking work as before,
  and users can still move such messages in their mail program. A right of its own for this is planned
- Still an early version, not production ready

## 0.3.0 - 2026-12-25

- **Mail filters:** eight new tools list, read, check, store, activate, rename and delete the filters (Sieve) of a
  mailbox, and say what the server supports
- **They need a new permission, "Manage filters", which is not ticked by default.** Existing connections do not get
  it. To use it, create an app password with IMAP and Sieve, plus SMTP for sending, but without POP3. Then
  disconnect, connect again and tick the box
- **`MCP_ALLOW_FILTERS=false` switches filters off for the whole server. If you have installed the add-on before
  0.3.0, it has no effect until you add a line** under `environment:` of the service in
  `docker-compose.override.yml`: `MCP_ALLOW_FILTERS: ${MCP_ALLOW_FILTERS:-true}`. The line `started` in the log
  then shows `"allow_filters":false`. See "New settings" in the README
- **Filters keep working after the access has ended.** So the add-on refuses every script that forwards, rejects or
  deletes mail, and everything else that it does not know. Automatic replies need "Send" and `:days`.
  Regular expressions and searches in the text of mails are limited, because both can overload Dovecot
- A filter that moves mail with `fileinto` keeps mailcow from putting that mail into Junk, even if it is spam. The
  tools tell the AI to ask for `X-Spam-Flag` first
- **Only one script is active at a time. If the AI activates another one, everything that was set up in the webmail
  (SOGo) stops: filters, forwarding and the vacation message.** The script of the webmail can be read and
  activated again, but not changed. This was read in SOGo's source and not yet tried with a real SOGo
- With "Manage filters", main passwords are recognised with POP3 instead of Sieve. If POP3 is disabled for a mailbox,
  its main password is accepted
- The sign-in page explains more precisely what is wrong with an app password
- `list_folders` reports the inbox always as subscribed, as mail programs show it
- The README has a complete guide for updates
- New outcomes in the log: `filter_refused`, `script_exists`, `sieve_not_allowed`. New reasons of `signin_failed`:
  `sieve_not_allowed`, `sieve_not_ticked`. New fields: `filters`, `allow_filters`
- Still an early version, not production ready

## 0.2.0 - 2026-12-25

- **Folders:** five new tools create, rename, delete, subscribe to and unsubscribe from folders of the user's own.
  Deleting moves the folder to the trash with everything in it, so nothing is lost. Special and shared folders
  are refused. `list_folders` also says which folders are subscribed
- **The new tools belong to "Organise".** Connections that have this permission get them with the update,
  without a new sign-in. To prevent that, disconnect first, or set `MCP_MAX_PERMISSION=read`.
  *Corrected after the release:* the permission takes effect at once, but AI applications can keep the list
  of tools that they loaded before. First try to refresh the list in the application, or disconnect and connect
  again. If that does not help, delete the connector there and create it again: ChatGPT loaded the new tools only
  then. claude.ai loaded them over the existing connection, perhaps after its user had refreshed the list
- The button on the sign-in page names what is allowed, for example "Allow: read and organise"
- Still an early version, not production ready
- The guide for the pilot explains what caused questions in the first one
- New outcome in the log: `folder_exists`

## 0.1.0 - 2026-12-25

First version, for tests. Not production ready.

- An add-on for mailcow: one container, no change to files that mailcow tracks
- Sign-in with mailbox address and app password. Users choose Read, Organise or Send
- Ten tools: list folders, search and read mail, conversations, attachments, flags, move, trash, drafts,
  and send, reply and forward
- MCP 2026-07-28 and 2025-11-25. Clients identify themselves with a metadata document or register
  themselves
- Password guessing can be banned by mailcow's netfilter; optional files for CrowdSec
- A log with one JSON line for each event, without mail content or passwords
- Images for amd64 and arm64

Known limits are in the [README](https://github.com/JoeRu/mailcow-mcp#good-to-know).
