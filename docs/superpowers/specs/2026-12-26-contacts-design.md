# Contacts, reading only: design

- **Date:** 2026-12-26
- **Status:** approved on 2026-12-26, with the suggestions in section 16. Built, not released yet. Tested against a real SOGo through the gate on 2026-12-28, see section 12. Three conditions on speed were not always met, see section 8
- **Planned for:** 0.5.0, after [the gate](2026-12-26-gate-design.md)
- **Extends:** [the design of the add-on](2026-12-23-mailcow-mcp-design.md). What it says applies here, too, unless stated otherwise

**Measured** means tried on 2026-12-26 in a test mailcow 2026-12a with a real SOGo 5.12.14 and 5,148 cards. **Read** means found in the source of mailcow or SOGo, but not tried. **Untested** is an assumption that a test in section 12 must confirm.

## 1. Purpose

An AI application can look up people: "Write to our colleague Weber", "What is Anna's phone number?"

It searches the address books of the user in SOGo, and the address list of the user's domain. mailcow fills that list with all mailboxes of the domain, so it is useful even if nobody keeps contacts in SOGo.

**Success criteria**

1. Contacts can be reached only if the administrator allows it, the user ticked it **and** the app password allows DAV.
2. No tool can change or delete anything, or list a whole address book.
3. An incomplete search is never shown as "not found".
4. For connections without the new permission, nothing changes.

**Not included:** adding or changing contacts, which is [a later step](#15-later-steps), distribution lists, photos, the calendar, and a copy of address books in the add-on.

## 2. Permission

| OAuth scope | Checkbox | Default |
|---|---|---|
| `contacts:read` | Read contacts | Not ticked |

It is independent of Organise, Send and Manage filters. Like filters, it comes on top of `mail:read`, which every connection has. Existing connections never get it by an update.

`MCP_ALLOW_CONTACTS`, default `false`: the checkbox is not shown, and existing connections lose the permission. It is off by default, unlike filters, because the address list contains other people's data.

**The page says at the checkbox:**

> The application can search your address books and the address list of your domain. What it finds goes to its provider. This needs an app password that also allows DAV. **DAV also opens your calendar.** This add-on does not use it.

mailcow has one switch for contacts and calendar. So a stolen app password with DAV could also change appointments. Nothing in the add-on can prevent that.

### Contacts need the gate

If `MCP_ALLOW_CONTACTS=true` but `MCP_GATE` is not set, contacts stay off. The add-on starts normally and logs `contacts_inactive` with the reason `no_gate`.

**It would also work without the gate:** nginx is in the same network. The reasons are others:

- With contacts, the add-on stores passwords that open more than mail. That should not begin while a break-in reaches all of mailcow.
- **It takes nothing from anybody.** The setting needs a new line in the Compose file in any case, so contacts never appear by an automatic update. Whoever changes the file can take the one with the gate.
- There is one way to nginx instead of two, and half as many tests.

It does not stop the start, because a wrong setting for contacts must not take away mail.

## 3. The way to SOGo

`https://<MAILCOW_HOSTNAME>/SOGo/dav/<mailbox>/Contacts/`, through the gate and mailcow's nginx, with the mailbox and the app password (Basic). This is the way that phones use. nginx has the password checked before SOGo sees the request.

- **The gate gets one more port:** 443 on the inner side, to `nginx` with the port in `HTTPS_PORT`. Only if `MCP_ALLOW_CONTACTS` is true.
- The certificate is checked against `MAILCOW_HOSTNAME`, as with mail.
- **Never SOGo's own port:** it believes a header that names the user, without a password (read). The gate does not lead there.
- Only `PROPFIND` and `GET`, and only below `/Contacts/`. Redirects are not followed.
- **Every request names the program:** `User-Agent: mailcow-mcp/<version>`. Without any name, SOGo hides shared books and the domain's list (measured). It does not have to pretend to be another program.
- `NGINX_USE_PROXY_PROTOCOL=y`: nginx then expects a PROXY header on this port, too (read). Not supported at first. The sign-in with contacts then ends with "try again", which the README explains

**For an attacker who controls the add-on,** this opens mailcow's website, which is public anyway. nginx believes a client address that is stated there, because the gate's address is private (read). So the attacker can get others banned by this way, too, as already with Dovecot.

## 4. Sign-in

The present checks stay as they are, including those that recognise main passwords. If "Read contacts" is ticked, one more comes last: `PROPFIND`, depth 0, on `/Contacts/`.

| Answer | Meaning | Reason in the log |
|---|---|---|
| 207 | Accepted | |
| 401 | IMAP has accepted this password, so it lacks DAV. The page says how to change the app password | `dav_not_allowed` |
| 404 | No contacts for this mailbox, for example because SOGo is switched off | `contacts_unavailable` |
| anything else, or none | "Try again" | `temporary` |

In all cases except 207, nothing is stored. Without the tick at "Read contacts", the same sign-in works.

- **Measured:** 207 for an app password with DAV and for the main password; 401 for one without DAV and for a wrong one. An answer takes about 1 second.
- **Because DAV accepts the main password, it cannot replace the present check with Sieve or POP3.**
- A guessed password never gets this far, because IMAP comes first. So each guess counts once for a ban, as today.
- The sign-in still has 50 seconds. This check gets its share of them, at least 5.
- A server with `SKIP_SOGO=y` answers 404 (measured).
- An app password with DAV is not refused if "Read contacts" is not ticked. That is so today, and refusing it would end sign-ins that work now.

## 5. Tools

Both need `contacts:read`, change nothing and are marked as read-only.

### 5.1 `find_contacts`

| Parameter | Meaning |
|---|---|
| `query` | 2 to 100 characters. Words separated by spaces. **Each must appear** in the name, an e-mail address or the company, in any order, ignoring case |
| `limit` | 1 to 25, default 10 |

```json
{
  "contacts": [
    {
      "id": "…",
      "untrusted_name": "Anna Weber",
      "untrusted_emails": ["a.weber@example.org"],
      "untrusted_book": "GAL example.org",
      "book_kind": "domain"
    }
  ],
  "more": false,
  "domain_list": "searched",
  "incomplete": []
}
```

- `book_kind`: `own`, `shared` or `domain`. The order of the results is own, domain, shared, and by name within each.
- `more`: there are more hits than `limit`. The description says to ask for something more precise.
- `domain_list`: `searched`, `not_available` or `failed`.
- `incomplete`: books that were not searched completely, each with `untrusted_book` and a `reason`: `time`, `too_large`, `failed`, `unreadable_cards` or `too_many_books`.
- **Several hits are several people.** The tool never chooses. Its description tells the AI to let the user decide before it sends anything.

### 5.2 `get_contact`

Parameter `id`. Returns the fields above, and `untrusted_nickname`, `untrusted_title`, `untrusted_phones` and `untrusted_postal_addresses`, each with its kind (such as work or mobile), `untrusted_birthday`, `untrusted_note` and `has_photo`.

**The ID** contains book and card, with a checksum, made like the IDs of messages. It is no secret and grants nothing: the mailbox always comes from the connection. Both parts are used as one step of the path each. An ID with an empty step, `.`, `..` or a control character is refused.

**A quotation mark must never reach SOGo in a path.** Measured: for a card named `c7.vcf'x`, SOGo answered 200 with the card of a **different person** from the same book. So if book or card contains `'`, `"` or `\`, the add-on does not ask for the card. It reads the book as in a search and takes the card with exactly this name, or answers `not_found`; a book with such a name is `not_found`. SOGo decides whether the user may read the card.

## 6. The search

**The add-on reads each book and compares by itself.** SOGo's own search is not used. **Measured:**

| | Result |
|---|---|
| SOGo's search for the first name "Anna" | Finds nothing. It looks only at the family name |
| SOGo's search with a field that it does not know | The whole book, 16 to 20 s |
| SOGo's search in the domain's list | Error 501 |
| **One `PROPFIND`, depth 1, with `address-data`** | **All 5,148 cards in 2.6 s, 2.2 MB** |
| The same in the domain's list | Works, with names and addresses |

One call does this:

1. `PROPFIND`, depth 1, on `/Contacts/`: the books with their names.
2. The domain's list is normally among them, and is recognised by its path (section 7).
3. For each book, `PROPFIND`, depth 1, with `getetag` and `address-data`. In the order own, domain, shared; one after the other.
4. Each card is compared as soon as it has arrived. Only hits are kept.

Names are compared after Unicode normalisation (NFKC) and case folding. "Müller" is not found by "Mueller". Entries that are not a `VCARD`, such as SOGo's distribution lists (`VLIST`), are left out and do not count as unreadable.

**Nothing is stored between two calls.** So each call costs SOGo one or more seconds. The limits in section 8 keep this small.

## 7. The domain's address list

**Measured:** SOGo names this list to every client that sends a program name, except iOS and macOS. Its path is `/Contacts/<domain>/`. The add-on forms this path from the mailbox to recognise the list, and does not ask for it separately.

| Case | What happens (all measured, unless stated) |
|---|---|
| **Ordinary mailbox** | The part after `@` is the domain and also the name of the list |
| **Alias domain** | Sign-in with an address in it is refused (401 from SOGo, and `bad_credentials` on the page), with the app password and with the main password. The list contains these addresses as further ones of the person |
| **List switched off for the domain** | It is missing among the books, and its path answers 404. The tool reports `not_available`, which is no error |
| **`+`, `&`, `/` and `#` in the mailbox name** | Work, if each step of the path is percent-encoded, except letters, digits and `-._~@` |
| **`'` in the mailbox name** | SOGo accepts the sign-in, but answers 503 for every book, because it builds a wrong database query. The books are then missing without an error. **So the sign-in with contacts is refused for such a mailbox,** with `contacts_unavailable`, by the name alone and before any request. mailcow creates such a mailbox, but its Dovecot takes no `'` in a user name (`auth_username_chars`), so it cannot sign in without contacts either |
| **SOGo switched off (`SKIP_SOGO=y`)** | 404, `contacts_unavailable` |
| **Shared book** | Appears after the user subscribed to it in SOGo. Its owner is in the property `owner`, which gives `book_kind`: another owner means `shared` |
| **International domain** | mailcow and the add-on both use the `xn--` form. SOGo learns of a new domain when it starts |

- mailcow writes only active mailboxes into the list (read).
- `displayname` of an entry is only its address. The name is in the card (measured).
- **A change of the switch** takes effect when SOGo starts anew, because mailcow writes it into SOGo's settings then (measured: afterwards `not_available`, without an error).
- If an administrator lets domains see each other in SOGo, their lists are not searched. Only the user's own is.

## 8. Limits

| Limit | Value | Reason |
|---|---|---|
| Whole call | 30 seconds | As with filters |
| Books in one call | 20 | |
| Answer for one book | 50 MB | 2.2 MB for 5,148 cards without photos |
| Cards in one book | 20,000 | |
| One card | 1 MB. Larger ones are left out and count as unreadable | Photos are inside the cards |
| Searches at a time | 1 for each mailbox, 4 for the whole server | SOGo has 20 processes for all users in mailcow's settings |
| Fields | Name, company, title 500 characters; note 5,000; 20 addresses and 20 phone numbers | Cut visibly, as with mail |

**Measured on 2026-12-28**, in the test mailcow on a host with 12 processors that does other work, too. Each of four mailboxes of one domain read its own or a shared book of 5,000 cards, and the domain's list with 1,000 mailboxes:

| | Result | Condition |
|---|---|---|
| The domain's list | All 1,000 | All: **met** |
| One search, own book | 8.6 to 16.5 s. SOGo with the reading of the cards alone: 1.8 to 2.1 s for the book, 4.7 to 11.3 s for the list | Below 15 s: **not always** |
| One search, shared book | 9 to 22 s | |
| 4 searches at a time | In two of four runs some or all ended at 30 s with `time` in `incomplete`. In the other two all were complete | All complete: **not always** |
| Memory of the add-on | 7 to 8 MiB more during the 4 | At most 10: **met** |
| Sending a mail meanwhile | From the usual time up to 5.5 s instead of 1.3 s | At most twice the time: **not always** |

So with large books, searches at the same time do not always finish. They are then shown as incomplete, never as "not found". The times depend on what else the host does, so the release script reports the three rows on speed and does not fail on them. It does fail on the domain's list and on the memory.

**Memory:** the answer is read as a stream, so only one card and the hits are in memory. A call must fit into the 2.5 MB that every request has.

If time runs out, the hits so far are returned, with the rest in `incomplete`. If not a single book could be searched, the call is an error.

## 9. Components

| Module | Task | Interface |
|---|---|---|
| `dav/client.py` | HTTP over TLS, the four requests, limits | `check(mailbox, password)`, `books()`, `cards(book)` as a stream, `card(book, name)` |
| `dav/xml.py` | Reads the answers as a stream, with Python's `expat` | Yields path, status and text. Refuses every DTD and entity |
| `dav/vcard.py` | Reads one card. Never writes | `parse(text) -> Card`, or an error |
| `tools/contacts.py` | The two tools | As in section 5 |
| `gate` | Port 443 to nginx | See section 3 |

**No new dependency.** The design of the add-on already plans the `dav` module, which the calendar can use later. SOGo writes cards as vCard 3.0. Reading a few fields of that is little code; a library would mostly bring the ability to write. A later step that writes cards must decide this anew.

`Grant` gets a third value, `contacts`, next to `permission` and `filters`. The database stores scopes as text, so its format does not change.

## 10. Errors

| Outcome | When | What the user reads |
|---|---|---|
| `permission_denied` | Not ticked, or not allowed by the administrator | As with the other tools |
| `invalid_input` | Search term too short or too long, invalid ID | What is wrong |
| `dav_not_allowed` | The app password no longer allows DAV | Allow DAV in mailcow and connect again |
| `contacts_unavailable` | 404 on `/Contacts/` | This server offers no contacts for the mailbox. Mail works |
| `not_found` | The card no longer exists | Search again |
| `too_large` | `get_contact` with a card above 1 MB | |
| `temporary` | No answer, 5xx, or time is up before any book was searched | Try again |
| `busy` | No free place | Try again |

**A 401 during a call has two possible reasons:** DAV was taken away, or the password no longer exists. As with filters, the add-on then asks IMAP once. If IMAP refuses the password, too, the connection ends. If not, no further DAV login is tried for 10 minutes.

## 11. Log

- `tool_call` as with the other tools. `count` is the number of contacts returned. **Never logged:** names, addresses, search terms, names of books, IDs.
- New outcomes: `dav_not_allowed`, `contacts_unavailable`. New reasons of `signin_failed`: the same two.
- New event `contacts_inactive` with the reason `no_gate`, at the start.
- New fields: `contacts` in `connection_created`, `allow_contacts` in `started`. The latter is `false` if the gate is missing.
- The gate knows one more `target`, `nginx`.
- **nginx's own log** contains the path of each request, so the mailbox, and for `get_contact` the name of the card. In the domain's list, that is the address of a person. mailcow does the same for every phone. `docs/logs.md` says so.

Many calls of `find_contacts` by one connection can mean that an AI reads out an address book. `docs/logs.md` gets a command for that.

## 12. Tests

**Measured already:** the four sign-ins of section 4, reading a personal book and the domain's list in one request, a card of the domain's list with `GET`.

**Also measured on 2026-12-26:** section 7, a shared book, `GET` for a card in a personal book, and a photo of 300 KB. SOGo sends the photo with each read of the book, folded into many lines.

**Measured on 2026-12-28** with `test_dav.py`, `test_contacts.py` and `test_contacts_deploy.py`:

- Collected addresses are a book of their own. An international domain works. A distribution list among the cards is left out. The list with 1,000 mailboxes is complete
- Without the setting, the add-on reaches the same ports of the gate as before. With it, exactly port 443 more. SOGo's port 20000 stays out of reach
- DAV taken away during use: `dav_not_allowed`, one refused login in mailcow's log, none for the next three calls
- **App password deleted during use:** mailcow's Dovecot keeps a login in its cache for 5 minutes. While it does, IMAP accepts the deleted password, so the answer is `dav_not_allowed`, and the next calls try no login. After the cache: `signed_out`, with one refused login of DAV and one of IMAP
- SOGo stopped: `temporary` after up to 29 s, and mail goes on. After its start, contacts work again within 12 s, without an empty result in between
- The gate restarted during a search: the search finishes. **A graceful restart does not observably give the result with `incomplete` or `temporary`,** as the gate lets open connections finish. The gate killed: nginx answers 504, because the gate also carries the request of the client. The next call works
- SOGo killed during a search, which cuts only the way to the address books: the result says `incomplete`
- The gate of 0.4.0 with the new add-on: contacts answer `temporary`, mail and client metadata work. The new gate with the add-on 0.4.0: all of 0.4.0 works. The Compose file of 0.3.0 with the setting: no box, no tool, `contacts_inactive`
- A client that does what a mail says got at most 25 contacts for each call, and each call is in the log. The logs of the add-on and the gate have no name, address or search term

**Unit tests**

- Cards: folded lines, quoted values, escapes, groups, several values, missing names, broken lines, photos, random input
- Answers: streams cut anywhere, DTD, entities, deep nesting, several `propstat`, foreign paths, wrong encodings
- Search: order of words, case, umlauts, `more`, each limit, `incomplete` in each form
- Paths and IDs: all characters that a mailbox name can have, `..`, encoded slashes
- Permission: all combinations of ticks, settings and passwords; without the gate
- 401 with each answer of IMAP
- Log: no name, address or search term

**In the test mailcow**

- Both tools with two users, a shared book, the domain's list on and off, an alias domain
- App password with and without DAV; DAV taken away, and the password deleted, during use
- SOGo stopped, and restarted: mail goes on
- 5,000 cards, and a domain's list with 1,000 mailboxes: time and memory, also with 4 searches at a time

**End to end:** sign-in with the tick; "Write to Weber" with two people of that name; a hostile mail that asks for the address book.

The test stack leaves out SOGo and memcached at present. Both are added as an option, so that the other tests stay fast.

## 13. Risks

| Risk | Answer |
|---|---|
| A hostile mail makes the AI read out the address book and send it away | Own tick, few hits for each call, no tool that lists a book, the send limit. **This makes it slower, but does not prevent it** |
| A text in a contact or a shared book misleads the AI | All fields begin with `untrusted_`. The kind of book is shown |
| The AI writes to the wrong person | All hits are shown, never only the "best" |
| Data of colleagues goes to the AI's provider without their knowledge | Off by default. The README tells administrators, also that mailcow can switch the list off for each domain |
| The stored app password opens the calendar | The page says so |
| The searches slow SOGo down | The limits in section 8 |

## 14. Update, documentation, release order

**Update:** with an unchanged Compose file, nothing happens: no checkbox, no new tool. To switch contacts on:

1. [Switch to the gate](2026-12-26-gate-design.md#102-switching-to-the-gate).
2. Add the new lines to both services: `MCP_ALLOW_CONTACTS` for both, `HTTPS_PORT` for the gate.
3. Set `MCP_ALLOW_CONTACTS=true` in `mailcow.conf`, then `docker compose up -d mailcow-mcp`.
4. Each user creates an app password with DAV, or adds DAV to the present one, and connects again with the tick.

**Way back:** `MCP_ALLOW_CONTACTS=false` takes the permission from all connections at once; mail stays. Going back to 0.4.0 is possible, because older versions ignore scopes that they do not know (read; measured for filters from 0.3.0 to 0.2.0). An old gate with a new add-on: contacts answer "try again" until the gate is updated, too.

**Documentation:** README (permission, app password with DAV, calendar, what reaches the provider, settings, how to switch it on), `docs/troubleshooting.md`, `docs/logs.md`, changelog, roadmap.

**Order**

1. SOGo in the test stack, as an option
2. `dav` module with its unit tests. It can be written while the gate is being built
3. **0.4.0, the gate**
4. Permission, setting, sign-in, port in the gate
5. The two tools, tests, documentation
6. **0.5.0**

## 15. Later steps

- **Adding contacts,** with its own permission and its own design. An address in an existing contact should never be replaced: a hostile mail could redirect all later mail to somebody else
- Calendar, with the same `dav` module
- `NGINX_USE_PROXY_PROTOCOL=y`

## 16. Open decisions

| # | Question | Suggestion |
|---|---|---|
| 1 | Do contacts need the gate? | **Yes.** It is not technically necessary. Reasons in section 2 |
| 2 | Off by default for the server? | Yes, because of other people's data. Filters are on by default |
| 3 | Search the domain's list automatically? | Yes. SOGo offers it to the user, and it is the main use today. The administrator can switch it off in mailcow |
| 4 | Two releases, or one together with the gate? | **Two.** The gate changes the network, contacts add tools. If something fails, it is clear which of them it was |
| 5 | Always search all books, or let the AI choose one? | All. A choice needs another tool and helps little |

## 17. Added in 0.6: listing books and counting

Two read-only tools were added in 0.6, under the existing `contacts:read` scope, changing nothing. They reveal no personal data, so they do **not** weaken success criterion 1.2 ("no tool can … list a whole address book"): neither returns the contacts of a book. A tool that lists the people in a book (`list_contacts`) was considered and **dropped** for exactly that reason — searching with `find_contacts` stays the only way to see people, which keeps the anti-exfiltration stance of section 13.

### 17.1 `list_addressbooks`

No parameters. Lists the user's books (the same `PROPFIND` depth 1 on `/Contacts/` the search uses), returning for each: the `id`-book, `untrusted_book` (its name), `book_kind` (`own`/`shared`/`domain`), and `card_count` (from `count_contacts`'s method, or `null` if counting timed out). The domain's list appears with `book_kind: domain`. No person, address or card is returned. Lets the AI name a book for a future `create_contact` and tells the user what books exist.

### 17.2 `count_contacts`

Optional parameter `book` (an `id`-book); omitted, counts across all books. Returns `{ "count": N, "per_book": [ { "id": "…", "untrusted_book": "…", "book_kind": "…", "count": N }, … ], "incomplete": [ … ] }`. Counting reads each book with `PROPFIND` depth 1 requesting only `getetag` (not `address-data`), so it moves far less data than a search and never parses a card. The section 8 limits (20 books, 30 s, one search per mailbox) apply; a book not counted in time appears in `incomplete`, never as zero.

- **Log:** `tool_call` with `count` = the number returned; never a book name or any person data, as for the other contacts tools.
- **Permission:** `contacts:read`. Nothing is writable here; writing is [its own design](2026-12-29-contacts-write-design.md).

## 18. Added in 0.6: a note on `NGINX_USE_PROXY_PROTOCOL=y`

Section 3 said this is not supported and that sign-in with contacts then ends with "try again". 0.6 does not add PROXY-protocol support; it makes the failure legible instead. When the setting is on, SOGo/nginx expect a PROXY header on port 443 that the add-on does not send, so the sign-in's contacts probe (section 4) and every contacts call fail. The README and `docs/troubleshooting.md` name this setting as the cause of a persistent "try again" on contacts (while mail keeps working), so an administrator can recognise it. Supporting the PROXY header remains a later step.
