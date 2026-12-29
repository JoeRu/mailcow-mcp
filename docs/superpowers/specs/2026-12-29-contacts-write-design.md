# Contacts, writing: design

- **Date:** 2026-12-29
- **Status:** draft, under review
- **Planned for:** 0.6, after [reading contacts](2026-12-26-contacts-design.md) and alongside the other 0.6 sub-projects. Ships in the one 0.6 tag, never alone.
- **Extends:** [reading contacts](2026-12-26-contacts-design.md) and [the design of the add-on](2026-12-23-mailcow-mcp-design.md). What they say applies here, too, unless stated otherwise. In particular the way to SOGo (gate → nginx → `/SOGo/dav/<mailbox>/Contacts/`, Basic auth, no redirect, program name in `User-Agent`), the ID scheme, and the quotation-mark rule are reused unchanged.

This feature lets the application change the user's own contacts. The read design (2026-12-26) left this for a later step and set the one rule that shapes the whole design (its section 15):

> Adding contacts, with its own permission and its own design. **An address in an existing contact should never be replaced: a hostile mail could redirect all later mail to somebody else.**

## 1. Purpose

An AI application can keep the user's address book up to date: "Save Anna Weber, a.weber@example.org", "Add the mobile number +49 … to Weber", "Remove the contact for the old supplier".

**Success criteria**

1. Writing is possible only if the administrator allows it (`MCP_ALLOW_CONTACT_WRITE`), the user ticked the write box **and** the app password allows DAV. For connections without the new rights, nothing changes.
2. Writing reaches **only the user's own personal address books**. The domain's list (GAL) and shared books owned by others stay read-only.
3. Changing or removing an **existing** e-mail address, and deleting a contact, each need their own extra tick on top of the base write right. All three are off by default.
4. No write silently changes an address: every result names what changed, old and new.
5. A write never overwrites blindly: an ETag check catches a change made between the add-on's own read and its write (section 6.2).
6. No name, address or field value is ever written to the add-on's or the gate's log.

**Not included:** writing to the GAL or to shared books, distribution lists (`VLIST`), photos, bulk create/delete (one contact per call), merging duplicates, and the calendar (its own design). These stay out by YAGNI; a later step may revisit photos.

## 2. Permission

Three nested rights, all off by default, shown only when reading contacts is already available (gate set, `MCP_ALLOW_CONTACTS=true`) and the write admin flag is on:

| OAuth scope | Checkbox | Needs | Default |
|---|---|---|---|
| `contacts:write` | Write contacts | `contacts:read` | Not ticked |
| `contacts:write:address` | Change or remove an existing e-mail address | `contacts:write` | Not ticked |
| `contacts:write:delete` | Delete a contact | `contacts:write` | Not ticked |

- `contacts:write` alone allows: **creating** a new contact, **changing non-address fields** of an existing one (name, nickname, title, company, phones, postal addresses, note, birthday), and **adding a new** e-mail address to a contact (additive — a new address next to the existing ones).
- `contacts:write:address` is needed to **replace or remove an e-mail address that is already on the contact**. This is the §15 line: the dangerous act (redirecting where the user's mail goes) is behind its own tick.
- `contacts:write:delete` is needed for `delete_contact`.
- Writing requires reading: every update/delete names a contact by the `id` that a read tool returned, and the add-on reads the card before it writes it. So `contacts:write` is never granted without `contacts:read` (section 4).

**Admin flag.** `MCP_ALLOW_CONTACT_WRITE`, default `false`: the write box (and its two nested boxes) are not shown, and existing connections lose all three write scopes. One flag gates the whole write feature; the two nested rights are user boxes beneath it — an administrator who turns writing on accepts that users may tick the address/delete options. This mirrors the critical-rights model (one admin flag per feature, nested user boxes off by default). On the sign-in page these three rights appear together in a **Contacts** group of a by-resource layout (Mail, Filters, Contacts, Calendar) — a bounded 0.6 presentation change whose goal is to make permission control easier to follow; the underlying scopes and posted values are unchanged, and it is sequenced last in 0.6 once the write and calendar boxes exist. The flag has no effect unless contacts are active (gate + `MCP_ALLOW_CONTACTS`); if write is on but contacts are off, the box is not shown and the start logs it (section 10).

**The page says at the write box:**

> The application can create contacts and change their details in your own address books, and add e-mail addresses. It cannot touch your domain's address list or books shared by others. What you tick below also lets it change or remove an existing e-mail address, or delete a contact — a changed address can send your later mail elsewhere, so the application should show you every change before it makes it.

## 3. The way to SOGo and the gate

Reading already opened the gate's port 443 to nginx when `MCP_ALLOW_CONTACTS=true`. **The gate adds nothing for writing.** It is a fixed-target TLS tunnel (`gate.py`: `Route(443, "inner", "nginx", …)`, present only when `MCP_ALLOW_CONTACTS`) and does not read what flows through it, so it cannot tell `PUT` from `GET` inside the TLS stream and cannot allow-list methods. Writing adds no gate route, port, flag effect or capability; it uses the same nginx:443 tunnel that reading already uses.

The method restriction therefore lives **entirely in the add-on**: `DavSession` sends `PUT`/`DELETE` only when the write grant is present, and only below the user's own books.

- `PUT` — create a card (`If-None-Match: *`) or replace one (`If-Match: <etag>`), below `/Contacts/<own-book>/`.
- `DELETE` — remove a card (`If-Match: <etag>`), below `/Contacts/<own-book>/`.
- Still `PROPFIND` and `GET` for reading. Still no redirect followed. Still the program name in `User-Agent`.
- `PUT`/`DELETE` are refused by the add-on for any path that is not one of the **user's own** personal books (section 5). The GAL path (`/Contacts/<domain>/`) and any book whose `owner` is not the user are never written.
- **This is not a containment boundary against a compromised add-on.** As the read design (its section 3) already states, an attacker who controls the add-on can reach mailcow's public website anyway; with contacts enabled, such an attacker could issue any DAV method, writes included, and the gate could not stop it. `MCP_ALLOW_CONTACT_WRITE` and the write grant are product and consent controls over what the add-on's own code does — exactly like the mail `send` permission — not a sandbox against hostile code. The security posture is unchanged from the already-accepted read threat model.
- `NGINX_USE_PROXY_PROTOCOL=y`: as for reading, writing then also needs a PROXY header on port 443, which is not supported at first; sign-in with contacts ends with "try again". Documented, not handled in code at first (see the read design and section 11 here).

## 4. Sign-in

The present checks stay. When the write box is ticked, the sign-in check is the same single `PROPFIND` depth 0 on `/Contacts/` that reading already does — no write is attempted at sign-in (a probe write would create or change data). A 207 that proves read access is taken to prove write access too; a real write that is later refused by SOGo (403) is reported per-call (section 8). If write is posted without read, the page drops the write right (and the two nested rights) without a message: the user gets fewer rights than ticked, never more. This mirrors how the forward and delete rights behave without filters, and JavaScript on the page prevents the state.

## 5. Which books are writable

The add-on lists the books exactly as reading does (`PROPFIND` depth 1 on `/Contacts/`, with `owner`). A book is **writable** only if:

- it is not the domain's list (its path is `/Contacts/<domain>/`, formed from the mailbox as in the read design section 7), and
- its `owner` is the user's own principal (the same test that gives `book_kind: own`).

Any `id` whose book is not writable is refused with `not_writable` before any request to SOGo. The card part of the `id`, and newly created card names, obey the read design's path rules: a step that is empty, `.`, `..`, a control character, or contains `'`, `"` or `\` is refused; such input never reaches SOGo in a path.

## 6. Tools

All three need `contacts:write` (and thus `contacts:read`); two need an extra scope. `create_contact` is not destructive; `update_contact` and `delete_contact` are marked destructive.

### 6.1 `create_contact`

Creates a card in one of the user's own books.

| Parameter | Meaning |
|---|---|
| `book` | The `id`-book of a writable own book (from `list_addressbooks` or a found contact). Omitted: the user's default personal book (the one SOGo calls `personal`). |
| `name` | Required. The display name. |
| `emails`, `phones`, `postal_addresses` | Optional lists, each value with an optional `kind` (work/home/mobile/…), as `get_contact` returns them. |
| `nickname`, `title`, `company`, `note`, `birthday` | Optional single fields. |

Field sizes are the read design's limits (section 8 there): name/company/title 500, note 5000, at most 20 e-mails, 20 phones, 20 postal addresses. A new UID and a card file name are generated by the add-on (a random UID; the file name is `<uid>.vcf`). The card is written with `PUT` and `If-None-Match: *`; a `412` (the name already exists) is reported as `conflict`.

Result: `{ "id": "…", "untrusted_name": "…", "created": true }` — the new `id` (book+card+checksum, as read), so the AI can read it back.

### 6.2 `update_contact`

| Parameter | Meaning |
|---|---|
| `id` | The contact to change, from a read tool. |
| the same optional fields as `create_contact` | Only the fields given are changed. A field set to an empty list/string is **cleared**. |

The add-on `GET`s the card (with its ETag), parses it, applies the changes, and `PUT`s it back with `If-Match: <etag>`.

- **Adding** an e-mail (a value not already on the card) needs only `contacts:write`.
- **Removing or replacing** an e-mail that is already on the card (clearing `emails`, or sending a list that drops or alters an existing address) needs `contacts:write:address`; without it the call is refused with `address_change_forbidden`. The refusal says that an existing address of the contact would be changed or removed, without naming it: no e-mail address appears in any message or log.
- A `412` means the card changed since the add-on's own `GET` in this call: reported as `conflict`, nothing written, "read the contact again". A change made between an earlier `get_contact` and this call is not detected; because a list is replaced wholesale, the contact should be read again just before changing one.

Result names the change: `{ "id": "…", "untrusted_name": "…", "untrusted_emails_before": […], "untrusted_emails_after": […], "changed_fields": ["phones", …] }`. The before/after e-mail lists are in the **result** (never a log), so the user/client can see any redirection.

### 6.3 `delete_contact`

Parameter `id`. Needs `contacts:write:delete`. `GET`s for the ETag, then `DELETE` with `If-Match`. One contact per call. Result `{ "deleted": true, "untrusted_name": "…" }`. A `412` is `conflict`; a `404` is `not_found` (already gone — not an error worth alarming, reported as `deleted: false, already_gone: true`).

## 7. vCard handling

The read side keeps its hand-written streaming parser (`dav/vcard.py`, parse-only, measured and shipped). Writing uses the **`vobject`** library (pure-Python; pinned; vetted in the security review), in a new `dav/vcard_write.py`:

- `create_contact`: build a `VCARD` (version 3.0, as SOGo writes) from the fields, serialise, `PUT`.
- `update_contact`: parse the fetched card text with `vobject`, apply the field changes, re-serialise, `PUT`. Reading the existing card for the edit uses `vobject` (not the streaming parser) so the round-trip keeps unknown properties the card already had (groups, X-props, the photo) untouched.
- A round-trip unit test asserts that a card read by the shipped hand-parser and a card built/edited by `vobject` agree on every field the add-on exposes, so the two representations cannot drift.

**Why a library, not hand-written:** the user chose it; `vobject` also reads and writes **iCalendar**, so the same pinned dependency serves the 0.6 calendar sub-project — one vetted addition instead of two. The cost is a new supply-chain surface; it is pinned and reviewed, and reading stays on the dependency-free parser so a library problem cannot silently change what the add-on *reads*.

## 8. Errors

Inherits the read design's error vocabulary (`permission_denied`, `invalid_input`, `dav_not_allowed`, `contacts_unavailable`, `temporary`, `busy`, the 401→IMAP recheck), plus:

| Outcome | When |
|---|---|
| `not_writable` | The `id`'s book is the GAL or not owned by the user, or the card has an unusual file name and cannot be changed here |
| `address_change_forbidden` | An existing e-mail would change/vanish without `contacts:write:address`; the message does not name it |
| `conflict` | `412` — the card changed between the add-on's read and write; nothing written |
| `not_found` | `update`/`delete` of a card that no longer exists |
| `rejected` | SOGo answered `403` (it forbids the write although the add-on allowed it) |

A failed write never leaves a half-written card: `PUT` is one request that replaces the whole card, `DELETE` removes it; there is no multi-step edit on the server.

## 9. Limits

- One contact per call for every tool (no bulk). Field sizes as the read design.
- Whole call 30 s, as elsewhere.
- Writes at a time: one per mailbox, as reads; a write and a read of the same mailbox take turns.
- The write tools do not stream; a card to build or edit fits easily in the 2.5 MB per-request budget (a card without a photo is a few KB; a card with a photo is read and written whole, bounded by the read design's 1 MB per-card limit — a larger existing card is refused with `too_large` rather than risk truncating its photo on write).

## 10. Log

- `tool_call` as elsewhere. For a write, `count` is 1 for a write that was carried out, and 0 when nothing was written (e.g. deleting a contact that was already gone). **Never logged:** names, addresses, field values, book names, IDs — as for reading.
- New outcomes in `signin_failed`/`tool_call`: `not_writable`, `address_change_forbidden`, `conflict`, `rejected`.
- New fields in `connection_created`: `contacts_write`, `contacts_write_address`, `contacts_write_delete` (booleans — which write rights the connection got; never the data). New field in `started`: `allow_contact_write`. If the write flag is on but contacts are inactive (`MCP_ALLOW_CONTACTS` off, or no gate), the start logs `contacts_inactive` with reason `write_without_contacts`; with `MCP_ALLOW_CONTACTS` on and no gate, it logs `no_gate` as well.
- **nginx's own log** sees `PUT`/`DELETE` and the card path (so a card name, and for a card in the GAL — which we never write — it would be an address). `docs/logs.md` already says the path is logged for reads; it gains a line that writes appear there too, and that repeated writes by one connection can mean an AI is editing the book under a hostile instruction.

## 11. Documentation

README (the write box and its two nested options, the admin flag, the "never silently change an address" guarantee, that only own books are writable, the app password with DAV), `docs/troubleshooting.md` (the `conflict`/`address_change_forbidden`/`not_writable` outcomes; the `NGINX_USE_PROXY_PROTOCOL=y` "try again" case), `docs/logs.md`, changelog (the one undated 0.6 section), roadmap.

## 12. Tests

**Unit**

- vCard writing: every field kind; round-trip against the shipped parser; an edit keeps unknown props (groups, X-, photo); escapes and folded lines; a built 3.0 card SOGo would accept.
- Permission: all combinations of the three ticks, the admin flag, and the contacts/gate state; write without read silently dropped, with the nested rights; address change/removal refused without `:address`; delete refused without `:delete`.
- The address guard: adding an e-mail is allowed at base level; replacing or removing one is refused without `:address`, the refusal explains this without naming the address.
- Books: a write to the GAL path refused; a write to a shared (other-owner) book refused; only own books accepted.
- IDs/paths: the read design's path rules for `update`/`delete` targets and for created card names; `'`/`"`/`\`/`..` refused.
- ETag: `update`/`delete` send `If-Match`; a `412` gives `conflict` and writes nothing; `create` sends `If-None-Match: *`, a `412` gives `conflict`.
- Log: no name, address, field value or book name in any event.

**In the test mailcow (real SOGo, `stack.sh sogo on`)**

- Create a contact, read it back with `find_contacts`/`get_contact`; update non-address fields; add an e-mail (base right); change/remove an e-mail (needs `:address`); delete (needs `:delete`).
- Concurrency: change the card in SOGo between the add-on's read and write, assert `conflict` and no clobber.
- A write to the domain's list and to a shared book: refused by the add-on before any request.
- Add-on method control: with the write grant absent, `DavSession` never issues `PUT`/`DELETE` (asserted at the client layer); with it present, it does. Without `MCP_ALLOW_CONTACTS` the nginx:443 tunnel is absent entirely (the existing read-side gate test); the gate itself is unchanged by writing.
- DAV taken away / app password deleted during a write: `dav_not_allowed` / sign-out, as reading.

**End to end (runs at release):** sign-in with the write ticks; a benign "save this person"; a hostile mail that asks the AI to change the boss's address — refused without `:address`, and with `:address` the change is named in the result, never silent.

## 13. Risks

| Risk | Answer |
|---|---|
| A hostile mail makes the AI redirect the user's mail by changing an address in a contact | The change needs the extra `:address` tick (off by default); every change names old→new in the result; nothing is silent. **This is the §15 threat; the tick + the naming are the answer, not prevention if the user ticked it.** |
| A hostile mail makes the AI delete contacts | The extra `:delete` tick (off by default); one per call; a deleted card can be restored from the user's own backups/SOGo trash if the server keeps them (not guaranteed). |
| The AI writes to the wrong book (GAL, a colleague's shared book) | Only own books are writable; everything else refused before any request. |
| A concurrent change is clobbered | ETag `If-Match` against the add-on's own read; a mismatch is `conflict`, nothing written. A change made after the AI's earlier read is not detected (section 6.2). |
| The vCard library is a supply-chain risk | Pinned and reviewed; reading stays dependency-free; the same library serves the calendar, limiting new surface to one addition. |
| A field value or address leaks to a log | Never logged by the add-on or gate; only nginx's path log sees card names, as for reading, and the README says so. |

## 14. Update and release order

Writing ships inside the single 0.6 tag, after all 0.6 sub-projects merge; it is never released alone. To switch it on: contacts must already be on (gate + `MCP_ALLOW_CONTACTS`), then add `MCP_ALLOW_CONTACT_WRITE=true` and `docker compose up -d mailcow-mcp`; each user re-connects with the write tick (and the nested ticks they want). Way back: `MCP_ALLOW_CONTACT_WRITE=false` takes all three write scopes from every connection at once; reading and mail stay. Older versions ignore scopes they do not know.

Order within the sub-project: 1) `dav/vcard_write.py` with `vobject`, unit-tested; 2) the write verbs in `DavSession` (`PUT`/`DELETE`, ETag, own-book guard); 3) the write scopes, the admin flag, the sign-in boxes; 4) the three tools; 5) tests and documentation. (The gate is untouched — see section 3.)

## 15. Open decisions

| # | Question | Suggestion |
|---|---|---|
| 1 | One admin flag, or one per nested right? | **One** (`MCP_ALLOW_CONTACT_WRITE`). The nested rights are user ticks; an admin who enables writing accepts the options exist. Fewer flags, matches that the danger is already behind a per-user tick. |
| 2 | Is adding a new e-mail really safe at base level? | **Yes.** It is additive; it cannot redirect existing mail. Only replacing/removing an existing address can, and that needs `:address`. |
| 3 | Writable scope | **Own books only** for 0.6. Shared-book writing (where SOGo granted it) is a possible later step; the GAL is never writable. |
| 4 | vCard library vs hand-written writer | **Library (`vobject`)**, chosen for reuse by the calendar; reading stays on the hand-parser. |
| 5 | Restore after delete? | Out of scope — rely on SOGo/server backups. One-per-call limits the blast radius. |
