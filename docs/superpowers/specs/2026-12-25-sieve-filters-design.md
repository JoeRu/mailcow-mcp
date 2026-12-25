# Filter rules (Sieve): design

- **Date:** 2026-12-25
- **Status:** draft, for review
- **Planned for:** 0.3.0, after the folder tools of 0.2.0
- **Extends:** [the design of the add-on](2026-12-23-mailcow-mcp-design.md). What it says applies here, too, unless stated otherwise

## 1. Purpose

An AI client can read and change the mail filters of a mailbox: "Put invoices from this shop into the folder Invoices."

**Success criteria**

1. Filters can be reached only if the user ticked it **and** the app password allows Sieve.
2. No tool can set up a filter that sends mail to somebody, deletes or rejects it, whatever a hostile mail tells the AI. The one exception is an automatic reply, if the user has also ticked Send.
3. Nobody loses a filter by accident: what is overwritten or deleted is returned.
4. For connections without the new permission, nothing changes.

**Not included:** the filters that mailcow keeps in its own database ("Filters" in mailcow's UI), global filters of the administrator, and filters of other mailboxes.

## 2. The risk

A filter is stronger than any tool so far. It works without the AI, for every future mail, and **it stays when the app password is deleted.** A single `redirect` would copy all mail to a stranger from then on. So the add-on does not rely on the AI's judgement here, but refuses such scripts itself (section 5).

## 3. Permission and sign-in

### 3.1 A permission of its own

| OAuth scope | Checkbox | Default |
|---|---|---|
| `mail:filters` | Manage filters | Not ticked |

It is independent of Read, Organise and Send and can be combined with each. The page explains: filters keep working after the access has ended.

`MCP_ALLOW_FILTERS` (default `true`): with `false`, the checkbox is not shown, and existing connections lose the permission. Existing connections never get it by an update.

### 3.2 Recognising main passwords

Until now, a password that opens Sieve is refused, because a main password always does. With this permission, Sieve is wanted, so another service has to tell them apart. **POP3 does:** it accepts the main password and refuses an app password without POP3. Measured in the test mailcow on 2026-12-25:

| Password | Sieve | POP3 |
|---|---|---|
| main password | accepted | accepted |
| app password with IMAP, SMTP and Sieve | accepted | **refused** |
| app password with all protocols | accepted | accepted |

| Manage filters | ManageSieve must | POP3 must |
|---|---|---|
| not ticked | refuse, as today | not asked |
| ticked | accept | refuse |

- An app password with Sieve but no tick is refused, as today. The page then says: tick "Manage filters", or use an app password without Sieve.
- A tick with an app password without Sieve gives an error that says what is missing.
- POP3 is used on port 110 with STARTTLS, only for this check, with the client's address (`XCLIENT`). Unclear answers count as "try again", never as a refusal.
- The refused POP3 login does not count towards a ban: mailcow logs it as `Login denied`, and netfilter counts only `Login failed`. Measured.
- `MCP_REQUIRE_APP_PASSWORD=false` turns the POP3 check off, too.

**Known gap:** if POP3 is disabled for a mailbox, its main password is accepted when "Manage filters" is ticked. Today's gap is the same with Sieve. It will be more common, because administrators disable POP3 more often.

## 4. Tools

All need `mail:filters`.

| Tool | ManageSieve | Behaviour |
|---|---|---|
| `list_sieve_scripts` | `LISTSCRIPTS` | Names, and which one is active |
| `get_sieve_script` | `GETSCRIPT` | The text of a script |
| `check_sieve_script` | `CHECKSCRIPT` | Our rules (section 5), then the server's syntax check. Changes nothing |
| `put_sieve_script` | `PUTSCRIPT` | Creates a script. Overwrites one only with `replace: true`, and then returns the old text |
| `activate_sieve_script` | `SETACTIVE` | Returns the name of the script that was active before |
| `delete_sieve_script` | `DELETESCRIPT` | Returns the text. The active script cannot be deleted |
| `rename_sieve_script` | `RENAMESCRIPT` | An existing target name is refused |
| `get_sieve_capabilities` | `CAPABILITY` | The extensions that the server has **and** that we allow |

- **Only one script is active at a time.** Activating one switches the other off, including an automatic reply in it. The description of the tool and its result say so.
- **Overwriting the active script takes effect at once.** The result says so.
- Texts and names are labelled as untrusted, as with mail.
- A script may have at most 64 KB.
- If the connection ends before the server has confirmed a change, the result is `uncertain`.
- `put`, `activate`, `delete` and `rename` are marked as destructive, so that AI applications ask first.

## 5. Rules for scripts

A script is checked by a parser of our own before it is stored **and** before it is activated. **Only what is listed is allowed.** Everything else is refused, also what a later version of Dovecot adds. The answer names the command that is not allowed.

| Allowed | Condition |
|---|---|
| `require`, `if`, `elsif`, `else`, `stop`, `keep` and all tests | `require` only for the extensions behind allowed commands and tests |
| `fileinto` | Only into the user's own folders. The name must be fixed text without variables, so that it can be checked |
| `setflag`, `addflag`, `removeflag`, `:flags` | Not `\Deleted`; fixed text only |
| `vacation` | Only if the connection also has Send. Not with `:mime` |

**So these are refused, among others:** `redirect`, `notify`, `reject`, `ereject`, `discard`, `include`, `addheader`, `deleteheader`, `pipe`, `execute`.

- **Instead of `discard`:** `fileinto "Trash"`. The answer suggests it.
- **A script that already contains something forbidden,** for example a forwarding that the user set up, can be read but not changed, copied or activated. The user does that in webmail. Deactivating it by activating another script is possible, and the result says which one was active.
- Known targets are compared with the folders of the mailbox. An unknown one is refused, because mail would then land in the inbox unnoticed.

## 6. Together with SOGo and mailcow

- SOGo keeps its filters, forwarding and vacation message in one script of its own, and rewrites it with every change there. **The add-on can read SOGo's script, but not overwrite, rename or delete it.**
- If another script is activated, SOGo's filters no longer work, although SOGo still shows them. The result says so. If the user saves something in SOGo later, SOGo's script may become active again.
- mailcow's own filters (before and after) run in any case, whichever script is active.

SOGo's behaviour is known from its documentation and has not been measured, because the test mailcow runs without SOGo. Checking it, including the name of its script, is the first step of the work. If it differs, this section changes first.

## 7. Log

Each call gives a `tool_call`, as with the other tools, with the name of the tool and the mailbox but without names or texts of scripts. New outcomes: `filter_refused`, `script_exists`. The sign-in gives a new reason if Sieve is missing. `docs/logs.md` explains how to list all changes to filters.

## 8. Ending access

Deleting the app password ends access, as before, but **filters stay.** The sign-in page, the README and `docs/troubleshooting.md` say so, and how to look at the active filter in webmail.

## 9. Tests

- Unit tests: the parser with allowed, forbidden and broken scripts, with comments, literals, unusual spelling and nesting, and random input; ManageSieve with a scripted server; all combinations of ticks and passwords
- In the test mailcow: each tool; a mail that is really put into a folder by a filter; each forbidden command, compared with what Dovecot itself accepts
- End to end: sign-in with "Manage filters" in a browser, and a hostile mail that asks for a forwarding

## 10. Open points for the review

1. **Automatic replies:** allowed with Send, as described? The alternative is to refuse them completely.
2. **POP3:** is the gap in 3.2 acceptable? The alternative is to refuse "Manage filters" for mailboxes where POP3 is disabled; but the add-on cannot tell that apart from a correct app password.
