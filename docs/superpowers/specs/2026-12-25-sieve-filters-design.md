# Filter rules (Sieve): design

- **Date:** 2026-12-25
- **Status:** approved 2026-12-25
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
- A script may have at most 64 KB. Its name may have 128 characters and 200 bytes. Dovecot adds up to 46 bytes to a file name of 255 while it stores a script; in the test mailcow, 212 bytes worked and 213 did not.
- If the connection ends before the server has confirmed a change, the result is `uncertain`.
- `put`, `activate`, `delete` and `rename` are marked as destructive, so that AI applications ask first.

## 5. Rules for scripts

A script is checked by a parser of our own before it is stored **and** before it is activated. **Only what is listed is allowed.** Everything else is refused, also what a later version of Dovecot adds. The answer names the command that is not allowed.

| Allowed | Condition |
|---|---|
| `require` | Only `fileinto`, `copy`, `mailbox`, `imap4flags`, `envelope`, `body`, `date`, `relational`, `regex`, `subaddress`, `duplicate`, `vacation`, `comparator-i;ascii-numeric` |
| `if`, `elsif`, `else`, `stop`, `keep` | |
| Tests | `address`, `allof`, `anyof`, `body`, `currentdate`, `date`, `duplicate`, `envelope`, `exists`, `false`, `hasflag`, `header`, `not`, `size`, `true` |
| `fileinto` | Only into the user's own folders. The folder must exist. Not with `:create` |
| `setflag`, `addflag`, `removeflag`, `:flags` | Not `\Deleted` |
| `vacation` | Only if the connection also has Send. `:days` with at least 1 is required, because mailcow would otherwise answer the same sender every minute. Not with `:mime`, `:from` or `:seconds` |

**So these are refused, among others:** `redirect`, `notify`, `reject`, `ereject`, `discard`, `include`, `addheader`, `deleteheader`, `pipe`, `execute`.

**The extensions `variables` and `encoded-character` are refused, too.** With them, the server would replace parts of a text after the check, so a folder name could become another one.

**`:days 0` is refused,** because Dovecot would turn it into mailcow's shortest interval, 5 seconds.

**`:create` and the test `mailboxexists` are not allowed,** although `mailbox` may be declared.

**Regular expressions are limited** to 1,000 bytes each and 5,000 bytes for a script, counted as often as `{}` repeats them. Dovecot writes repetitions out: `(a{1,255}){1,255}` needs more than 300 MB and crashes the process, when a script is checked and again for every mail. Measured in the test mailcow on 2026-12-25.

**The parser is stricter than Dovecot.** Where the two could read a script differently, the parser refuses it. A test compares both with the same scripts.

- **Instead of `discard`:** `fileinto "Trash"`. The answer suggests it.
- **A script that already contains something forbidden,** for example a forwarding that the user set up, can be read but not changed, copied or activated. The user does that in webmail. Deactivating it by activating another script is possible, and the result says which one was active.
- Known targets are compared with the folders of the mailbox. An unknown one is refused, because mail would then land in the inbox unnoticed.

## 6. Together with SOGo and mailcow

- SOGo keeps its filters, forwarding and vacation message in one script with the name `sogo`, and writes it anew with every change there. **The add-on can read this script and activate it, but not overwrite, rename or delete it.** Names are compared without regard to case, as SOGo does.
- If another script is active, SOGo's filters, forwarding and vacation message do not work. SOGo still stores changes to them but leaves the other script active, unless the user explicitly switches back there. The result of `activate_sieve_script` says so.
- mailcow's own filters (before and after) run in any case, whichever script is active.

SOGo's behaviour was read in its source on 2026-12-25 (`SoObjects/SOGo/SOGoSieveManager.m`), not tried: the test mailcow runs without SOGo. The first use in production has to confirm it.

## 7. Log

Each call gives a `tool_call`, as with the other tools, with the name of the tool and the mailbox but without names or texts of scripts. New outcomes: `filter_refused`, `script_exists`, `sieve_not_allowed`. The sign-in gives a new reason if Sieve is missing. `docs/logs.md` explains how to list all changes to filters.

## 8. Ending access

Deleting the app password ends access, as before, but **filters stay.** The sign-in page, the README and `docs/troubleshooting.md` say so, and how to look at the active filter: mailcow's own page for users shows its text ("Show active user sieve filter").

## 9. Tests

- Unit tests: the parser with allowed, forbidden and broken scripts, with comments, literals, unusual spelling and nesting, and random input; ManageSieve with a scripted server; all combinations of ticks and passwords
- In the test mailcow: each tool; a mail that is really put into a folder by a filter; each forbidden command, compared with what Dovecot itself accepts
- End to end: sign-in with "Manage filters" in a browser, and a hostile mail that asks for a forwarding

## 10. Decided in the review

1. Automatic replies are allowed if the connection also has Send.
2. The gap for mailboxes with POP3 disabled (3.2) is accepted and documented.
