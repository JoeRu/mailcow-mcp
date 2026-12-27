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
| `require` | Only `fileinto`, `copy`, `mailbox`, `imap4flags`, `envelope`, `body`, `date`, `relational`, `subaddress`, `duplicate`, `regex`, `vacation`, `comparator-i;ascii-numeric` |
| `if`, `elsif`, `else`, `stop`, `keep` | |
| Tests | `address`, `allof`, `anyof`, `body`, `currentdate`, `date`, `duplicate`, `envelope`, `exists`, `false`, `hasflag`, `header`, `not`, `size`, `true` |
| `fileinto` | Only into the user's own folders. The folder must exist. Not with `:create` |
| `setflag`, `addflag`, `removeflag`, `:flags` | Not `\Deleted` |
| `vacation` | Only if the connection also has Send. `:days` with at least 1 is required, because mailcow would otherwise answer the same sender every minute. Not with `:mime`, `:from` or `:seconds` |

**So these are refused, among others:** `redirect`, `notify`, `reject`, `ereject`, `discard`, `include`, `addheader`, `deleteheader`, `pipe`, `execute`.

**The extensions `variables` and `encoded-character` are refused, too.** With them, the server would replace parts of a text after the check, so a folder name could become another one.

**`:days 0` is refused,** because Dovecot would turn it into mailcow's shortest interval, 5 seconds.

**`:create` and the test `mailboxexists` are not allowed,** although `mailbox` may be declared.

**Regular expressions (`regex`, `:regex`) are allowed with a syntax and limits of our own.** Dovecot's library writes out repetitions and stores every step from one position to the next, when a script is checked and again for every mail. Some expressions of 30 bytes, for example `(a{1,255}){1,255}`, need more than 300 MB and crash the process. An AI application that was misled by a mail could write one. So a parser reads the expression and allows only this:

- letters and other characters, `.`, groups with `|`, at most 10 in each other, and a backslash before a punctuation character
- `^` only at the beginning and `$` only at the end of an alternative, and neither in a group that is repeated or optional, nor next to an empty alternative such as in `(^|)`. A group with `^` may not follow something that cannot be empty, and a group with `$` may not stand before it, as in `($|€)[0-9]`
- `*`, `+`, `?`, `{n}`, `{n,}` and `{n,m}` up to 255, but no repetition of a repetition such as `a+?`
- brackets with single characters, ASCII ranges and POSIX classes such as `[[:alpha:]]`, also with `[^...]`

Not allowed are references such as `\1`, `\d`, `\w`, `\s` and `\b`, `(?...)`, `[=a=]`, `[.a.]` and ranges with a letter that is not ASCII. The answer says what to write instead.

**`^` and `$` are limited because Dovecot would not find what the expression says.** `$[0-9]+` never matches `$100`: it needs `\$`. The library also asks for the beginning in `(^)?a`, although the part can be left out. This was found by comparing sieve-test with Python's `re` on 2026-12-25. With the rule, 6,600 random expressions, each with a random subject, gave the same result in both. That comparison was made once, by hand; it is not one of the tests. The place of groups was limited afterwards: that only refuses more. A unit test tries all short expressions, and in each accepted one, every `^` and `$` can be part of a match.

**`^` and `$` mean the whole text, not a line.** Tested with `body :text` and the lines `Hello` and `Invoice`: `^Hello` is found, `^Invoice`, `Hello$` and even `Invoice$` are not, because the text ends with a line end. `(^|[[:space:]])Invoice` and `Invoice[[:space:]]*$` are found, and `.` also matches a line end.

**Dovecot reads bytes, not characters.** Tested on 2026-12-25: `^..$` finds `ä`, `gr[uü]n` does not find `grün`, and `^[^ä]+$` does not find `aö`. So a letter that is not ASCII may stand anywhere outside brackets, but may be repeated only in a group: `(ü)?`. In brackets it needs `*` or `+` after them: `[A-Za-zäöüß]+`. Such brackets also find other letters that share a byte, for example `é`. Capital and small letters are the same only in ASCII, so `(ä|Ä)` needs both.

**The cost of an expression** is the number of positions and of steps between them, after all repetitions are written out. An ASCII letter has two positions because the case is ignored, and brackets have one for each range. A step to `.` counts 3 and one to a class such as `[:alpha:]` counts 30, because they take that much longer.

| Limit | Cost |
|---|---|
| one expression | 5,000 |
| all of a script, each counted once for every header it is looked for in | 10,000 |
| all in `body` tests | 1,000, less what other terms use up: 2 count as one of the 500 bytes below |

For comparison: `^\[?(invoice|rechnung)[ #:-]*[0-9]{4,10}` costs 397, `^[a-z0-9._%+-]+@example\.org$` 206, a UUID 1,217 and an IBAN 2,099. Measured on 2026-12-25 with `sievec` and `sieve-test`:

| Expression | Cost | Result |
|---|---|---|
| none (the program alone) | | 9 MB, 0.03 s |
| `a?` 1,000 times | 2,000,001 | 191 MB, 5 s |
| `a?` 250 times | 125,001 | 21 MB, 0.08 s; header of 9,000 characters: 3.4 s |
| 1,800 scripts with 2,700 random expressions near the limits | 3,000 to 10,000 | at most 12 MB and 0.15 s |
| the worst found within the limits, header of 9,000 characters | up to 10,000 | about 1 s, on a busy host |
| `.{0,50}~` twice, header of 9,000 characters | 7,554 | 0.05 s |
| `.{0,20}x`, `body` | 633 | 0.3 s for each MB |
| `1`, 250 times in a list, `body` | 500 | 4.6 s for each MB |
| the worst found within the limits, `body` | 1,000 | 9.5 s for each MB |

**Searches in the text of mails are limited:** everything that all `body` tests of a script look for may have 500 bytes together, and each term counts one more. A regular expression counts half its cost instead. Measured with `sieve-test` on 2026-12-25:

| Search | Time |
|---|---|
| `:matches` with 1, 10 or 100 `*`, header of 9,000 characters or body of 1 MB | 0.03 to 0.15 s |
| ordinary text of 1 MB, 100, 1,000 or 2,400 words | 1.3 s, 13 s, 32 s |
| 1 MB of one letter, one term of 100, 1,000 or 10,000 of it | 0.7 s, 7 s, more than 60 s |
| 1 MB of one letter, `*a?a?...b*` with 1,000 characters | 18 s |
| the worst found within the limit: ordinary words, one long term, `*a?a?...b*` | 5 s, 3 s, 10.5 s for each MB |
| header of 9,000 characters, nearly 64 KB of terms, or 2,400 terms | 3.7 s, 0.4 s |

So the number of `*` does not matter, and one header with many terms is cheap.

**Comparing with headers and flags is limited since 0.4.0.** 0.3.0 had no limit here, and a filter could overload Dovecot. Update to 0.4.0. Each term of `header`, `address`, `envelope` and `hasflag` counts, once for each header that the test names:

| Term | Units |
|---|---|
| `:is`, `:value`, `:count`, `:regex`, `:matches` without `*` | 1 |
| `:contains` | 2 + the largest number of beginnings of the term that end at the same place: 1 for `b`, 2 for `invoice`, 4 for `aaaa` |
| `:matches` with `*` | 1, and for each part after a `*` that is not empty: 1 + the same number, or 6 × (bytes + 1) if it contains `?`. The part after the last `*` counts only if it contains `?` |
| any of them with a character that is not ASCII | three times as much |

The limits:

| What | At most |
|---|---|
| Units of a script | 12,000 |
| Terms in one `header`, `address` or `envelope`, once for each header that it names | 3,000 |
| Headers in one test, repeated ones included | 100 |
| Headers in a script, repeated ones included | 600 |
| Different headers in a script | 50 |
| Flags in one command or test, repeated ones included | 100 |
| Different flags in a script | 100 |
| Characters of a flag | 100 |

- Headers are counted in `header`, `address`, `exists`, `date` and `duplicate`; the limit for one test is also for `envelope`. Capital letters make no difference for headers and flags. The text after unescaping counts. The weights and limits are measured.
- **Everyday filters are far below:** about 1,000 addresses in three headers fit with `:contains`, and more with `:is` in several tests.
- `:regex` and `body` keep their own limits in addition.
- **A term of `:matches` that ends with a single backslash is refused,** in every test. It means nothing, because `\` stands before the character that is meant literally. `\\` at the end is allowed.
- **A script stored before that breaks one of these rules** can be read, renamed, deleted, and replaced by one that keeps them, but not activated.

**The parser is stricter than Dovecot.** Where the two could read a script differently, the parser refuses it. A test compares both with the same scripts.

- **Instead of `discard`:** `fileinto "Trash"`. The answer suggests it.
- **A script that already contains something forbidden,** for example a forwarding that the user set up, can be read but not changed, copied or activated. The user does that in webmail. Deactivating it by activating another script is possible, and the result says which one was active.
- Known targets are compared with the folders of the mailbox. An unknown one is refused, because mail would then land in the inbox unnoticed.

## 6. Together with SOGo and mailcow

- SOGo keeps its filters, forwarding and vacation message in one script with the name `sogo`, and writes it anew with every change there. **The add-on can read this script and activate it, but not overwrite, rename or delete it.** Names are compared without regard to case, as SOGo does.
- If another script is active, SOGo's filters, forwarding and vacation message do not work. SOGo still stores changes to them but leaves the other script active, unless the user explicitly switches back there. The result of `activate_sieve_script` says so.
- mailcow's own filters that come before the user's always run. **Those that come after run only if the mail is still kept.** Tested on 2026-12-25 with `X-Spam-Flag: YES`, which `global_sieve_after` sorts into Junk:

| Filter of the user | The mail is in |
|---|---|
| none, `stop`, `keep`, or a `fileinto` that does not match | Junk |
| `fileinto` that matches | only the user's folder |
| `fileinto :copy` that matches | the user's folder and Junk |
| `fileinto` only if `not header :contains "X-Spam-Flag" "YES"` | Junk |

  So the description of `put_sieve_script` asks for this condition. It is not enforced, because a user can want spam to be sorted, too.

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
