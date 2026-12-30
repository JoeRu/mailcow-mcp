# Security review of mailcow-mcp

- **Date:** 2026-12-24
- **Reviewed version:** 0.1 before release, commit `7800587`
- **State of the fixes:** 0.1.0, 2026-12-24. For F5: 0.4.0
- **Kind:** AI-assisted review of the code by a reviewer that did not write it. It is not an independent audit by a security company, and it does not prove that there are no other flaws.

The findings describe the code at the reviewed commit, and the places in the code are those of that commit. **What was done since** is in the table and at the end of each finding. It was added by the developers, not by the reviewer. The fixes were reviewed again, one change at a time, but the review as a whole was not repeated.

## Summary

The review found no way to read another person's mail, take over a sign-in, steal a token or send mail without the permission to do so. The weak points at the reviewed commit were availability and side effects:

- Anyone on the internet could make the add-on unusable with little effort (F1, F3), and could fill the server's disk (F1).
- A stranger's e-mail could use so much memory that the add-on is stopped (F2).
- An AI that is tricked by an e-mail could move mail into a folder that another person shares (F4).
- A break-in into the container reaches more of mailcow than the installation files said (F5).

Of the 13 findings, 8 are fixed. F10, F12 and F13 are documented but not solved. F5, the most important of the open ones, is mostly solved since 0.4.0 for installations with the gate, and open without it. F7 is reduced and can never be solved completely.

| ID | Severity | Finding | How confirmed | State in 0.1.0 |
|---|---|---|---|---|
| F1 | High | Unlimited client registrations fill the disk, and the hourly cleanup then runs out of memory | Memory use measured; the kill and the restart loop concluded by reading | Fixed |
| F2 | Medium | Large HTML messages use 200 MB and several seconds each | Measured | Fixed |
| F3 | Medium | About 45 cheap requests per second block the add-on for everyone | Run | Fixed |
| F4 | Medium | "Organise" can move mail into folders of other people | Check run with a stubbed mail server; Dovecot's part by reading | Fixed |
| F5 | Medium | The documented consequences of a break-in into the container are too small | Reading | Open, documented. **Since 0.4.0 mostly solved with the gate,** open without it |
| F6 | Low | One mailbox user can use up all threads for mail | Run | Fixed |
| F7 | Low | Hidden text in mail reaches the AI | Run | Reduced |
| F8 | Low | The sign-in page gives no warning for unknown applications with a metadata document | Reading | Fixed |
| F9 | Low | A stolen refresh token can stay unnoticed if the owner uses it within 30 seconds | Run | Fixed, small rest accepted |
| F10 | Low | Updates install whatever the tag `latest` names, without a signature check | Reading | Documented |
| F11 | Info | No limit for processes in the container | Reading | Fixed |
| F12 | Info | Behind a private address, the client address can be forged | Reading, and an earlier test | Documented |
| F13 | Info | The sign-in page is one more place to try mailbox passwords | Reading | Documented |

Severity: *High* means that somebody without an account can cause lasting harm; *Medium* means real harm with conditions or limits; *Low* means small harm or an unlikely case; *Info* is worth knowing.

## Threat model

What is worth protecting: the mail, the app passwords, the right to send mail, and the operation of mailcow itself.

| Attacker | What they can do |
|---|---|
| Web attacker without an account | Send any request to the public paths, and lure a user to a page |
| Malicious OAuth client | Register itself, or publish a metadata document |
| Malicious mail sender | Send any message to a user whose AI reads it |
| Another mailbox user | Has an account on the same mailcow and can share folders |
| Compromised container | Runs code inside the add-on |
| Thief of a backup | Has the database, with or without the secret file |

## What was checked and how

All source files, the files in `deploy/`, the Dockerfile and the CI workflow were read. Suspicions were tested with small local scripts that call the real code, without a network and without a mail server. No attack was run against a mail system.

These defences held:

- **Sign-in and OAuth** (run through the real application): wrong redirect URIs, response types, PKCE methods and resources are refused without a redirect. Another browser can neither open nor finish a sign-in. Wrong CSRF tokens, foreign origins, a foreign `Host` and permissions above the maximum are refused. Codes and tokens are bound to client and kind, and a code needs its PKCE verifier. Reuse of a refresh token ends the connection, apart from F9. Client names are escaped and lose direction controls.
- **Redirect URIs** (run): user information, look-alike loopback hosts, other schemes, fragments, line breaks and quotation marks are refused.
- **Fetching client documents** (address filter run, the rest read): private, link-local, loopback, mapped, NAT64, 6to4 and Teredo addresses are refused. The connection goes to the address that was checked, so DNS rebinding does not help. There are no redirects, and size and time are limited.
- **Outgoing mail** (about 6,000 random messages with hostile names, subjects, IDs, file names and types; about 2,000 were built, the others refused): no additional header, no hidden recipient, no early end of the message.
- **Parsers** (run with input made to be slow): address, header, transfer-encoding and MIME parsing stay fast. HTML is the exception, see F2.
- **IMAP** (read): search terms are sent as literals, folder names cannot contain line breaks, and message IDs cannot lead to another mailbox. Sessions are kept separately for each connection.
- **Sending** (read): there is no path without authentication. The sender in the envelope is always the visible one.
- **Encryption and storage** (read): see "Stolen backup".
- **Logs** (read): fields are on a fixed list, and passwords, tokens, subjects and search terms do not appear. Mailbox and IP addresses do, and are personal data.
- **Image and CI** (read): base image, build tool and actions are pinned by digest or commit, Python packages by hash. The container runs without root, without capabilities and with a read-only file system. Pull requests get a read-only token.

**Stolen backup.** The database contains mailbox addresses, client names, permissions and times in readable form. App passwords are encrypted. Opening one needs the database, the secret file *and* a valid token of that connection, which only the AI application has. The database alone, or together with the secret file, does not reveal a password.

## Findings

### F1 (High): unlimited registrations fill the disk and exhaust the memory

**Attack.** Anyone can register clients at `/mcp/register`. Each registration can store about 16 KB for 24 hours, and there is no limit on their number or total size. This has two effects:

1. *Memory.* The cleanup runs at every start and every hour. It rewrites the database with `VACUUM` and keeps the copy in memory. When the database approaches the container's 512 MB (the limit at that time), the kernel stops the container. It starts again, runs the cleanup and is stopped again, until the registrations are 24 hours old. About 30,000 requests are enough, or roughly 500 MB of upload.
2. *Disk.* The database is on the same disk as the rest of Docker, usually including the mail. If the disk is full, mailcow stops accepting mail. That breaks the promise that the add-on does not affect mailcow.

A successful registration writes no event to the add-on's log. The supplied CrowdSec scenario counts only wrong passwords, so nothing that is shipped reacts.

**Evidence.** `src/mailcow_mcp/store.py:134` (`temp_store = MEMORY`), `:219` (`VACUUM`), `:230` (no limit; cached documents have one); `src/mailcow_mcp/app.py:88`; `src/mailcow_mcp/oauth/routes.py:164`. Measured with the real store:

| Registrations | Database | Memory of the process after cleanup |
|---|---|---|
| 12,000 | 195 MB | 232 MB |
| 27,000 | 443 MB | 491 MB |

The running server needs more memory than this test process. The kill by the kernel was not reproduced. More memory for the container only raises the number of requests.

**Fix.** Limit the number of unused registrations and of open sign-ins, and their total size; refuse new ones above that. Store less for each, for example 2 KB. Do not keep the copy for `VACUUM` in memory, or skip it above a certain size. Log each registration with the client's address. Until then, `MCP_ALLOW_DCR=false` closes this path for installations whose clients do not need it.

**Done:** fixed in `854f80f`. At most 1,000 unused registrations and 1,000 open sign-ins are kept, each of a few kilobytes; then the oldest gives way. `VACUUM` uses a file next to the database. Each registration is logged, and since `46c10a4` a flood shows as `storage_limit_reached`. Tested with 4,000 registrations through nginx: 0.4 MB on disk, highest memory use 85 MiB. **What remains:** a flood can push out registrations and sign-ins of others that are not finished yet, and it fills the log. That is left to CrowdSec, netfilter or a firewall.

### F2 (Medium): large HTML messages use a lot of memory and time

**Attack.** Somebody sends messages with 2 MB of HTML such as `<p>x<p>x...`. When an AI reads one, converting it takes about 200 MB and several seconds of computing time. One connection can read three messages at the same time, which AI applications do. That exceeds the container's memory, and the kernel stops the add-on for all users, possibly while somebody else's message is being sent. Reading a further page of the text converts the whole message again.

**Evidence.** `src/mailcow_mcp/mail/imap.py:61` (2 MB limit), `src/mailcow_mcp/mail/parse.py:940`. Measured on a busy host: one message 231 MB and 8.9 s; three at once 638 MB and 44 s. The limits for attachments and large messages do not cover message texts.

**Fix.** Limit the number of HTML elements, not only the bytes, and mark the rest as cut off. Allow only one or two large conversions at a time, or count them towards a memory limit for the whole process.

**Done:** fixed in `2535c46`, with gaps closed in `e6daa1d` and `0cbf8ad`. HTML with more than 100,000 tags is cut, and marked as cut. All requests share one budget of 304 MiB: who needs more waits up to 30 seconds and is then told to try again. The limit of the container is now 768 MB (`b9d2f8c`). Three such messages at once used 193 MiB instead of 706; the highest value under all loads tried was 400 MiB.

### F3 (Medium): a few slow requests block the add-on

**Attack.** A client ID can be the address of a document that the add-on fetches, and the attacker chooses the server. If that server does not answer, the request waits 5 seconds. It occupies one of the 256 places that all users share. About 45 to 50 such requests per second keep all places occupied, and everybody else gets "server busy".

**Evidence.** `src/mailcow_mcp/endpoint.py:30` and `:71`, `src/mailcow_mcp/oauth/cimd.py:39` and `:264`. With 256 such requests, a request to `/mcp` by another user got status 503. It worked again after about 6 seconds.

**Fix.** Refuse new fetches at once when all 16 places for fetching are taken and a short queue is full. Keep a share of the 256 places for `/mcp` and `/mcp/token`.

**Done:** fixed in `6a5ce36` and `1b34ead`. 16 documents are fetched at a time and 48 wait, at most 2 and 8 for one host. More are refused at once. `/mcp` and `/mcp/token` have places of their own.

### F4 (Medium): mail can be moved into other people's folders

**Attack.** In mailcow, a mailbox user can share a folder with another user of the same server. It then appears in that user's folder list as `Shared/<owner>/...`. The attacker shares a folder in which the victim may store messages, and sends the victim an e-mail with instructions for the AI. If the AI follows them, it moves messages into the attacker's folder: the attacker has them, and the victim's mailbox does not. This needs only "Organise", which is ticked by default. The sign-in page mentions moving to other folders, but not that another person may own them.

**Evidence.** `src/mailcow_mcp/mail/imap.py:1171` checks that the target exists and is not a trash folder, but not whose it is. Run with a stubbed folder list, a target under `Shared/` was accepted. That Dovecot offers such folders was read in mailcow's configuration, not tried with two accounts.

A related, unlikely case: if the user has no folder with the exact name `Sent`, `Drafts` or `Trash`, the first folder marked for that purpose is used, which could be a shared one (`imap.py:699`).

**Fix.** Ask the server for its namespaces and refuse targets outside the user's own, at least by default. Ignore shared folders when choosing Sent, Drafts and Trash.

**Done:** fixed in `2aa167b`. Messages, drafts and copies go only to folders of the user's own namespace. If the owner is not known, nothing is moved. Sent, Drafts and Trash are never a shared folder. Tried with two real accounts. Shared folders can still be read. **What remains:** a server that shows shared folders without announcing a namespace for them would not be recognised. mailcow does announce it. **Added in 0.4.0:** until then, messages could be moved out of shared folders, also into the trash, if the user may delete there. They were then gone for everybody who uses the folder. This is now refused in the same way.

### F5 (Medium): a break-in into the container reaches more than documented

**Attack.** This needs a flaw in the add-on or one of its libraries first. The settings of the container protect the host well, but not mailcow, because the container is in mailcow's internal network. From there, the attacker can:

- capture app passwords while they are used;
- report false client addresses and get them banned (documented);
- send mail as any address, because Postfix trusts this network without a password;
- use mailcow's `dockerapi`, which asks for no password. It can stop containers, and list and delete queued mail. Its cleanup command moves the directory of any mailbox to the garbage folder;
- reach PHP-FPM directly. This protocol has no password either, and usually allows running PHP code with mailcow's database access;
- connect to the internet and to other systems that the host can reach.

**Evidence.** `deploy/data/conf/dovecot/extra.conf` names only false addresses and logins without TLS as risks; `deploy/docker-compose.override.yml` puts the container into `mailcow-network`. In mailcow's source: `data/Dockerfiles/dockerapi/main.py`, `data/Dockerfiles/dockerapi/modules/DockerApi.py`, `data/conf/phpfpm/php-fpm.d/pools.conf`. None of this was tried. It applies to every container in this network, not only to this one.

**Fix.** Say in the README and in `extra.conf` that a compromised add-on must be treated like a compromised mailcow. As a later improvement, use a separate network that contains only nginx, Dovecot and Postfix. Postfix must not trust that network.

**Done in 0.1.0:** not solved, only documented (`324a36a`): in the Compose file, in `extra.conf` and in the README. The log has more events (`54285ef`), and [logs.md](logs.md) shows how to compare it with Dovecot's and Postfix's logs. An unexpected line there is an alarm, but finding none does not prove that all is well: the container can report a false address to Dovecot, and probably to some ports of Postfix.

**Done in 0.4.0:** mostly solved with [the gate](../README.md#architecture), a second container that is the add-on's only way out ([design](superpowers/specs/2026-12-26-gate-design.md)). In the test mailcow, nothing but the ports of the gate could be reached from the add-on's container: no other service of mailcow and not the host. Postfix refused mail without a password. **Without the gate, the finding is still open:** installations from before 0.4.0 that have not [switched](../README.md#switching-to-the-gate), and those with Docker older than 28.

**What remains with the gate:** the add-on does not reach mailcow's internal services, but the attacker still gets the app passwords that are used meanwhile, and:

- **The add-on's pages are on mailcow's own web address.** The attacker could show a page that acts with the mailcow session of whoever opens it, or asks for the main password. If that is an admin, all of mailcow is open. So the README advises not to open these pages in a browser that is signed in to mailcow as admin.
- **The attacker can guess passwords and give any client address.** A ban then hits others.
- **Through the port for the internet, the add-on reaches the server's own public web address.** mailcow's nginx may believe a client address that is sent there. This was read in mailcow's template, not tried.
- **Data can leave over HTTPS.** The gate logs only hosts that were really connected. Names that do not resolve or are not public are only counted, and data can leave inside such names. The attacker cannot change that log, but can fill it with invented hosts until old lines are gone.

The gate was reviewed by an AI, one change at a time, not as part of this review.

### F6 (Low): one mailbox user can use up the threads for mail

**Attack.** The limit of 10 calls at a time applies to each connection, not to each mailbox. A user who signs in four times and starts slow searches occupies all 32 threads. The calls of all others wait.

**Evidence.** `src/mailcow_mcp/tools/access.py:36` and `:273`. In a run with four connections, all 32 threads were taken, 21 of them only waiting for a session. Another mailbox got no answer within 4 seconds.

**Fix.** Count calls by mailbox. Wait for a session before taking a thread.

**Done:** fixed in `2535c46`. Calls are counted by mailbox, at most ten at a time and two that need much memory. A call waits for its session without a thread.

### F7 (Low): hidden text reaches the AI

**Attack.** A sender hides instructions that the user does not see in a mail program but the AI reads. The add-on removes simple cases such as `display:none`. These are kept: white or transparent text, 1-pixel text, text outside the visible area, boxes of height 0, and everything hidden by a rule in `<style>`. In plain text and subjects, variation selectors, zero-width joiners and some fillers are kept; whole sentences can be encoded in them.

**Evidence.** `src/mailcow_mcp/mail/parse.py:89` and `:911`. Of 19 ways to hide HTML text that were tried, 13 got through.

**Fix.** Remove variation selectors from the supplementary range (U+E0100 to U+E01EF) and long runs of invisible characters. Cover the most common further styles and simple class rules. This can never be complete. The main protection is the labelling of untrusted text, and a user who checks what the AI does.

**Done:** reduced in `87fe1f6` and `5704a88`. Text in the colour of its background, tiny text, text outside the visible area, empty boxes and simple style rules are recognised. Variation selectors of the supplementary range and runs of three or more invisible characters are removed. As the review says, this can never be complete.

### F8 (Low): no warning for unknown applications with a metadata document

**Attack.** The sign-in page warns "It is not known who runs this application" only about clients that registered themselves. An attacker who publishes a small file on any domain, for example one that resembles a known provider, avoids the warning. The page then shows "Published by" and the attacker's domain, and any name the attacker chose, marked as not verified.

**Evidence.** `src/mailcow_mcp/signin/templates.py:438`.

**Fix.** Show a warning for these clients, too, such as "Continue only if you know this address and have just started this connection yourself". Point out when publisher and target are on different domains.

**Done:** fixed in `8c4efba`. The page warns about these clients, too, and points out when the access goes to another host than the publisher's.

### F9 (Low): 30 seconds in which a stolen refresh token is not noticed

**Attack.** If a used refresh token is used again, the connection ends, because one of the two users must be a thief. During the first 30 seconds, the repetition is only refused. If the owner's application uses its token within 30 seconds after the thief, it gets an error and gives up. The thief keeps the access, and nothing ends it.

**Evidence.** `src/mailcow_mcp/oauth/provider.py:48` and `:362`. In the run, the owner was refused after 20 seconds, and the thief could go on. The thief must have the token already and be lucky with the time.

**Fix.** Within the 30 seconds, tolerate a repetition only while none of the new tokens has been used. Otherwise end the connection.

**Done:** fixed in `1f0f106` and `6e7bde8`. A repetition ends the connection if the new tokens have been used already. **Accepted rest:** within 10 seconds after the first use, a repetition is only refused, because two windows of one application may refresh at the same moment. Each such case is logged as `refresh_repeated` with the connection.

### F10 (Low): updates trust the registry completely

**Attack.** The Compose file uses the tag `latest`, and the optional hook installs the newest image after each mailcow update. Whoever takes over the project's GitHub account or registry gets code into every such installation, with the reach described in F5. A pushed version tag is enough for a release; nobody has to approve it. The images carry information about their origin, but nothing checks it.

**Evidence.** `deploy/docker-compose.override.yml`, `deploy/post_update_hook.sh.example`, `.github/workflows/ci.yml` (job `publish`).

**Fix.** Recommend a fixed version, or a digest, for careful admins. Protect version tags and require an approval for releases in GitHub. Sign images and describe how to check the signature.

**Done:** documented. The README explains how to name a version or a digest instead of `latest`, and the release page names the digest. **Open:** images are not signed, and the protection of version tags and an approval for releases are settings on GitHub that this review did not check.

### F11 (Info): no limit for processes

The Compose file limits memory, but neither processes nor processor time. A compromised container could disturb the host with very many processes. **Fix:** add `pids_limit` (the add-on needs well below 512) and consider `cpus`.

**Done:** fixed in `324a36a`: `pids_limit: 512`. There is no limit for processor time, on purpose.

### F12 (Info): forged client addresses behind private addresses

mailcow's nginx believes `X-Forwarded-For` from private addresses. If Docker replaces the address of real clients by its own gateway address, which can happen with IPv6, an attacker can choose the address that is banned for wrong passwords. This comes from mailcow and affects its own pages as well. **Fix:** describe in the README how to check that nginx logs real client addresses.

**Done:** documented. Step 7 of the installation in the README checks which addresses nginx logs.

### F13 (Info): one more place to try passwords

The sign-in page accepts mailbox passwords from the internet even if the admin has closed the IMAP port to it. It also tells whoever enters a correct main password that it is one (`src/mailcow_mcp/signin/method.py`). Bans work as for IMAP only if the line in `extra.conf` is active. **Fix:** mention it in the README.

**Done:** documented in the security notes of the README. The page still tells the owner of a correct main password that it is one, because users need that hint.

## Accepted risks

| Decision | Opinion of this review |
|---|---|
| No limits of its own for sign-ins, registrations and requests | Reasonable for passwords, because netfilter sees them. **Not reasonable for stored data and shared places**, see F1 and F3 (both have limits now). A limit on what is stored is not a rate limit, and no outside tool can replace it |
| Only app passwords, checked with ManageSieve | Good. The check is a help for users, not a barrier for attackers |
| A main password is accepted if the mailbox has Sieve disabled (since 0.3.0 also with "Manage filters" if POP3 is disabled). Since 0.6.0, without "Manage filters" only if Sieve and POP3 are both disabled | Acceptable if documented: the password is stored in the same way, but gives more access if it is captured |
| A deleted app password works for up to about 10 minutes | Acceptable if documented. For an emergency, stop the container |
| The AI may send mail if the user allows it | The biggest remaining risk. A hostile message can make an AI forward mail to strangers, and 20 messages per hour to 20 recipients each are enough for much harm. Admins who do not need it should set `MCP_MAX_PERMISSION=organise` |
| Mail content goes to the AI provider | Inherent. Users must know it |
| With `HTTP_REDIRECT=n`, the paths also answer without TLS | Acceptable only behind a proxy that adds TLS, as the nginx file says |

## Not checked

This list is from the review. Since then, F4 was tried with two real accounts, and the add-on ran in a test mailcow with real nginx, Dovecot and Postfix, also under load. The other points are still open.

**Mail filters came with 0.3.0 and were not part of this review.** Their [design](superpowers/specs/2026-12-25-sieve-filters-design.md) says what is refused and why. Each change was reviewed by an AI on its own, and the rules were compared with Dovecot's own compiler. 0.3.0 had no limit for what a filter compares with headers, so a filter could overload Dovecot. 0.4.0 has one. The limit reduces the load, but cannot exclude it.

- The installed add-on in a running mailcow: it was not running during the review. nginx, Dovecot and CrowdSec rules were read, not attacked.
- F4 with two real accounts, F5 in practice, and the kill by the kernel in F1.
- Request smuggling through nginx: judged from the configuration only.
- Load tests, and long operation under attack.
- Known vulnerabilities of the libraries: there was no network. CI scans the image for them.
- The source code of the libraries, among them the MCP SDK, the HTML parser and the IMAP client.
- GitHub settings such as tag protection and access rights.
- Accounts with two-factor authentication, external identity providers, and IPv6.
- How well certain AI models resist instructions in mail.

## Since the review: contacts (0.5.0)

**Not part of this review.** The [design](superpowers/specs/2026-12-26-contacts-design.md) says what is allowed and why. Each change was reviewed by an AI on its own. The tests use stand-ins for SOGo. The finished add-on has not yet run against a real SOGo.

Contacts are off unless the admin allows them, the user ticks them and the app password allows DAV. What they change for an attacker:

- **A new way to nginx.** The gate passes one more port from the add-on to mailcow's nginx, only if contacts are allowed. It never leads to SOGo's own port, which believes a header that names the user (read). For whoever takes over the add-on, this opens mailcow's website, which is public anyway. nginx believes a client address that is sent there, because the gate's address is private (read). So others can be banned this way, too, as already with Dovecot.
- **The stored app password allows DAV.** DAV also opens the calendar, and it can write. The add-on only reads. Whoever takes over the add-on can change contacts and appointments with the passwords that are used meanwhile.
- **A hostile mail can make the AI read out contacts bit by bit.** The permission makes that slower but does not prevent it.
- **Other people's data.** The address list of the domain contains all active mailboxes, and what is found goes to the provider of the AI.
- **nginx's log** now has requests of the add-on with the mailbox and the name of a card, see [logs.md](logs.md#compare-with-mailcows-own-logs).

