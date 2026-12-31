# mailcow-mcp: design

- **Date:** 2026-12-23
- **Status:** approved 2026-12-23; amended since then where building and testing showed something else
- **First release:** 0.1.0, an early version that is not production ready
- **Licence:** MIT

## 1. Purpose

A community add-on for [mailcow: dockerized](https://github.com/mailcow/mailcow-dockerized) that lets mailbox owners connect their own AI client to their mailbox over the Model Context Protocol (MCP). It attaches the way [Mailcow-Crowdsec](https://github.com/JoeRu/Mailcow-Crowdsec) does: extra files only, no changes to files mailcow tracks.

**Success criteria**

1. An admin installs it by copying files, running `docker compose up -d` and reloading nginx and Dovecot once. No DNS record, certificate, mailcow API key or OAuth client is needed.
2. A user adds `https://<MAILCOW_HOSTNAME>/mcp` to an MCP client, signs in with mailbox address and app password, and can read and organise mail.
3. Sending is impossible unless the user ticked it.
4. Deleting the app password in mailcow ends access, within about 10 minutes (4.6).
5. Stopping or removing the add-on does not affect mailcow.

**Not in the first version** (plans: `docs/roadmap.md`)**:** mailcow login, calendar, contacts, scheduled sending, Sieve rules (added in 0.3, see [their design](2026-12-25-sieve-filters-design.md)), several mailboxes per connection, admin functions, permanent delete, attaching new files to outgoing mail.

## 2. Facts the design rests on

Read from mailcow source (December 2026) and the MCP specification 2026-07-28. Items marked **(verify)** were tested on a disposable mailcow on 2026-12-23; see `docs/spike-results.md`. Corrections from those tests are included below.

| Fact | Consequence |
|---|---|
| mailcow's OAuth server has only a `profile` scope; Dovecot offers only PLAIN and LOGIN | An app password is required for mail access |
| App passwords have separate IMAP, SMTP, DAV, EAS, POP3 and Sieve switches | We can require narrow app passwords |
| Main passwords work over IMAP for accounts without 2FA and are denied for accounts with 2FA | We need our own check to enforce app passwords |
| A correct app password lacking a protocol is "denied", not "failed" | The ManageSieve check (4.3) does not count as an attack **(verify)** |
| Dovecot caches successful logins for 300 s, and longer while mailcow's login backend is down | Revocation takes up to 5 minutes, longer during a backend outage |
| Open IMAP sessions survived deletion of the app password for as long as tested (268 s) | IMAP connections need a maximum age |
| Postfix checks the envelope sender but not the `From:` header | We must keep both identical |
| mailcow's netfilter never bans private addresses | It protects our sign-in page only if Dovecot learns the client's address (3.5) |
| Dovecot delays logins per client address after failures; after six wrong passwords another user's correct login took 15 s | All our logins share one address, so one attacker could slow down everyone (3.5) |
| Postfix trusts its Docker subnet (`mynetworks_style = subnet`) | Unauthenticated submission would bypass sender checks, so it must be impossible in our code |
| nginx includes `conf.d/site.*.custom` in its HTTPS sites; the pattern is git-ignored | Supported hook for our routes **(verify)** |
| `.env` is a symlink to `mailcow.conf` | `MAILCOW_HOSTNAME` is available to the compose override |
| Copying mail into or out of Junk trains Rspamd | `move_messages` must say so in its description |
| MCP 2026-07-28 is stateless, prefers Client ID Metadata Documents (CIMD) and deprecates Dynamic Client Registration (DCR) | CIMD first, DCR as fallback, no server sessions |
| Python MCP SDK 2.x still ships OAuth server handlers; TypeScript v2 has frozen its own | Python |
| The Python SDK (checked: 2.4.1) has no CIMD support and serves authorization-server metadata only at the domain root | We implement CIMD and the `/mcp` metadata routes |

## 3. Deployment

### 3.1 Shipped files

| Path in the mailcow root | Purpose |
|---|---|
| `docker-compose.override.yml` | Service definition, to copy, or to merge into an existing file |
| `data/conf/nginx/site.mailcow-mcp.custom` | nginx routes |
| `data/conf/nginx/mailcow-mcp.conf` | Inner nginx server for the sign-in pages (3.3) |
| `data/conf/dovecot/extra.conf` | One line to add (3.5); mailcow ignores this file in git |
| `post_update_hook.sh` | Optional: pulls and restarts the service after `update.sh`; to copy or merge |
| `crowdsec/...` | Optional parser, scenario and acquisition snippet |
| `crowdsec/parsers/s02-enrich/mailcow-mcp-ai-providers.yaml` | Optional: keeps CrowdSec from banning AI providers for normal refusals |

### 3.2 Container

- Image `ghcr.io/joeru/mailcow-mcp`, for amd64 and arm64, tagged by version and `latest`.
- Joins `mailcow-network` with alias `mailcow-mcp`; fixed address `${IPV4_NETWORK}.211`, changeable through `MCP_IPV4_ADDRESS`; no published ports.
- Memory limit 768 MB. The process divides about 300 MB of it itself (the rest is for the process and a reserve): a request reserves what it may need, from the sizes the server announces, before it fetches anything, and gives it back when its answer was read or its client is gone. Who gets no memory within 30 seconds receives "try again"; nothing was done or sent then. A part is kept for small requests, so that a large forward and small requests do not block each other. At most ten calls per mailbox run at a time, and two of them may be memory-heavy; a call lasts until its answer is sent. A folder whose sorted list is larger than 8 MB, about a million messages, is refused with an error that says so. A client that needs more than 2 minutes to read an answer is disconnected.
- At most 512 processes and threads; it needs about 200 at most. No limit for processor time.
- A container that somebody took over must be treated like a mailcow that was taken over: on `mailcow-network`, dockerapi, PHP-FPM and Postfix ask for no password. A network of its own is a later improvement.
- Runs as non-root with a read-only root filesystem, `cap_drop: ALL`, `no-new-privileges` and a tmpfs `/tmp`. The temporary file of a database cleanup is in the data volume instead, because a tmpfs is memory.
- Two volumes: `mailcow-mcp-data` (SQLite) and `mailcow-mcp-secret` (server secret, generated on first start with mode 0600). They are separate so a database backup does not contain the secret.
- Gets no Docker socket, mailcow database, Redis or API credentials.
- `GET /healthz` serves the container health check and is not routed by nginx.

### 3.3 Routes

nginx forwards only these paths, without rewriting them:

- `/mcp`
- `/mcp/authorize`, `/mcp/signin`, `/mcp/token`, `/mcp/register`, `/mcp/revoke`
- `/.well-known/oauth-protected-resource/mcp`
- `/.well-known/oauth-authorization-server/mcp`

The upstream is a variable resolved through Docker DNS (`127.0.0.11`), so nginx starts and reloads when the container is absent **(verify)**. In that case these paths return 503, with `Retry-After`, which the snippet must set itself; mailcow's default would be a 502 page. As soon as there was a connection to the add-on, every missing or broken answer becomes 504 without `Retry-After`, because the request may have been carried out.

`/mcp/authorize` and `/mcp/signin` go through an inner nginx server on a loopback port, which logs them without the query. Similar addresses, such as `/mcp/signin/`, go there too and get 404. mailcow's sites cannot use a log format of our own.

nginx overwrites `X-Real-IP` with its own `$remote_addr`. The application uses only that header for the client address. The application rejects any `Host` other than the public one, because the nginx hook also applies to other site names.

### 3.4 Configuration

Environment variables with working defaults:

| Variable | Default | Meaning |
|---|---|---|
| `MCP_PUBLIC_URL` | `https://${MAILCOW_HOSTNAME}/mcp` | Public URL, OAuth issuer and resource. The path must be `/mcp`; set this for a non-standard HTTPS port |
| `MCP_MAX_PERMISSION` | `send` | Highest permission users can grant: `read`, `organise` or `send` |
| `MCP_ALLOW_FILTERS` | `true` | Whether users can grant the management of filters (0.3) |
| `MCP_REQUIRE_APP_PASSWORD` | `true` | Refuse main passwords, see 4.3 |
| `MCP_ALLOW_DCR` | `true` | Offer the DCR fallback |
| `MCP_SEND_LIMIT_PER_HOUR` | `20` | Messages per mailbox; `0` disables our limit, mailcow's own limits always apply |
| `MCP_MAX_RECIPIENTS` | `20` | Recipients per message |
| `MCP_ATTACHMENT_MAX_MB` | `5` | Largest attachment `get_attachment` returns, at most 20; protects the AI client's context |
| `MCP_FORWARD_MAX_MB` | `25` | Total size of the attachments of one forwarded message, 1 to 50, as real file size |
| `MCP_REFRESH_TOKEN_DAYS` | `90` | Sign-in expires after this many days without use |
| `MCP_IPV4_ADDRESS` | `${IPV4_NETWORK}.211` | Fixed address of the container, used by the compose file only |
| `MCP_TLS_CA_FILE` | unset | Extra CA for installations with a private certificate |

Invalid configuration stops startup with a clear message. TLS verification cannot be disabled.

### 3.5 Client address forwarding

`extra.conf` gets `login_trusted_networks = <the add-on's fixed address>`. Dovecot then accepts the client address we send with IMAP `ID` (`x-originating-ip`) and ManageSieve `XCLIENT`. Its login delay applies to that client instead of to everyone, and mailcow logs the address in the form its netfilter bans.

- The address is forwarded **only during sign-in**. Tool calls come from the AI provider's servers, which must not be banned when an app password is revoked.
- Connections to mailcow use IPv4 only, because only the IPv4 address is trusted.
- The setting also lets this address log in without TLS. Our code always uses TLS.
- A compromised add-on container could report false addresses and get them banned. This is documented for admins.
- The service checks at startup and every 5 minutes whether forwarding is accepted, using ManageSieve `XCLIENT` without a login. If it is not, it logs `forwarding_inactive` (section 6).

## 4. Sign-in and authorization

The service is both OAuth authorization server and resource server, which the MCP specification permits. Issuer and resource are both `MCP_PUBLIC_URL`.

### 4.1 Permissions

Each level includes the previous one.

| OAuth scope | Checkbox | Default |
|---|---|---|
| `mail:read` | Read | Always on |
| `mail:organise` | Organise | Ticked |
| `mail:send` | Send | Not ticked |

Independent of these levels is `mail:filters`, "Manage filters", not ticked (0.3). [Its design](2026-12-25-sieve-filters-design.md) describes it.

The sign-in page, not the scopes a client requests, determines the grant. The token response states the scopes granted. Levels above `MCP_MAX_PERMISSION` are not shown, nor filters with `MCP_ALLOW_FILTERS=false`. The maximum is also applied on every request, so lowering it affects existing connections. Ticking Send also ticks Organise.

`offline_access` is accepted and listed only in the authorization server metadata, because some clients need it to request refresh tokens.

### 4.2 Flow

1. A request to `/mcp` without a valid token gets 401 with `WWW-Authenticate` pointing to the protected resource metadata.
2. The client discovers the authorization server and opens `/mcp/authorize` with PKCE S256 and `resource`.
3. We validate the client, exact redirect URI, PKCE and resource, then show the sign-in page. It displays the client's name, its client ID host and its redirect host.
4. The user enters mailbox address and app password and chooses permissions.
5. We verify the credentials (4.3), create the connection and send the browser back, through a short forwarding page, with a single-use code valid for 60 seconds, including `iss` (RFC 9207).
6. The client exchanges the code for tokens.

Errors before the user has acted never redirect automatically, except to loopback addresses. We show an error page with the redirect host and a link back to the client, which carries `error`, `state` and `iss`. Otherwise anyone could register a client and use our address as an open redirector (RFC 9700, 4.11.2).

Each sign-in is bound to the browser that started it: the response to `/mcp/authorize` sets a random `__Host-` cookie, and only its hash is stored. Without the matching cookie, the sign-in can be neither viewed, finished nor cancelled.

The page has CSRF protection, a strict Content Security Policy, `frame-ancestors 'none'` and `Referrer-Policy: no-referrer`. It loads no external resources and links to mailcow's app password page, with a note to enable only IMAP, SMTP for sending and Sieve for filters.

### 4.3 Credential checks

Run in this order; the first failure ends the attempt.

1. **IMAP login** must succeed.
2. **SMTP AUTH** must succeed, only if Send is ticked.
3. **ManageSieve and POP3 logins** must be refused, if `MCP_REQUIRE_APP_PASSWORD` is on (POP3 also without "Manage filters" since 0.6). If one succeeds, the password is a main password or an overly broad app password. The page explains how to create a suitable one. If "Manage filters" is ticked, ManageSieve must accept the password instead, and POP3 must refuse it (0.3).

If a service is unreachable or answers with a temporary error (IMAP `[UNAVAILABLE]`, SMTP `454`, ManageSieve `TRYLATER`), sign-in reports "try again" and stores nothing. In particular, `TRYLATER` never counts as a refused ManageSieve login.

**Known gap:** a main password goes undetected if the mailbox has both ManageSieve and POP3 access disabled, or, with "Manage filters", POP3 disabled. The same happens, rarely, if mailcow's PHP answers this check with an unusual HTTP status, which Dovecot reports as a wrong password.

This step sits behind a `SignInMethod` interface that returns a verified mailbox address and password. A later mailcow login implements the same interface.

### 4.4 Client registration

- **CIMD:** HTTPS on port 443 only; no redirects, credentials in URLs or IP literals. The host must resolve only to public addresses, and the connection goes to the address that was checked. 5-second total timeout and 10 KB limit. The document's `client_id` must equal its URL. Cached for at most 24 hours, and at most 1,000 documents. At most 16 are fetched at a time and 48 wait; further sign-ins with an uncached document are refused at once. `/mcp` and `/mcp/token` have request places of their own, which sign-ins cannot use up. A client that supports several authentication methods is accepted if `none` is among them (ChatGPT lists them this way).
- **DCR (deprecated fallback):** size limits apply. Unused registrations are deleted after 24 hours. At most 1,000 of them, each of a few kilobytes, are kept; then the oldest gives way, but never one with a connection or that a user has signed in with. The same limits apply to sign-ins in progress. Each registration is logged. There is no rate limit.
- **Redirect URIs:** HTTPS, or HTTP on loopback, where the port may vary. Other schemes are refused.

### 4.5 Tokens and stored credentials

- Tokens are random opaque strings; only their SHA-256 hashes are stored.
- Access tokens last one hour. Refresh tokens rotate on use. Reusing an old one ends the connection, with two exceptions, when it is only refused: within 10 seconds of the rotation, because processes of one client that share stored tokens may refresh at the same moment; and within 30 seconds while none of the new tokens has been used, because the client may have lost the answer.
- Every token is bound to the resource `MCP_PUBLIC_URL`, and this is checked on each request.
- Each connection has a random 256-bit key. The app password is encrypted with it using AES-256-GCM, bound to the connection ID and mailbox address.
- The connection key is stored only in wrapped form, once per live code or token. The wrapping key is derived with HKDF-SHA256 from that code or token plus the server secret.

The database alone, or the database plus the server secret, cannot reveal an app password. A live token is also needed. An attacker controlling the running container can capture passwords in use; this is a documented limit.

### 4.6 Ending access

- If IMAP or SMTP rejects the stored password, the connection and its tokens are deleted. The current tool call returns "sign in again" and the next request gets 401.
- After an app password was deleted, Dovecot may accept it for 5 more minutes, and a session opened just before that stays open for up to 5. So access ends after about 10 minutes at the latest.
- Timeouts and temporary server errors never delete a connection.
- Clients can revoke tokens at `/mcp/revoke`.
- Replacing the server secret ends all connections.

## 5. Mail tools

### 5.1 Tool list

| Permission | Tool | Behaviour |
|---|---|---|
| Read | `list_folders` | Folders with role, total and unread counts, and whether they are subscribed |
| Read | `search_messages` | Filter by folder, sender, recipient, subject, dates, unread, flagged; paginated, newest first. Body text search is a separate, explicit filter that requires a date range, because full-text search may be off (`SKIP_FTS=y`) |
| Read | `read_message` | Headers, text body and attachment list; does not mark as read |
| Read | `read_thread` | Messages of one conversation in the folder of the given message, at most 50. Searches the 1,000 messages of the folder nearest to it: 500 on each side, or more on one side if there are fewer on the other. If the folder is larger, the result says that older or newer messages may be missing (`incomplete`). Messages belong together by `Message-ID`, `References` and `In-Reply-To`, not by subject. The IMAP command `THREAD` is not used, because Dovecot reads the whole folder for it, however few messages it is asked for: more than two minutes for 20,000 messages it has not read before |
| Read | `get_attachment` | Text as text, images as images, anything else as binary, also text too large to be returned as text; limited by `MCP_ATTACHMENT_MAX_MB` |
| Organise | `set_flags` | Read/unread, flagged/unflagged |
| Organise | `move_messages` | Move between folders, including Archive; Junk trains the spam filter |
| Organise | `trash_messages` | Move to Trash; refuses messages already there |
| Organise | `save_draft` | New draft or reply draft; does not send |
| Organise | `create_folder` | Creates a folder and subscribes to it (0.2) |
| Organise | `rename_folder` | Renames or moves a folder with everything in it, and its subscriptions, which Dovecot does not rename (0.2) |
| Organise | `delete_folder` | Moves a folder with everything in it to Trash. The IMAP command `DELETE` is never used, because it destroys the messages at once (0.2) |
| Organise | `subscribe_folder`, `unsubscribe_folder` | Change whether mail programs show a folder (0.2) |
| Manage filters | `list_sieve_scripts`, `get_sieve_script`, `check_sieve_script`, `get_sieve_capabilities`, `put_sieve_script`, `activate_sieve_script`, `delete_sieve_script`, `rename_sieve_script` | See [their design](2026-12-25-sieve-filters-design.md) (0.3) |
| Send | `send_message` | New, reply or forward; forwards can include the original attachments |

### 5.2 Rules

- Tools the user has not permitted are absent from the tool list. The server also checks permission on each call and returns an error explaining how to reconnect with more access.
- Tools carry MCP read-only and destructive annotations.
- Message IDs are opaque and encode folder, UIDVALIDITY and UID. Stale IDs produce a clear error, never an action on a different message.
- Organise tools accept at most 50 messages per call and report results per message.
- Folder tools change only folders of the user's personal namespace, and none that has a role or contains one that has. New names must not have empty levels, `.` or `..` as a level, `~` at the beginning, a space at either end of a level, or `*`, `%`, control characters and characters that hide or turn around text. If the connection ends before the server has confirmed a change, the result is `uncertain`.
- Failures and timeouts are always reported as errors, never as an empty result.
- Folder roles come from IMAP special-use flags, with mailcow's default names as fallback.
- Shared folders can be read. Messages, drafts and copies are put only into folders of the user's personal namespace (`NAMESPACE`), because the owner of a shared folder would get them. Since 0.4.0, they are not moved out of other folders either, also not to the trash, because they would be gone for everybody who uses the folder: one such message refuses the whole call. Read marks and flags can be changed there. Drafts, Sent and Trash are never a shared folder. mailcow always announces its namespace `Shared/`, also to users with whom nobody shares anything. A server that listed shared folders without announcing a namespace for them would be misconfigured: IMAP has no other reliable sign of who owns a folder, so its shared folders would count as the user's own.
- Characters that a reader does not see are removed, and HTML text that is hidden with common means: display, size, colour, position, also through simple class rules. This cannot be complete.
- HTML is converted to text. Remote content is never fetched. HTML with more than 100,000 elements is cut, and marked as cut. Bodies are truncated at 50,000 characters, with a marker and a way to read on.
- Sender-controlled content is returned in clearly delimited fields labelled as untrusted. This reduces prompt injection risk but cannot remove it.

### 5.3 Sending

- Submission goes to Postfix port 465 and always authenticates. The SMTP module has no unauthenticated code path.
- `From` defaults to the mailbox address. Aliases are allowed. The envelope sender and the `From:` header always carry the same address, so Postfix's check of the envelope covers both. No `Sender:` or `Reply-To:` header is set.
- At most `MCP_MAX_RECIPIENTS` recipients per message. Header values containing line breaks are rejected.
- A copy is saved to Sent. If that fails, the tool reports the message as sent with a warning.
- Message size is checked against the `SIZE` limit Postfix announces on connect (mailcow default 100 MB, changeable in `extra.cf`). The add-on's own limit is lower: `MCP_FORWARD_MAX_MB` (default 25, at most 50) limits the attachments of a forward; a larger one is refused before anything is sent, with the advice to share the files in another way. The original can still be read.
- If mailcow's own rate limit rejects a message, the tool says so.
- Sends are never retried automatically. If the connection fails after the message data was sent, the tool says delivery is uncertain.

### 5.4 Connections to mailcow

| Service | Address | Encryption |
|---|---|---|
| IMAP | `dovecot:993` | TLS |
| SMTP | `postfix:465` | TLS |
| ManageSieve | `dovecot:4190` | STARTTLS, required before login |
| POP3, only to recognise main passwords | `dovecot:110` | STARTTLS, required before login |

Certificates are verified against `MAILCOW_HOSTNAME`. IMAP connections are reused per connection for up to 60 seconds idle, with at most 3 per connection, and are closed after 5 minutes at the latest. Each step of an operation times out after 30 seconds, a search in message texts after 60, so a whole operation can take longer: a large attachment is fetched in pieces of 1 MB, each with its own limit. Sending has 300 seconds in total.

## 6. Security logging and responsibilities

Blocking attackers is the job of mailcow's netfilter, CrowdSec or a web application firewall. The add-on has no sign-in, registration or request rate limits of its own. It gives those tools what they need: the client's real address and a stable log.

| Threat | Handled by | Our part |
|---|---|---|
| Password guessing on the sign-in page | netfilter, with the settings in the mailcow UI | Forward the client address to Dovecot (3.5) and log each failure |
| The same, across addresses or over long periods | CrowdSec | Log, parser and scenario |
| Request floods, scanners | CrowdSec or a WAF on nginx | Log rejected requests |
| An AI client sending too much mail | The add-on: `MCP_SEND_LIMIT_PER_HOUR`, plus mailcow's own limits | Only the add-on knows that an AI is sending |

What no outside tool can do stays in the add-on: encryption, token checks, CSRF protection, redirect and client document checks, size limits, timeouts and expiry of unused data.

If forwarding is not accepted, netfilter cannot ban attackers and Dovecot delays all sign-ins together. The add-on then logs `forwarding_inactive` at startup and on every check, and the README states that the `extra.conf` line is needed for this protection.

**Log format.** JSON lines on stdout, one per event. Event names, fields and reasons are a public interface.

| Event | When | Address is |
|---|---|---|
| `started` | The service starts. Fields: version and settings, among them `allow_filters`, `allow_contacts`, `allow_forward`, `allow_delete`, `allow_shared` | none |
| `stopped` | The service ended in good order. Otherwise `internal_error` with `shutdown_timeout`, or nothing if it was killed | none |
| `signin_failed` | A sign-in was refused | the user's |
| `signin_ok` | A connection was created | the user's |
| `connection_created` | The same. Fields: `connection`, `mailbox`, `permission`, `filters`, `contacts`, and `client`: the host that published the client's metadata document, or `unverified` for a client that registered itself; then also `client_id` as in `client_registered` | not logged |
| `connection_refreshed` | A client exchanged a refresh token | not logged |
| `client_registered` | A client registered itself (DCR). Field `client_id` | the user's or the AI provider's |
| `client_document_fetched` | A client's metadata document was fetched. Field `client`: its host | not logged |
| `client_document_refused` | It could not be used. Fields: `client`, and `reason` as in `oauth_rejected`, which follows | not logged |
| `storage_limit_reached` | An unused registration or sign-in gave way to a new one. At most once a minute for each reason, and what is left with the next hourly cleanup. Fields: `reason`, and `count`: how many since the last such event | none |
| `oauth_rejected` | Invalid client, redirect URI, code, refresh token or registration. For `refresh_repeated` also `connection` | the user's or the AI provider's |
| `token_rejected` | A request to `/mcp` carried an invalid or expired token | the AI provider's |
| `request_rejected` | Wrong `Host`, `Origin`, method or size, failed CSRF check, or a limit of the server was reached | either; none if there are too many connections. After the token was checked also `connection` |
| `tool_call` | A tool ran | not logged |
| `connection_ended` | A connection was deleted, with the reason | not logged |
| `forwarding_inactive` | See above | none |
| `forwarding_added` | The AI added one or more forwardings to a script (on put, activate or take-over). Fields: `connection`, `mailbox`, `count` | none |
| `contacts_inactive` | Contacts are allowed by the setting but stay off, at startup. Field: `reason` | none |
| `calendar_inactive` | Calendars are allowed by the setting but stay off, at startup. Field: `reason` | none |
| `purge_incomplete` | Expired data could not be removed completely; tried again after a minute. Field `reason` | none |
| `internal_error` | Something unexpected happened. Field `detail`: kind and place of the error, or the library that reported one, never its text | none |

```json
{"event":"signin_failed","ip":"203.0.113.7","mailbox":"user@example.org","reason":"bad_credentials"}
```

The CrowdSec scenario counts only `signin_failed` with reason `bad_credentials`. Outages, main-password refusals and app passwords without SMTP access have other reasons. Reasons of `signin_failed`: `bad_credentials`, `smtp_not_allowed`, `main_password`, `pop3_main_password`, `sieve_not_allowed`, `sieve_not_ticked`, `dav_not_allowed`, `contacts_unavailable`, `temporary`, `certificate`, `invalid_address`, `invalid_password`, `client_address_unknown`, `signin_expired`, `client_unknown`, `storage_unavailable`, `internal_error`.

Reasons of `oauth_rejected`: `request_malformed`, `request_too_large`, `resource_unknown`, `storage_unavailable`, `client_unknown`, `client_authentication_refused`, `client_url_refused`, `client_address_refused`, `client_unreachable`, `client_fetches_busy`, `client_response_refused`, `client_document_invalid`, `registration_invalid`, `registration_redirect_uri_refused`, `redirect_uri_refused`, `response_type_unsupported`, `pkce_refused`, `grant_type_unsupported`, `redirect_uri_mismatch`, `verifier_mismatch`, `code_unknown`, `code_wrong_client`, `code_expired`, `code_reused`, `refresh_unknown`, `refresh_wrong_client`, `refresh_expired`, `refresh_repeated`, `refresh_reused`, `revocation_wrong_client`.

Reasons of `token_rejected`: `token_invalid`.

Reasons of `request_rejected`: `host_refused`, `origin_refused`, `method_refused`, `request_too_large`, `server_busy`, `answer_not_read`, `request_malformed`, `csrf_failed`, `permission_refused`, `signin_unknown`, `signin_expired`, `signin_busy`. Requests that are not valid HTTP, or whose headers are too large and arrive in several pieces, are refused by the HTTP server without an event.

Reasons of `connection_ended`: `credentials_rejected`, `revoked`, `code_reused`, `refresh_reused`, `expired`.

Reasons of `forwarding_inactive`: `not_trusted`, `certificate`, `check_failed`.

Reasons of `contacts_inactive`: `no_gate`, `write_without_contacts`.

Reasons of `calendar_inactive`: `no_gate`.

Reasons of `storage_limit_reached`: `registrations`, `signins`.

Reasons of `purge_incomplete`: `blocked`, `failed`.

Outcomes of `tool_call`: `ok`, `partial`, `sent_copy_failed`, `uncertain`, `cancelled`, `unknown_tool`, `permission_denied`, `invalid_input`, `shared_folder_refused`, `folder_exists`, `filter_refused`, `script_exists`, `sieve_not_allowed`, `dav_not_allowed`, `contacts_unavailable`, `calendar_not_allowed`, `calendar_unavailable`, `changed_meanwhile`, `scope_needed`, `series_has_exceptions`, `has_participants`, `unsupported_event`, `foreign_calendar`, `not_writable`, `address_change_forbidden`, `conflict`, `rejected`, `signed_out`, `not_found`, `stale_id`, `too_large`, `over_quota`, `send_limit`, `rate_limited`, `sender_refused`, `recipient_refused`, `refused`, `temporary`, `busy`, `too_many_this_hour`, `change_limit`, `certificate`, `storage_unavailable`, `internal_error`.

Events that may carry an AI provider's address must not lead to bans by default; the README says so.

Each tool call records connection ID, mailbox, tool, number of messages, outcome, duration and size: of the message for `send_message`, which also records the number of recipients, otherwise of the answer. Our own limits show as outcomes (`busy`, `too_large`, `send_limit`) or reasons. The connection ID is random and follows a connection from sign-in to end; it gives no access. Passwords, tokens, codes, subjects, addresses of senders and recipients, folder and file names, search terms, message content and names and texts of filters are never logged. Values are escaped and cut after 300 characters.

## 7. Code structure

Python 3.13, official `mcp` SDK 2.x, Starlette, uvicorn, `cryptography`. IMAP and SMTP libraries are selected in the implementation plan and must be licence-compatible with MIT.

| Module | Responsibility | Depends on |
|---|---|---|
| `config` | Parse and validate settings | none |
| `store` | SQLite schema and queries | none |
| `vault` | Encrypt and wrap credentials | none |
| `oauth` | Metadata, CIMD, DCR, codes, tokens | `store`, `vault` |
| `signin` | Page, `SignInMethod`, app password checks | `mail` |
| `limits` | Hourly send limit | `store` |
| `mail` | IMAP, SMTP and ManageSieve clients, parsing, composing | none |
| `tools` | MCP tools and permission checks | `mail`, `limits` |
| `app` | Wiring, HTTP server, logging | all |

`mail` knows nothing about MCP or OAuth. Calendar and contacts will be added as a `dav` module using SOGo's `/SOGo/dav/`, with their own scopes; users will then need an app password with DAV enabled.

No code is copied from the GPL, AGPL or LGPL projects studied (`mrworf/imap-smtp-mcp`, `wadejbeckett/mcp-server-imap-smtp`, `codefuturist/email-mcp`).

## 8. Testing

- **Unit:** vault, token rotation and reuse, CIMD address checks, permission checks, send limit, message parsing, header injection.
- **Integration in CI:** Dovecot and Postfix containers configured with mailcow-like users: a narrow app password, a main password and an IMAP-only app password. Covers every tool, credential check and failure path.
- **Protocol in CI:** full OAuth flow and tool calls with an MCP client on the 2026-07-28 revision and on 2025-11-25.
- **Deployment in CI:** compose merge check, and nginx start with the add-on container absent.
- **Disposable mailcow:** a script starts a throwaway stack from mailcow's real images, without netfilter and without outbound mail. It covers all **(verify)** items, revocation timing and an end-to-end run. Netfilter counting is observed on the Redis `F2B_CHANNEL`.
- **CrowdSec:** parser and scenario are tested offline against sample log lines.
- **Production pilot before release:** one test mailbox, connected from Claude and one other client. Every change on production needs the owner's approval at that moment.

CI builds the image and scans it for vulnerabilities. For a version tag it publishes the image, moves `latest` if there is no higher version, and creates the release on GitHub. Versions before 1.0.0 are pre-releases there.

## 9. Documentation

The README follows the Mailcow-Crowdsec structure: what it does, architecture, prerequisites, installation, verification, creating an app password, connecting a client, configuration, updating, uninstalling and security limits. It states plainly that mail content the AI reads is sent to the user's AI provider. Longer parts are files of their own in `docs/`: the pilot, reading the logs, troubleshooting, the security review and the roadmap.
