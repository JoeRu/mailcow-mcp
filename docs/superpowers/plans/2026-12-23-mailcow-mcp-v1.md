# mailcow-mcp v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Task 1 (disposable mailcow) is complete; numbering continues from there.

**Goal:** a container that attaches to mailcow and lets mailbox owners connect AI clients with an app password.

**Architecture:** one Starlette app holds the MCP endpoint, a small OAuth authorization server and a sign-in page. App passwords are stored encrypted under a key that exists only inside the client's tokens. Every tool call logs in to mailcow as the mailbox owner.

**Tech Stack:** Python 3.13, `mcp` 2.x, Starlette, uvicorn, IMAPClient, aiosmtplib, selectolax, cryptography, SQLite (stdlib), pytest, uv.

**Spec:** `docs/superpowers/specs/2026-12-23-mailcow-mcp-design.md`. Measured mailcow behaviour: `docs/spike-results.md`. The spec decides conflicts.

## Global Constraints

- Licence MIT. Copy no code from `mrworf/imap-smtp-mcp`, `wadejbeckett/mcp-server-imap-smtp` or `codefuturist/email-mcp`. No GPL, AGPL or LGPL dependencies.
- Dependencies: `mcp>=2.4,<3`, `IMAPClient>=4.3,<5`, `aiosmtplib>=5.1,<6`, `selectolax>=1.0,<2`, `cryptography`, `starlette`, `uvicorn`. A new runtime dependency needs a ruling.
- Never log or return passwords, tokens, codes, subjects, recipients, search terms or message content.
- TLS verification cannot be disabled. Passwords are sent only after TLS is established and the certificate matches `MAILCOW_HOSTNAME`.
- SMTP code has no unauthenticated path.
- A failure or timeout is an error, never an empty result.
- Temporary mailcow errors never delete a connection and never count as a refused login.
- Time, randomness and DNS are injected where tests need them; tests never sleep for real time.
- Unit tests run without Docker. Tests marked `mailcow` need the stack from `tests/mailcow/stack.sh` and run in a container on its network.
- Host safety rules from `docs/superpowers/plans/2026-12-23-task-01-mailcow-spike.md` apply to every task. No contact with mail.example.org. No push.
- `ruff check`, `ruff format --check`, `mypy --strict src` and `pytest` pass before every commit.

## Review Focus

- App password deleted while a tool call is running: the user is told to sign in again; the connection is gone (Task 8)
- Folder names with umlauts; mail with a wrong charset, no text part or broken MIME: readable result, no crash (Task 4)
- Large mailbox without full-text search: paginated, or a timeout error, never "no results" (Task 4)
- Two requests using the same refresh token at once: exactly one wins, the connection survives (Task 6)
- Mailbox over quota: mail was sent but the Sent copy fails; reported as sent with a warning (Task 5)

## Files

```
src/mailcow_mcp/
  config.py        Settings.from_env
  logging.py       JSON event log
  store.py         SQLite schema and queries
  vault.py         encryption and key wrapping
  limits.py        rate limits
  mail/  tls.py errors.py ids.py imap.py parse.py compose.py smtp.py sieve.py
  oauth/ metadata.py clients.py cimd.py provider.py
  signin/ method.py page.py forwarding.py templates.py
  tools/ access.py read.py organise.py send.py
  app.py __main__.py
tests/unit/  tests/integration/  tests/mailcow/ (exists)
deploy/      docker-compose.override.yml, nginx snippet, extra.conf, hook, crowdsec/
Dockerfile  pyproject.toml  LICENSE  README.md  .github/workflows/ci.yml
```

---

### Task 2: Project base, configuration and logging

**Files:** create `pyproject.toml`, `uv.lock`, `LICENSE` (MIT, "Johannes Rumpf"), `src/mailcow_mcp/{__init__,config,logging}.py`, `tests/unit/{test_config,test_logging}.py`, `.github/workflows/ci.yml`.

**Produces:**

```python
class Permission(enum.IntEnum):
    READ = 1; ORGANISE = 2; SEND = 3
    @property
    def scopes(self) -> tuple[str, ...]: ...   # SEND -> ("mail:read", "mail:organise", "mail:send")
    @classmethod
    def from_scopes(cls, scopes: Iterable[str]) -> "Permission | None": ...  # highest complete level

@dataclass(frozen=True, slots=True)
class Settings:
    mail_hostname: str; public_url: str; max_permission: Permission
    require_app_password: bool; allow_dcr: bool; send_limit_per_hour: int
    max_recipients: int; attachment_max_bytes: int; refresh_token_days: int
    tls_ca_file: Path | None; data_dir: Path; secret_dir: Path
    imap_host: str; smtp_host: str        # "dovecot", "postfix"
    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings": ...
class ConfigError(Exception): ...

def log_event(event: str, /, **fields: str | int | float | bool | None) -> None: ...
```

`log_event` writes one JSON line with `event` first and a UTC `time`. It raises `ValueError` for a field name outside an allowlist: `ip mailbox reason client_id connection tool count outcome duration_ms version detail`. This makes leaking a subject or password a visible mistake.

**Test cases:** only `MAILCOW_HOSTNAME` set gives every default from spec 3.4; `MCP_PUBLIC_URL` defaults to `https://<host>/mcp`; rejected with a message naming the variable: missing hostname, `http://` URL, path other than `/mcp`, URL with query, fragment or credentials, unknown permission, non-numeric or negative numbers, unreadable CA file; booleans accept `true/false/1/0/yes/no/y/n` in any case; empty strings count as unset (compose passes them); `send_limit_per_hour=0` allowed, `max_recipients=0` rejected; scopes round-trip; `mail:send` alone is not a complete level. Log lines containing newlines stay one line.

- [ ] Write the tests, see them fail, implement, see them pass, run all checks, commit `feat: add configuration and event log`

### Task 3: Store, vault and limits

**Files:** `store.py`, `vault.py`, `limits.py`, unit tests for each.

**Produces:**

```python
# vault.py
class VaultError(Exception): ...
def load_server_secret(directory: Path) -> bytes      # 32 bytes; created once, 0600, O_EXCL + fsync
def new_connection_key() -> bytes                     # 32 random bytes
def seal(key: bytes, plaintext: bytes, context: str) -> bytes      # AES-256-GCM, version byte, random nonce
def unseal(key: bytes, blob: bytes, context: str) -> bytes         # VaultError on any mismatch
def wrap_key(key: bytes, token: str, server_secret: bytes, purpose: str) -> bytes
def unwrap_key(blob: bytes, token: str, server_secret: bytes, purpose: str) -> bytes
def token_hash(token: str) -> str                     # SHA-256 hex

# store.py: one Store per process, WAL, foreign keys on, secure_delete on, writes in BEGIN IMMEDIATE
class Store:
    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None: ...
    # tables: clients, pending, connections, secrets(kind: code|access|refresh), attempts
# limits.py
class Limits:
    def check_signin(self, ip: str, mailbox: str, forwarding: bool) -> None   # raises Limited(retry_after)
    def record_failed_signin(self, ip: str, mailbox: str, forwarding: bool) -> None
    def take_send(self, mailbox: str) -> None                                 # atomic check and count
    def take_registration(self, ip: str) -> None
```

Wrapping key: `HKDF-SHA256(ikm=token, salt=server_secret, info="mailcow-mcp/" + purpose)`. Context for the app password: `"password|<connection id>|<mailbox>"`. `secrets` rows hold hash, kind, connection, wrapped key, expiry, `used_at`; deleting a connection cascades.

**Test cases:** wrong key, token, server secret, purpose or context each fail to open; flipping any single byte fails; the raw database file and its WAL contain neither the password nor any token; secret file is reused on restart, and a wrong size stops startup; two processes creating it at once agree. Limits: exact values from spec 6; IPv6 addresses in one /64 share a limit, IPv4-mapped IPv6 counts as IPv4; mailbox comparison ignores case; the total limit applies only with `forwarding=False`; windows expire by the injected clock; limits survive reopening the database; 50 threads calling `take_send` with limit 20 give exactly 20 successes; limit 0 never blocks.

- [ ] Tests first, implement, all checks, commit `feat: add encrypted storage and rate limits`

### Task 4: Reading mail

**Files:** `mail/{tls,errors,ids,imap,parse}.py`, unit tests, `tests/integration/test_imap.py` with a runner script `tests/integration/run.sh` that runs marked tests in a container on `mcptest_mailcow-network`.

**Produces:**

```python
# errors.py
class MailError(Exception): ...            # .user_message is safe to show
class CredentialsRejected(MailError): ...  # only [AUTHENTICATIONFAILED] / 535
class TemporaryFailure(MailError): ...     # [UNAVAILABLE], 4xx, timeouts, connection errors
class StaleId(MailError): ...; class NotFound(MailError): ...; class TooLarge(MailError): ...
# tls.py
def make_context(ca_file: Path | None) -> ssl.SSLContext      # TLS >= 1.2, extra CA is added to system CAs
def connect(host: str, port: int, timeout: float) -> socket.socket     # IPv4 only
# ids.py
@dataclass(frozen=True) class MessageId: folder: str; uidvalidity: int; uid: int
def encode(m: MessageId) -> str; def decode(s: str) -> MessageId      # URL-safe, strict
# imap.py
class ImapSession:   # one login; blocking, called through anyio.to_thread
    @classmethod
    def login(cls, settings, mailbox, password, client_ip: str | None = None) -> "ImapSession"
    def folders(self) -> list[Folder]
    def search(self, query: SearchQuery, cursor: str | None, limit: int) -> SearchPage
    def message(self, mid: MessageId, body_offset: int = 0) -> Message
    def thread(self, mid: MessageId) -> list[MessageSummary]
    def attachment(self, mid: MessageId, part: str) -> Attachment
class ImapPool:      # per connection id: max 3 sessions, 60 s idle, 5 min maximum age
```

`IMAPClient` uses one name for both address and certificate. Subclass `imapclient.tls.IMAP4_TLS` so that it connects to `settings.imap_host` and verifies `settings.mail_hostname`. `client_ip` is sent as `ID ("x-originating-ip" ... "x-originating-port" "0")` before login and validated with `ipaddress`.

**Rules:** always `EXAMINE` and `BODY.PEEK` for reading. Newest first through `SORT (REVERSE ARRIVAL)`. Page size at most 50; the cursor holds UIDVALIDITY and last position. Body search requires `since` and a span of at most 366 days. Search strings go through literals; CR, LF and NUL are rejected. Sizes are checked from `BODYSTRUCTURE` before fetching. HTML to text with selectolax: drop `script`, `style`, `head`, hidden elements; keep link targets; never fetch anything.

**Test cases (unit):** ID round trip and rejection of altered, truncated or oversized input; charset wrong, unknown or missing; HTML only; no text part; nested `message/rfc822`; attachment names in RFC 2231 and RFC 2047; 10,000 nested parts do not exhaust recursion; body over 50,000 characters continues exactly at the offset. **(mailcow):** folder `Entwürfe/Größe & mehr`; two folders with the Trash role; unread count unchanged after reading; stale UIDVALIDITY raises `StaleId`; wrong password raises `CredentialsRejected`; certificate name mismatch refused; 5,000 messages paginate without gaps or duplicates; a timeout raises `TemporaryFailure`.

- [ ] Tests first, implement, all checks, integration run, commit `feat: read mail over IMAP`

### Task 5: Organising and sending mail

**Files:** extend `mail/imap.py`; create `mail/{compose,smtp}.py`; tests.

**Produces:**

```python
# ImapSession additions; each returns one result per message
def set_flags(self, ids, *, read: bool | None, flagged: bool | None) -> list[ItemResult]
def move(self, ids, target_folder: str) -> list[ItemResult]      # UID MOVE
def trash(self, ids) -> list[ItemResult]                         # refuses messages already in a Trash folder
def append(self, role: Literal["drafts", "sent"], message: bytes) -> None
# compose.py
@dataclass(frozen=True) class Outgoing: ...    # sender, to, cc, bcc, subject, text, in_reply_to, forward
def build(out: Outgoing, original: Original | None, now: datetime) -> EmailMessage
# smtp.py
async def check_login(settings, mailbox, password) -> None
async def send(settings, mailbox, password, message, recipients) -> SendResult   # SENT | UNCERTAIN; raises otherwise
```

`smtp.py` connects a socket to `settings.smtp_host:465` and passes it to aiosmtplib with `hostname=settings.mail_hostname`, `use_tls=True`. The envelope sender is taken from the message's single `From:`. Bcc never appears in headers. Subject prefixes `Re:`/`Fwd:` are not repeated; `References` is built from the original. Any partially refused recipient list aborts before `DATA`.

**Test cases (unit):** CR/LF/NUL in any header value rejected; two addresses in `From` rejected; display names are quoted; umlaut subject and non-ASCII attachment names; Bcc absent; no `Sender` or `Reply-To`; no Trash role gives an error, never a delete. A fake SMTP server covers: connection lost before `DATA` (error), after the final dot (`UNCERTAIN`), 4xx, 5xx, `SIZE` smaller than the message, one of two recipients refused; in every case exactly one send attempt. **(mailcow):** alias accepted, bob refused, `From:` equals envelope, reply appears in the thread, forward keeps attachments, `imaponly` password raises `CredentialsRejected`, over-quota Sent copy returns a warning.

- [ ] Tests first, implement, all checks, integration run, commit `feat: organise and send mail`

### Task 6: OAuth authorization server

**Files:** `oauth/{metadata,clients,cimd,provider}.py`, tests.

**Produces:**

```python
class Provider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    async def finish_signin(self, pending_id: str, mailbox: str, password: str, permission: Permission) -> str  # redirect URL
    async def verify_token(self, token: str) -> AccessToken | None          # TokenVerifier
    def credentials(self, access_token: str) -> Credentials                  # connection_id, mailbox, password
    def drop_connection(self, connection_id: str) -> None
def oauth_routes(provider, settings) -> list[Route]
```

Wiring: `MCPServer(token_verifier=provider, auth=AuthSettings(issuer_url=PUBLIC_URL, resource_server_url=PUBLIC_URL, validate_token_resource=True))`. Mount the SDK's `AuthorizationHandler`, `TokenHandler`, `RegistrationHandler` and `RevocationHandler` at `/mcp/authorize`, `/mcp/token`, `/mcp/register`, `/mcp/revoke`. Serve our own metadata at `/.well-known/oauth-authorization-server/mcp` with `client_id_metadata_document_supported`, `authorization_response_iss_parameter_supported`, `code_challenge_methods_supported: ["S256"]`, and `registration_endpoint` only if DCR is on.

**Rules:** spec 4.4 and 4.5 exactly. Requested scopes never limit or extend what the user ticks; unknown scopes are ignored. A missing `resource` means our own; any other value is `invalid_target`. Permission is capped by `max_permission` at verification time. Code exchange and refresh are single transactions. CIMD: resolve all addresses, refuse unless every one is globally routable, connect to a checked address with the original name for TLS and `Host`.

**Test cases:** full flow; code reused, expired, wrong verifier, wrong client, wrong redirect URI; plain PKCE refused; refresh rotation; old refresh token within 30 s refused but connection lives, after 30 s connection deleted; two simultaneous refreshes give one success and a living connection; access token for another resource refused; lowering `max_permission` takes effect on an existing token; `iss` present in success and error redirects. CIMD refused for: HTTP, port 8443, IP literal, credentials in URL, fragment, `localhost`, names resolving to 127.0.0.1, 10/8, 169.254.169.254, `::1`, `fd00::/8`, `::ffff:10.0.0.1`, or a mix of public and private; redirect; 10 KB + 1 byte; slow drip beyond 5 s; `client_id` mismatch; DNS answer changing between check and connect. Redirect URIs: loopback port may vary, `http://example.com`, custom schemes, `https://localhost.evil.example` handled by exact host. DCR limits and 24 h cleanup.

- [ ] Tests first, implement, all checks, commit `feat: add OAuth authorization server`

### Task 7: Sign-in page and credential checks

**Files:** `signin/{method,page,forwarding,templates}.py`, `mail/sieve.py`, tests.

**Produces:**

```python
class SignInMethod(Protocol):
    async def verify(self, form: SignInForm, client_ip: str) -> VerifiedMailbox   # raises SignInFailed(reason)
class AppPasswordMethod: ...
Reason = Literal["bad_credentials", "smtp_not_allowed", "main_password", "temporary", "limited"]
# sieve.py
async def probe_forwarding(settings) -> bool                # STARTTLS, XCLIENT, no login
async def login_refused(settings, mailbox, password, client_ip) -> bool   # TRYLATER raises TemporaryFailure
class Forwarding:  accepted: bool; async def refresh(self) -> None        # startup, then every 5 minutes
```

Order: limits, IMAP, SMTP (if Send), ManageSieve. `client_ip` is passed to IMAP and ManageSieve only here. Sign-in attempts for one mailbox run one at a time. Only `bad_credentials` counts as a failure for limits. The page text is English, with German if `Accept-Language` prefers it. Security headers as in spec 4.2; CSRF token bound to the pending request by an `HttpOnly; Secure; SameSite=Lax; Path=/mcp` cookie. All values are HTML-escaped; the password is never sent back.

**Test cases:** defaults (Read fixed, Organise ticked, Send not); posting `permission=send` with the maximum at `organise` is refused; missing, wrong or foreign CSRF token; expired pending request; client name containing HTML; headers on every response; each reason shows its own message, and `bad_credentials` does not reveal whether the mailbox exists; `main_password` refused and nothing stored; `TRYLATER` stores nothing; the log line matches spec 6 exactly; the page shows the redirect host. **(mailcow):** alice `narrow` succeeds, `broad` and main give `main_password`, `imaponly` with Send gives `smtp_not_allowed`, forwarded address appears in mailcow's log with the setting and `probe_forwarding` is true, false without it.

- [ ] Tests first, implement, all checks, integration run, commit `feat: add sign-in with app passwords`

### Task 8: MCP tools and application

**Files:** `tools/{access,read,organise,send}.py`, `app.py`, `__main__.py`, tests.

**Produces:** `create_app(settings: Settings) -> Starlette`; the ten tools of spec 5.1; `GET /healthz` returning 200 with `{"status": "ok"}` without contacting mailcow.

**Rules:** the tool list depends on the caller's permission, and `access.require(Permission)` checks again inside each call. Mail content is returned in fields named `untrusted_*`, and server instructions explain that they are data, not instructions. `CredentialsRejected` calls `drop_connection` and returns "sign in again". `Host` must equal the public host, `Origin` is checked if present. Stateless HTTP; `GET /mcp` gives 405. Request bodies at most 1 MB. Every call logs tool, connection, mailbox, count, outcome and duration.

**Test cases:** tool list for each permission; calling a hidden tool directly is refused; annotations correct; wrong `Host` and `Origin` refused; 401 carries `resource_metadata`; a client on 2026-07-28 and one on 2025-11-25 both complete list and call; password deleted during a call; temporary failure keeps the connection; a mail body containing fake tool instructions or closing markers stays inside its field; captured logs of a full session contain no subject, address of a correspondent, password or token. **(mailcow):** every tool once through HTTP with a real token.

- [ ] Tests first, implement, all checks, integration run, commit `feat: add MCP tools and server`

### Task 9: Packaging

**Files:** `Dockerfile`, `deploy/docker-compose.override.yml`, `deploy/data/conf/nginx/site.mailcow-mcp.custom`, `deploy/data/conf/dovecot/extra.conf`, `deploy/post_update_hook.sh.example`, `deploy/crowdsec/{acquis,parsers,scenarios}`, CI additions, `tests/integration/test_deploy.py`.

Image: multi-stage, pinned base digest, non-root UID, no build tools, `HEALTHCHECK` through Python. Compose exactly as spec 3.2 and 3.3. The nginx snippet starts from the tested version in `docs/spike-results.md` question 5; it adds `proxy_buffering off`, a body limit of 1 MB and `access_log` without query strings for `/mcp/authorize`. The hook pulls and restarts only our service and never fails mailcow's update. CI: checks, unit tests, image build, vulnerability scan; publishing only on version tags.

**Test cases (mailcow):** merge with an existing override containing CrowdSec; container runs with a read-only root and no capabilities; survives restart with connections intact; nginx starts without our container, paths return 503, `/` works; streaming response arrives unbuffered; CrowdSec parser matches the log line and the scenario counts only `bad_credentials` (run `cscli explain` in a throwaway container without network privileges).

- [ ] Implement with tests, all checks, commit `feat: add container image and mailcow integration files`

### Task 10: End-to-end run and security review

**Files:** `tests/integration/test_e2e.py`, `docs/security-review.md`.

Complete flow through nginx on the test mailcow: discovery, sign-in, every tool, refresh, revocation by deleting the app password (first refusal within 5 minutes, open sessions gone within 5 more), six wrong passwords from one address while another user signs in within 2 s. Then a separate security review of `vault`, `store`, `oauth`, `signin` and `tools/access`, with findings fixed or documented.

- [ ] Commit `test: add end-to-end run and security review`

### Task 11: Documentation and release candidate

**Files:** `README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/pilot.md`.

README as in spec 9, in the structure of Mailcow-Crowdsec, including merge instructions for all three existing files (override, hook, `extra.conf`), how to create an app password with only IMAP and SMTP, the TLS and false-address notes from spec 3.5, uninstalling, and the statement about the AI provider. `docs/pilot.md` holds the exact production commands and rollback for the owner to approve one by one. Follow the README literally on a fresh test stack and correct whatever fails.

- [ ] Commit `docs: add installation and pilot guide`
