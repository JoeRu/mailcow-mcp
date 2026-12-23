# Task 1: disposable mailcow and assumption checks

**Spec:** `docs/superpowers/specs/2026-12-23-mailcow-mcp-design.md` (section 2, items marked **(verify)**)

**Goal:** a repeatable script that starts and destroys a throwaway mailcow on this host, and a written answer, with evidence, to each question below. The stack scripts are kept for later tasks. No product code.

## Host safety (absolute)

This host, host.example.org, runs production services.

- Never touch containers, networks, volumes or images that are not part of compose project `mcptest`.
- Never run mailcow's `generate_config.sh`, `update.sh` or `helper-scripts`. They can alter host Docker and IPv6 settings.
- Never edit `/etc`, the Docker daemon, iptables/nftables or sysctls. No `docker system/image/volume/network prune`.
- `netfilter-mailcow` must never run its real image. Replace it with an inert container: no privileges, no host network.
- Do not start: acme, watchdog, ofelia, dockerapi, clamd, olefy.
- Do not contact mail.example.org or any other machine except to pull images and clone the mailcow repository.
- Publish ports on `127.0.0.1` only, in the range 24000-24999. Check that they are free first.
- Network: `10.249.77.0/24`, IPv6 off, bridge name `br-mcptest`. Before starting, inspect the output of `docker compose config` to confirm these and all the points above.
- No outbound mail: Postfix must discard or reject any non-local recipient. Prove it with a test to `someone@example.com` and the queue/log.
- Stop if free space on `/` falls below 40 GB or available RAM below 8 GB.

## Files

- Create `tests/mailcow/stack.sh` with commands `up`, `down`, `status`, `seed`
- Create `tests/mailcow/docker-compose.override.yml` (test stack only)
- Create `tests/mailcow/README.md` (short: purpose, usage, safety rules)
- Create `docs/spike-results.md`
- Add `.gitignore` entries as needed

The mailcow checkout, generated `mailcow.conf`, random passwords and certificate live in `${MCPTEST_DIR:-/var/tmp/mcptest}`, outside the repository. `stack.sh` pins the mailcow commit it was tested with. `down` removes the project's containers, volumes and network and that directory; it must work only on project `mcptest`. It leaves images in place and prints their names.

Use hostname `mail.mcptest.example`, a self-signed CA plus server certificate for that name, `SKIP_FTS=y` and `SKIP_LETS_ENCRYPT=y`. Production also has full-text search off.

`seed` creates domain `mcptest.example` through mailcow's API (php-fpm accepts `API_KEY` and `API_ALLOW_FROM`) and:

| Mailbox | Setup |
|---|---|
| `alice@` | no 2FA; app passwords: `narrow` (IMAP+SMTP), `imaponly` (IMAP), `broad` (all protocols); alias `alice-alias@` |
| `bob@` | no 2FA; ManageSieve access disabled for the mailbox; app password `narrow` |

If the API cannot create something, use the test database and record that.

## Questions to answer

For each: exact commands, trimmed output, and CONFIRMED, REFUTED or UNCLEAR. Observe `F2B_CHANNEL` on the test Redis with `SUBSCRIBE` during all login tests.

1. **Main-password detection.** ManageSieve login (port 4190, STARTTLS, AUTH PLAIN) for alice with: main password, `narrow`, `broad`, a wrong password. Expected: OK, refused, OK, refused. For bob with the main password: expected refused (the known gap).
2. **Ban counting.** Which of those attempts, and which IMAP/SMTP attempts, publish to `F2B_CHANNEL`? Expected: a correct app password without the protocol does not; a wrong password does.
3. **SMTP AUTH** on 465 with `narrow` (OK) and `imaponly` (refused). What does `EHLO` announce as `SIZE`?
4. **Sender rules** after authentication as alice: own address, own alias, bob's address. Expected: accepted, accepted, rejected. Also send with bob's address and **no** authentication from a container on the network, to show whether the bypass in the spec is real.
5. **nginx hook.** With `data/conf/nginx/site.mailcow-mcp.custom` routing `/mcp`, `/mcp/...` and the two `/.well-known/.../mcp` paths to a small echo container named `mailcow-mcp`: do all paths arrive unmodified? What are `X-Real-IP` and `Host`? Does the mailcow UI at `/` still work?
6. **Add-on absent.** Remove the echo container. Does `nginx -t` pass, does nginx restart, does `/` work, and do our paths return 503?
7. **Revocation.** Delete an app password while (a) a session is open and (b) logging in repeatedly. How long do new logins keep working? Do open sessions survive? Give the exact IMAP response for a rejected password.
8. **Outage signals.** Stop php-fpm and try an uncached login. Give the exact IMAP and SMTP responses, so that an outage can be told apart from a rejected password.
9. **Folders.** `LIST` with special-use flags for a new mailbox, `CAPABILITY` after login, and the certificate name check when connecting to `dovecot` and `postfix` with server name `mail.mcptest.example`.

Test clients may be short Python scripts run in a throwaway container on the test network. Keep them out of the repository unless `stack.sh` needs them.

## Done when

- `stack.sh up && stack.sh seed` works from a clean state, and running `up` twice is harmless
- `docs/spike-results.md` answers all nine questions with evidence and lists every consequence for the spec
- Test passwords do not appear in the repository
- `shellcheck` passes, if it is available
- `docker ps`, `docker network ls` and `ip rule` for everything outside `mcptest` are unchanged from before
- Work is committed. **Leave the stack running** and report how to stop it
