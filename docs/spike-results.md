# Mailcow assumption checks: results

Date: 2026-12-23. mailcow release 2026-12a (commit `2dbcac6c`), started with `tests/mailcow/stack.sh`.

| # | Question | Verdict | Key fact |
|---|---|---|---|
| 1 | Main-password detection | CONFIRMED | ManageSieve accepts the main password and a broad app password, refuses a narrow one. Bob's main password goes undetected |
| 2 | Ban counting | CONFIRMED | Only wrong passwords match a ban rule. But every refused login slows down later logins from the same address |
| 3 | SMTP AUTH | CONFIRMED | `narrow` 235, `imaponly` 535; `SIZE 104857600` |
| 4 | Sender rules | CONFIRMED | Own and alias accepted, bob 553. The bypass without authentication is real. The `From:` header is not checked |
| 5 | nginx hook | CONFIRMED | Paths and queries arrive unmodified; the mailcow UI still works |
| 6 | Add-on absent | REFUTED in part | nginx starts and `/` works, but the paths return 502 unless our snippet maps the error to 503 |
| 7 | Revocation | CONFIRMED | New logins work until 300 s after the first login. Open sessions survive |
| 8 | Outage signals | CONFIRMED | `NO [UNAVAILABLE]` and `454` against `NO [AUTHENTICATIONFAILED]` and `535`. An overload also gives 454 |
| 9 | Folders and certificate | CONFIRMED | Five special-use folders; only `mail.mcptest.example` passes the name check |
| 10 | Forwarding the client address | CONFIRMED | With `login_trusted_networks` set to the add-on's address, failures from one client no longer delay others |

## Consequences for the spec

Ordered by importance.

1. **One attacker can disturb all users (sections 4.3, 6).** Dovecot delays logins per client address after failures, and all our logins come from one address. The third wrong password in a row already took 11 to 13 s, so one attacker within the planned limit of 5 failures per IP is probably enough. After seven, a *correct* SMTP login from the same address failed with 454 and a correct IMAP login took 15 s. Forwarding the client address solves this for IMAP and ManageSieve (question 10), with these conditions:
   - The administrator must add `login_trusted_networks` to `data/conf/dovecot/extra.conf`. Without it, Dovecot silently ignores the address in IMAP and the problem remains, so we also need a global limit on failed checks. ManageSieve answers `NO` to `XCLIENT` in that case; the add-on can use this to detect the missing setting and must not treat it as a failed login.
   - The add-on needs a fixed IP address, which section 3.2 rules out. Trusting the whole Docker network would let every container claim any address.
   - A trusted address may log in without TLS. The add-on must enforce TLS itself.
   - mailcow's ban rule 3 then sees the forwarded address, so netfilter can ban that client. This is useful for sign-ins. For tool calls it could ban an AI provider's address after a password is revoked, so forward the address only at sign-in.
   - SMTP failures still count against the add-on's address. IMAP is checked first, so only passwords that IMAP accepts reach SMTP.
2. **The ManageSieve check triggers the same delay (4.3).** Each successful sign-in includes one refused ManageSieve login. After the first refusal of a given password, the next login from our address took about 4 s; repeated refusals of the same password did not delay it. Each user has a different password, so expect the delay at every sign-in. A success resets it. `XCLIENT` avoids it for other clients (question 10). Keep ManageSieve last, after SMTP.
3. **The ManageSieve check must recognise an outage (4.3).** `NO (TRYLATER)` means temporary failure and must not count as "refused". Otherwise a main password passes during an outage.
4. **nginx needs an explicit 503 (3.3).** An absent container gives 502 and mailcow's "Preparing" page. The snippet needs `error_page 502 504 =503`. See question 5 for the tested version.
5. **Check the `From:` header ourselves (5.3).** Postfix checks only the envelope sender. A message with bob's address in the header was accepted and delivered. `send_message` must use the same address for both.
6. **`X-Real-IP` can be forged from private addresses (3.3, 6).** mailcow's nginx trusts `X-Forwarded-For` from private ranges. This matters for clients on the LAN or in other containers, and wherever Docker replaces the client address with its gateway address. Public clients connecting directly are not affected.
7. **Revocation can take longer than 5 minutes (2, 4.6).** The limit is 300 s from the first login, and later logins do not extend it. But during a php-fpm outage, Dovecot also accepts expired cache entries: a deleted app password still worked 330 s after its last use. A session opened before the deletion still worked 268 s after it, when new logins were already refused; we did not observe an end. So our 60 s idle limit for IMAP connections matters. Connections in constant use need a maximum age.
8. **IMAP and SMTP are revoked separately (4.6).** Each service has its own cache entry. SMTP can refuse a password that IMAP still accepts. Deleting the connection on the first rejection, as planned, is right.
9. **454 does not prove an outage (4.6, 5.3).** It also occurs under the delay in point 1. Treating it as temporary, as planned, is right. Say "try again", not "mailcow is down".
10. **The known gap can be described more precisely (4.3).** It affects mailboxes with ManageSieve disabled. The refusal looks the same as for an app password.
11. **CrowdSec or other log readers may count refusals (4.3, 6).** Dovecot logs `Password mismatch` and `auth failed` for a refused app password, too. mailcow's own ban rules ignore these lines. Other parsers may not; the address logged is the add-on's private one.
12. **Timeouts (5.4).** Under delay, single logins took up to 19 s. The planned 30 s is enough for one login but tight for a sign-in with three.

## Test setup and its limits

- Not started: SOGo, ClamAV, olefy, ACME, watchdog, ofelia, dockerapi, memcached, postfix-tlspol. netfilter was an inert container. Its ban rules were evaluated by running the source file `Regexes.py` over the recorded channel.
- php-fpm waits for dockerapi, so a stub answers. Deleting an app password makes no dockerapi call, so the stub does not affect question 7.
- The network has no internet access. DNS answers immediately with NXDOMAIN; on a real system the lookup of an absent container may take longer.
- Clients ran in containers on the mailcow network or on the host, all with private addresses. No request from a public address was tested, and no IPv6.
- One mailbox server without load. Accounts with 2FA were not tested.
- The mailcow API created everything `seed` needs; no direct database changes.

The clients were short Python scripts using sockets, run with
`docker run --rm -i --network mcptest_mailcow-network -v ... python:3.13-alpine python3 <script>`. In the transcripts, `C:` is the client, `S:` the server; `<redacted>` replaces the password or the base64 PLAIN response. Client address: `10.249.77.8` or `.9`.

Commands on the host use these definitions. `api-header` contains the API key.

```sh
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mcptest-nginx-mailcow-1)
web() { curl -sS --path-as-is --cacert /var/tmp/mcptest/ca.pem --resolve mail.mcptest.example:443:$IP "$@"; }
api() { web -H @/var/tmp/mcptest/api-header -H 'Content-Type: application/json' "$@"; }
U=https://mail.mcptest.example
```

## 1. Main-password detection: CONFIRMED

Client steps for each row, on a new connection to `dovecot:4190`: read the greeting, `STARTTLS`, TLS handshake with server name `mail.mcptest.example`, then `AUTHENTICATE "PLAIN" "<redacted>"`.

| Mailbox | Password | Expected | Response |
|---|---|---|---|
| alice | main | OK | `OK "Logged in."` |
| alice | `narrow` | refused | `NO "Authentication failed."` |
| alice | `imaponly` | | `NO "Authentication failed."` |
| alice | `broad` | OK | `OK "Logged in."` |
| alice | wrong | refused | `NO "Authentication failed."` |
| bob | main | refused (known gap) | `NO "Authentication failed."` |
| bob | `narrow` | | `NO "Authentication failed."` |

IMAP accepted the main passwords of both alice and bob. The responses for a wrong password, a narrow app password and bob's main password are identical.

## 2. Ban counting: CONFIRMED

```sh
docker exec mcptest-redis-mailcow-1 sh -c \
  'redis-cli -a "$REDISPASS" --no-auth-warning SUBSCRIBE F2B_CHANNEL'
```

The expectation needs one correction: Dovecot and Postfix publish **every** log line to this channel, including successful logins. What counts is whether a line matches one of netfilter's rules. Only rule 3 matched, always on a line of this form:

```
MAILCOWAUTH: Login failed for user alice@mcptest.example with service sieve from IP 10.249.77.8
```

| Attempt | php-fpm log | Matches a ban rule |
|---|---|---|
| Sieve: alice `narrow`, alice `imaponly`, bob main, bob `narrow` | `Login denied` | no |
| SMTP: alice `imaponly` | `Login denied` | no |
| Sieve, IMAP, SMTP: wrong password | `Login failed` | yes, once per attempt |
| IMAP: unknown mailbox | `Login failed` | yes |
| Sieve: same wrong password again after 4 s | `Login failed` | yes, again |
| All correct logins | `User auth` or `App auth` | no |

Refused but correct app passwords still produce these lines on the channel and in the Dovecot log:

```
auth-worker(157): ... lua(alice@mcptest.example,10.249.77.8,<...>): Password mismatch (SHA1 of given password: <redacted>)
managesieve-login: Disconnected: Connection closed (auth failed, 1 attempts in 7 secs): user=<alice@mcptest.example>, ...
```

### Login delay

Time per login, all from one client address:

```
  0.07s  baseline bob IMAP ok
  4.19s  denied #1: alice narrow on Sieve
  4.23s    then bob IMAP ok
  3.26s  denied #2: alice narrow on Sieve
  0.12s    then bob IMAP ok
  2.96s  wrong #1: alice IMAP
  4.13s    then bob IMAP ok
```

After denials #2 to #5, which repeated the same password, bob's login was fast (0.05 to 0.12 s). After each of five different wrong passwords, it took about 4.1 s.

Wrong passwords in a row, a new one each time:

```
  0.07s  baseline IMAP
  0.49s  baseline SMTP
  2.89s  wrong #1
  7.46s  wrong #2
 13.02s  wrong #3
 18.90s  wrong #4
 17.62s  wrong #5
 18.08s  wrong #6
 18.03s  wrong #7
 10.08s  bob SMTP, correct    454 4.7.0 Temporary authentication failure...
 15.33s  bob IMAP, correct    a1 OK
  0.07s  bob IMAP, correct    a1 OK
```

Postfix logged `Connection lost to authentication server` for bob. Likely explanation, not traced further: Dovecot's penalty reached about 15 s and Postfix stops waiting after 10 s.

## 3. SMTP AUTH: CONFIRMED

Client steps: TLS connection to `postfix:465`, `EHLO`, `AUTH PLAIN <redacted>`:

```
  S: 220 mail.mcptest.example ESMTP Postcow
  C: EHLO client.mcptest.example
  S: 250-mail.mcptest.example
  S: 250-PIPELINING
  S: 250-SIZE 104857600
  S: 250-ETRN
  S: 250-AUTH PLAIN LOGIN
  S: 250-AUTH=PLAIN LOGIN
  S: 250-ENHANCEDSTATUSCODES
  S: 250-8BITMIME
  S: 250 DSN
```

| Password (alice) | Response to `AUTH PLAIN` |
|---|---|
| `narrow`, main | `235 2.7.0 Authentication successful` |
| `imaponly`, wrong | `535 5.7.8 Error: authentication failed: (reason unavailable)` |

`SMTPUTF8` and `CHUNKING` are not offered (mailcow disables them).

## 4. Sender rules: CONFIRMED

Client steps: one session on `postfix:465`, `EHLO`, `AUTH PLAIN` as alice with `narrow`, then for each row `MAIL FROM`, `RCPT TO`, `DATA`:

| Envelope sender | `From:` header | Result |
|---|---|---|
| alice | same | 250, delivered |
| alice-alias | same | 250, delivered |
| bob | same | `553 5.7.1 <bob@mcptest.example>: Sender address rejected: not owned by user alice@mcptest.example` |
| x@example.com | same | 553, same reason |
| alice | **bob** | **250, delivered** |
| empty (`<>`) | alice | 250, delivered |
| alice+tag | same | 250, delivered |

The rejection comes in response to `RCPT TO`, not `MAIL FROM`.

Without authentication, on port 465 from a container on the network:

```
  C: MAIL FROM:<bob@mcptest.example>
  S: 250 2.1.0 Ok
  C: RCPT TO:<alice@mcptest.example>
  S: 250 2.1.5 Ok
  C: DATA
  S: 250 2.0.0 Ok: queued as 4E16295551
```

It was delivered to alice. An external recipient was accepted the same way. The bypass is real: `mynetworks = 127.0.0.0/8 10.249.77.0/24 [::1]/128`.

### No outbound mail

The test stack accepted `someone@example.com` and discarded the message; the queue was empty afterwards:

```
postfix/discard[446]: EBFA295551: to=<someone@example.com>, relay=none, ..., status=sent (mcptest-no-outbound-mail)
```

Also, a connection from the Postfix container to a public address fails with `Network is unreachable`.

## 5. nginx hook: CONFIRMED

Tested content of `data/conf/nginx/site.mailcow-mcp.custom`, which mailcow's `.gitignore` covers:

```nginx
location ~ ^/(mcp(/(authorize|signin|token|register|revoke))?|\.well-known/oauth-(protected-resource|authorization-server)/mcp)$ {
    resolver 127.0.0.11 valid=10s ipv6=off;
    set $mailcow_mcp http://mailcow-mcp:8080;
    proxy_pass $mailcow_mcp;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    error_page 502 504 =503 @mailcow_mcp_down;
}
location @mailcow_mcp_down { return 503; }
```

Activated with `nginx -t` and `nginx -s reload`. Requests with `web "$U/mcp"`, and `-H` for the headers below; the echo container returned what it received:

| Request | Received |
|---|---|
| `/mcp` and the five `/mcp/...` paths in the spec | unmodified |
| both `/.well-known/.../mcp` paths | unmodified |
| `/mcp/authorize?a=b%2Fc&u=https%3A%2F%2Fx.example%2Fy%3Fz` | unmodified, encoding kept |
| `POST /mcp` with a JSON body and `Authorization` | body and header unmodified |
| `/mcp/`, `/mcpx`, `/mcp.php`, `/.well-known/oauth-protected-resource` | not forwarded, mailcow's 404 page |

An earlier version with `location ^~ /mcp/` also passed `/mcp/` and `/mcp/a%2Fb//c` unmodified.

| Header sent | `X-Real-IP` received | `Host` received |
|---|---|---|
| none | `10.249.77.1` (the host, correct) | `mail.mcptest.example` |
| `X-Real-IP: 9.9.9.9` | `10.249.77.1` | `mail.mcptest.example` |
| `X-Forwarded-For: 9.9.9.9` | **`9.9.9.9`** | `mail.mcptest.example` |
| `Host: evil.example` | `10.249.77.1` | `evil.example` |

The last row confirms that the application must check `Host` itself. `/` returned 200 with the title "mail.mcptest.example - mail UI", and the API still answered. Streaming responses were not tested.

## 6. Add-on absent: REFUTED in part

```sh
docker rm -f mcptest-mailcow-mcp                 # the echo container
docker exec mcptest-nginx-mailcow-1 nginx -t
docker restart mcptest-nginx-mailcow-1
web -o /dev/null -w '%{http_code}\n' "$U/mcp"    # and the other paths
```

| Check | Result |
|---|---|
| `nginx -t` | successful |
| Restart of the nginx container | runs, no restart loop |
| `/` | 200, mailcow UI |
| Our paths, snippet without `error_page` | **502**, mailcow page "Preparing" |
| Our paths, snippet as in question 5 | 503 |
| Container running, port closed | 503 |
| Container started again, nginx not reloaded | 200 within about 2 s |

The 502 case, repeated with the snippet from question 5 minus its `error_page` line, then `nginx -t` (successful) and `nginx -s reload`:

```
502  /mcp  <title>Preparing
502  /mcp/token  <title>Preparing
502  /.well-known/oauth-protected-resource/mcp  <title>Preparing
502  /.well-known/oauth-authorization-server/mcp  <title>Preparing
200  /  <title>mail.mcptest.example - mail UI
[error] mailcow-mcp could not be resolved (3: Host not found), client: 10.249.77.1, ... "GET /mcp HTTP/2.0"
```

With the `error_page` line back and nginx restarted, the four paths returned 503 and `/` returned 200.

With a fixed name in `proxy_pass` instead of the variable, nginx does not accept the configuration:

```
nginx: [emerg] host not found in upstream "mailcow-mcp" in /etc/nginx/conf.d/mailcow-mcp.inc:3
```

So the variable is required.

## 7. Revocation: CONFIRMED

A temporary app password (IMAP and SMTP) was used once, deleted through the API 63 s later, then tried about every 15 s:

```sh
api "$U/api/v1/get/app-passwd/all/alice@mcptest.example" | jq '.[] | {id, name}'
api -d '[5]' "$U/api/v1/delete/app-passwd"    # 5 is the id
# {"type":"success","msg":["app_passwd_removed","5"]}
```

Client steps per attempt: a new TLS connection to `dovecot:993` and `a1 LOGIN alice@mcptest.example <redacted>`; a new one to `postfix:465`, `EHLO` and `AUTH PLAIN <redacted>`. One IMAP session (`SELECT INBOX`) and one authenticated SMTP session were opened before the deletion and kept open.

```
  IMAP new login:  63s after first login,   0s after deletion: a1 OK
  ...
  IMAP new login: 292s after first login, 228s after deletion: a1 OK
  SMTP new login: 292s after first login, 229s after deletion: 235 2.7.0 Authentication successful
  IMAP new login: 310s after first login, 246s after deletion: a1 NO [AUTHENTICATIONFAILED] Authentication failed.
  SMTP new login: 317s after first login, 253s after deletion: 535 5.7.8 Error: authentication failed: (reason unavailable)
```

- The 300 s run from the first login. Repeated logins do not extend them.
- A second password had only been used for IMAP. After deletion, IMAP still accepted it and SMTP refused it at once.
- Open sessions survive. 268 s after deletion, and after new logins were refused, the open IMAP session answered `NOOP`, `FETCH` and `STATUS`, and the open SMTP session sent a message.

Exact IMAP response for a rejected password: `NO [AUTHENTICATIONFAILED] Authentication failed.`

## 8. Outage signals: CONFIRMED

```sh
docker stop mcptest-php-fpm-mailcow-1
# one login per row, on a new connection, with the client steps of questions 1 and 7
docker start mcptest-php-fpm-mailcow-1
```

"Cached" means the same password was used for the same service shortly before the stop.

| Login | Time | Response |
|---|---|---|
| IMAP, cached | 0.1 s | `OK` |
| IMAP, not cached, correct or wrong password | 2 to 6 s | `NO [UNAVAILABLE] Temporary authentication failure. [242f07323e53:2026-12-23 17:28:00]` |
| SMTP, not cached, correct or wrong password | 10 s | `454 4.7.0 Temporary authentication failure: Connection lost to authentication server` |
| ManageSieve, not cached | 5 s | `NO (TRYLATER) "Temporary authentication failure. [242f07323e53:2026-12-23 17:35:01]"` |
| ManageSieve, `broad`, last used 16 min earlier | 15 s | `OK "Logged in."` |
| IMAP, app password deleted, last used 330 s earlier | 3 s | `OK` |

| | Rejected | Outage |
|---|---|---|
| IMAP | `[AUTHENTICATIONFAILED]` | `[UNAVAILABLE]` |
| SMTP | `535 5.7.8` | `454 4.7.0` |
| ManageSieve | `NO` without a code | `NO (TRYLATER)` |

The last two rows of the first table show the effect of consequence 7. mailcow does this on purpose: `passwd-verify.lua` says that an internal failure keeps the cache entry "even if the TTL has expired". Once php-fpm was back, the deleted password was rejected.

During the outage mailcow's `/` returned 502, while our paths still worked.

## 9. Folders and certificate: CONFIRMED

New mailbox after `up` and `seed`, first login:

```
  C: b1 LIST "" "*" RETURN (SPECIAL-USE SUBSCRIBED)
  S: * LIST (\Subscribed \Trash) "/" Trash
  S: * LIST (\Subscribed \Archive) "/" Archive
  S: * LIST (\Subscribed \Sent) "/" Sent
  S: * LIST (\Subscribed \Drafts) "/" Drafts
  S: * LIST (\Subscribed \Junk) "/" Junk
  S: * LIST () "/" INBOX
  C: b2 NAMESPACE
  S: * NAMESPACE (("" "/")) (("Shared/" "/")) NIL
```

A plain `LIST "" "*"` also returns the special-use flags. mailcow's configuration assigns these flags to many more names, for example `Papierkorb` and `Deleted Items`, so a role can have several folders. Shared mailboxes appear under `Shared/`.

`CAPABILITY` after login:

```
IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE SORT SORT=DISPLAY THREAD=REFERENCES THREAD=REFS
THREAD=ORDEREDSUBJECT MULTIAPPEND URL-PARTIAL CATENATE UNSELECT CHILDREN NAMESPACE UIDPLUS LIST-EXTENDED
I18NLEVEL=1 CONDSTORE QRESYNC ESEARCH ESORT SEARCHRES WITHIN CONTEXT=SEARCH LIST-STATUS BINARY MOVE
SNIPPET=FUZZY PREVIEW=FUZZY PREVIEW STATUS=SIZE SAVEDATE LITERAL+ NOTIFY METADATA SPECIAL-USE
COMPRESS=DEFLATE QUOTA ACL RIGHTS=texk
```

`MOVE`, `UIDPLUS`, `SORT`, `THREAD=REFERENCES` and `LIST-STATUS` are available. Before login on port 143: `STARTTLS LOGINDISABLED`.

Certificate check with the test CA, from the host:

```sh
openssl s_client -connect 10.249.77.250:993 -CAfile /var/tmp/mcptest/ca.pem \
  -verify_hostname mail.mcptest.example </dev/null
# Verify return code: 0 (ok)
# with -verify_hostname dovecot: Verify return code: 62 (hostname mismatch)
# ManageSieve: -connect 10.249.77.250:4190 -starttls sieve; SMTP: -connect 10.249.77.253:465
```

The same check from a Python client on the network, with `ssl.create_default_context(cafile="/ca.pem")` and `wrap_socket(..., server_hostname=<server name>)`:

| Connection | Server name | Result |
|---|---|---|
| `dovecot:993`, `postfix:465` | `mail.mcptest.example` | OK, TLS 1.3 |
| `dovecot:993` | `dovecot` | `Hostname mismatch, certificate is not valid for 'dovecot'.` |
| `postfix:465` | `postfix` | `Hostname mismatch, certificate is not valid for 'postfix'.` |

ManageSieve after `STARTTLS` also passed with `mail.mcptest.example`.

## 10. Forwarding the client address: CONFIRMED

First found by the project controller, repeated here with a separate client. The add-on is played by a container with the fixed address `10.249.77.77` (`docker run --ip`).

```sh
echo "login_trusted_networks = 10.249.77.77" > /var/tmp/mcptest/mailcow/data/conf/dovecot/extra.conf
docker exec mcptest-dovecot-mailcow-1 doveadm reload
```

IMAP, after the TLS handshake and before `LOGIN`:

```
  C: i ID ("x-originating-ip" "203.0.113.7" "x-originating-port" "40000")
  S: * ID ("name" "Dovecot")
  S: i OK ID completed.
```

Six different wrong passwords for alice with address `203.0.113.7`, then correct logins for bob with address `198.51.100.20`:

| | Setting missing | Setting present |
|---|---|---|
| Wrong attempts 1 to 6 | 3, 7, 11, 18, 18, 19 s | 4, 8, 11, 18, 18, 18 s |
| bob SMTP, correct | not measured here (question 2: 454 after seven) | 235 in 0.5 s |
| bob IMAP, correct | **15.3 s** | **0.08 s** |

mailcow logs the forwarded address, and netfilter's rule 3 matches the line:

```
MAILCOWAUTH: Login failed for user alice@mcptest.example with service imap from IP 203.0.113.7
```

Postfix logins still appear with `10.249.77.77`.

**a) ManageSieve: works the same way**, with `XCLIENT` after `STARTTLS` and before `AUTHENTICATE`:

```
  C: XCLIENT ADDR=203.0.113.7 PORT=40000
  S: OK "Updated"
```

After one refused `narrow` login and six wrong passwords from `203.0.113.7`, correct logins for the other address took 0.19 s (ManageSieve) and 0.12 s (IMAP), and SMTP took 0.19 s. mailcow logged `203.0.113.7`. The attempts from `203.0.113.7` took about 18 s from the first one, because that address was still penalised from the IMAP test. So the delay is shared between IMAP and ManageSieve, and its build-up through ManageSieve alone was not measured.

**b) Untrusted container (`10.249.77.78`): the claimed address is not accepted.** IMAP still answers `ID` with `OK`, but mailcow logged `10.249.77.78` for all attempts, and bob's correct login took 16.3 s after six wrong ones. ManageSieve answers `NO "You are not from trusted IP"`.

**c) Setting missing: logins work, the address is ignored.** IMAP gives no sign of this: `ID` returns `OK`, mailcow logs `10.249.77.77`. ManageSieve answers `NO "You are not from trusted IP"`, and `AUTHENTICATE` on the same connection still succeeds.

**d) The setting allows logins without TLS** from the trusted address:

| Client | IMAP on port 143 | ManageSieve without `STARTTLS` |
|---|---|---|
| Trusted `.77` | `AUTH=PLAIN AUTH=LOGIN` offered, login `OK` | `OK "Logged in."` |
| Untrusted `.78` | `LOGINDISABLED`, `NO [PRIVACYREQUIRED]` | `NO "Plaintext authentication disabled."` |
| `.77`, setting missing | same as untrusted | same as untrusted |

Afterwards `extra.conf` was removed (it did not exist before) and Dovecot reloaded; `doveconf login_trusted_networks` is empty again. Only IPv4 and documentation addresses were tested.
