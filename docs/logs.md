# Reading the logs

The add-on writes one line of JSON for each event. Passwords, tokens, subjects, folder names, search terms, recipients, mail text and the names and texts of filters are never logged. Nor are the names, addresses and IDs of contacts, or the names of address books, or anything about appointments and calendars. **Mailbox and IP addresses are:** they are personal data, so remove them before you post a log in public.

```json
{"event":"signin_failed","ip":"203.0.113.7","mailbox":"user@example.org","reason":"bad_credentials","time":"2026-12-24T10:15:02.113Z"}
```

Run this in your mailcow directory, once in every new shell. All commands below use it, and work in bash and zsh. `jq` is there already, because mailcow needs it.

```bash
WAY=$(docker compose config --services | grep -x mailcow-mcp-gate || echo mailcow-mcp)
ADDRESS=$(docker compose config --format json | jq -r --arg way "$WAY" '.services[$way].networks["mailcow-network"].ipv4_address // empty')
ADDRESS6=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "$(docker compose ps -aq "$WAY")" | grep :)
mcplog() { docker compose logs --no-log-prefix --since "${1:-24h}" mailcow-mcp | jq -cR 'fromjson?'; }
gatelog() { docker compose logs --no-log-prefix --since "${1:-24h}" mailcow-mcp-gate | jq -cR 'fromjson?'; }
fromaddon() {
  if [ -z "$ADDRESS" ]; then echo "STOP: ADDRESS is empty, so nothing can be found" >&2; return 1; fi
  if [ "$WAY" = mailcow-mcp-gate ]; then PROXY="postfix/smtps-haproxy/smtpd["; else PROXY="[$ADDRESS]"; fi
  grep -F -e "$PROXY" -e "[$ADDRESS]" -e "rip=$ADDRESS," -e "[${ADDRESS6:-none}]" -e "rip=${ADDRESS6:-none},"
}
echo "IPv4: ${ADDRESS:-STOP, not found}   IPv6: ${ADDRESS6:-none, or the container is stopped}"
```

These are the addresses in mailcow's network: those of [the gate](../README.md#architecture), or, without a gate, those of the add-on. The IPv4 address comes from the Compose files, so it is there while the containers are stopped, too. If the service is not in the files any more, set it yourself: `ADDRESS=172.22.1.211`. The IPv6 address is only known while the container runs, and can change at each start.

`mcplog` shows the add-on's log of the last 24 hours, `gatelog` that of the gate. `mcplog 7d` is not possible: use hours, such as `mcplog 168h`. Docker keeps 30 MB of each log, and deletes it when the container is replaced, for example by an update.

## Every day

**1. The overview.** How often did what happen?

```bash
mcplog | jq -r '[.event, .outcome // .reason // empty] | join(" ")' | sort | uniq -c | sort -rn
```

A normal day:

```
    212 tool_call ok
     31 connection_refreshed
      4 token_rejected token_invalid
      2 tool_call not_found
      1 signin_ok
      1 connection_created
      1 client_registered
```

**2. New connections.** Do you know all of them?

```bash
mcplog | jq -c 'select(.event == "connection_created") | {time, mailbox, permission, filters, contacts, contacts_write, contacts_write_address, contacts_write_delete, calendar, calendar_shared, calendar_invite, client, connection}'
```

`client` is the host that published the application's description, or `unverified` if the application registered itself. Neither proves who it is. `filters` says whether the application may manage filters, `contacts` whether it may read contacts. `contacts_write`, `contacts_write_address` and `contacts_write_delete` are `true` or `false`: whether it may write contacts, change or remove an existing e-mail address, and delete a contact. They never say which contacts. `calendar` is `no`, `read` or `write`; `calendar_shared` and `calendar_invite` are `true` or `false`: whether it may write into calendars of others, and invite people.

**3. Failed sign-ins,** by address and reason:

```bash
mcplog | jq -r 'select(.event == "signin_failed") | [.ip, .reason, .mailbox] | join(" ")' | sort | uniq -c | sort -rn
```

A few are normal. Many `bad_credentials` from one address: somebody guesses passwords. Check that netfilter reacts, see [below](#compare-with-mailcows-own-logs).

**4. Tool calls that failed:**

```bash
mcplog | jq -r 'select(.event == "tool_call" and .outcome != "ok") | [.outcome, .tool, .mailbox] | join(" ")' | sort | uniq -c | sort -rn
```

**5. Sent mails** by mailbox. Is the number plausible?

```bash
mcplog | jq -r 'select(.event == "tool_call" and .tool == "send_message" and .recipient_count) | [.mailbox, .recipient_count] | join(" ")' |
  awk '{ mails[$1]++; to[$1] += $2 } END { for (m in mails) print mails[m], "mails to", to[m], "recipients:", m }' | sort -rn
```

**6. Changes to filters.** Filters stay when the access ends, so look at each of them:

```bash
mcplog | jq -c 'select(.event == "tool_call" and (.tool // "" | test("^((put|activate|delete|rename)_sieve_script|take_over_sogo_rules)$"))) | {time, mailbox, tool, outcome, connection}'
```

`ok` and `uncertain` are changes, `filter_refused` is an attempt. **If `filter_refused` repeats, ask the user:** a mail may have told the AI to set up a forwarding. The log does not say what a filter contains. The user sees that [in mailcow](troubleshooting.md#a-filter-that-nobody-wants-any-more).

**7. Searches for contacts** by connection in the last 24 hours. More than 30 are unusual: an AI may be reading out an address book, perhaps because a mail told it to. Ask the user.

```bash
# Searches for contacts by connection in the last 24 hours. More than 30 are unusual.
docker compose logs --no-log-prefix --since 24h mailcow-mcp |
  jq -rR 'fromjson? | select(.event == "tool_call" and .tool == "find_contacts") | "\(.connection) \(.mailbox)"' |
  sort | uniq -c | sort -rn
```

This command was tried with a made-up log only, not yet against a live mailcow.

**8. Changes to contacts.** Many writes by one connection can mean that an AI is editing the address book under a hostile instruction. Ask the user.

```bash
mcplog | jq -c 'select(.event == "tool_call" and (.tool // "" | test("^(create|update|delete)_contact$"))) | {time, mailbox, tool, outcome, connection}'
```

`ok` is a call that succeeded, `uncertain` one that may have changed something. Not every `ok` changed something: deleting a contact that is already gone, or an update that changes nothing, is `ok`, too. `address_change_forbidden` is an attempt to change an address without the right: **if it repeats, ask the user,** a mail may have told the AI to redirect mail. No names, addresses or IDs of contacts are logged.

**9. Changes to appointments.** Many by one connection can mean that an AI fills or empties a calendar under a hostile instruction. Ask the user.

```bash
mcplog | jq -c 'select(.event == "tool_call" and (.tool // "" | test("^(create|change|delete)_event$"))) | {time, mailbox, tool, outcome, count, connection}'
```

`ok` with `count` 1 is a change, with 0 nothing had to be changed. `uncertain` may have changed something. `change_limit` means that the limit of 30 changes per hour or 100 per day was reached. **If it repeats, ask the user.** This limit is kept in memory only, so a restart of the add-on begins again at zero. The log does not say which appointment it was, nor whether the calendar belongs to somebody else.

**10. Changes to many messages.** A `count` above 50 can only come from a [selection](../README.md#many-messages-at-once). Check that the user wanted it: a mail may have told the AI to move or delete mail.

```bash
mcplog | jq -c 'select(.event == "tool_call" and (.tool // "" | test("^(set_flags|set_labels|move_messages|trash_messages)$")) and .count > 50) | {time, mailbox, tool, outcome, count, connection}'
```

The line has the number of changed messages, never their IDs, addresses, subjects or folders. There is no event of its own for it. `too_many_this_hour` means that the limit of 5,000 changed messages per mailbox and hour stopped a call: **if it repeats, ask the user.**

**11. Hosts on the internet,** only with the gate. The add-on reaches the internet only to fetch the descriptions of AI applications, and the gate writes down each host that it has connected to:

```bash
gatelog | jq -r 'select(.event == "gate_connected") | .client' | sort | uniq -c | sort -rn
```

Do you know all of them? **An unknown host is an alarm:** somebody who has taken over the add-on may be sending data there. They cannot change these lines, but can push old ones out with many new ones.

Names that do not resolve or are not public are not in this list. The gate only counts them, and data can leave inside such names, too. This shows how many there were:

```bash
gatelog | jq -r 'select(.target == "internet" or .reason == "address_refused") | [.time, .event, .count] | join(" ")'
```

A few are normal. **Many `gate_unreachable` with `internet`, or many `address_refused`, are an alarm, too.**

There is a harmless reason for both: anybody can start a sign-in with an application of their own, and the add-on then tries to fetch its description. Look for a request for `/mcp/authorize` in nginx's log at the same moment.

- **There is none:** a strong alarm.
- **There is one:** the harmless reason is more likely, but this proves nothing. An attacker can send such a request from outside, and it does not show the host. A line `client_document_fetched` in `mcplog` proves nothing either: it comes from the add-on itself.
- **The host comes back again and again, or gets many connections:** it stays suspicious, whatever nginx shows.

If in doubt, stop the add-on, but do not remove it. Save the logs before they are gone, and [compare them](#compare-with-mailcows-own-logs):

```bash
docker compose stop mailcow-mcp
(umask 077; for NAME in mailcow-mcp-gate nginx-mailcow dovecot-mailcow postfix-mailcow; do
  docker compose logs --no-log-prefix "$NAME" > "/root/$NAME-$(date +%F-%H%M%S).log"
done)
```

A stopped add-on comes back with `docker compose up -d`, also through an update of mailcow. If the suspicion stays, take it out of the Compose files, as in [Uninstalling](../README.md#uninstalling), but keep its volumes until you have looked into it.

**12. Memory and restarts:**

```bash
for ID in $(docker compose ps -aq mailcow-mcp "$WAY"); do
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' "$ID"
  docker inspect -f 'restarts={{.RestartCount}} killed_for_memory={{.State.OOMKilled}} since={{.State.StartedAt}}' "$ID"
done
mcplog | jq -c 'select(.event == "started" or .event == "stopped" or .event == "internal_error")'
gatelog | jq -c 'select(.event != "gate_connected")'
```

For the add-on, about 70 MB are normal when idle, up to about 400 MB under load. The limit is 768 MB. The gate needs about 15 MB, up to about 50 MB in our long tests. Its limit is 512 MB. `restarts=0` is normal. A `started` without a `stopped` before it means that the add-on crashed or was killed. For the gate, these are `gate_started` and `gate_stopped`. Without a gate, leave out the last command.

## When something looks wrong

**Follow one connection** from the sign-in to its end, with the ID from `connection`:

```bash
mcplog 168h | grep -F '0123456789abcdef0123456789abcdef'
```

**Refresh tokens that were used twice:**

```bash
mcplog | jq -c 'select(.reason == "refresh_repeated" or .reason == "refresh_reused")'
```

`refresh_repeated` now and then is harmless: two windows of one application refreshed at the same moment. If it repeats for one connection, or if `refresh_reused` ends it, somebody else may have the token. Ask the user, and let them delete the app password if in doubt.

**Refused requests,** by reason and address:

```bash
mcplog | jq -r 'select(.event == "request_rejected" or .event == "oauth_rejected" or .event == "token_rejected") | [.event, .reason, .ip // "-"] | join(" ")' | sort | uniq -c | sort -rn
```

## All events

| Event | Meaning | What to do |
|---|---|---|
| `started`, `stopped` | The add-on started, with its settings, or stopped in good order. `gate` says whether it has a gate, `allow_contacts` whether users can allow reading contacts, `allow_contact_write` whether they can allow changing them. Both are `false` without a gate. `allow_forward`, `allow_delete` and `allow_shared` show the settings `MCP_ALLOW_FILTER_FORWARD`, `MCP_ALLOW_FILTER_DELETE` and `MCP_ALLOW_SHARED_FOLDERS`: whether the box for that [critical right](../README.md#critical-rights) may be offered. `allow_calendar` is `no`, `read` or `write`, and `no` without a gate; `allow_calendar_shared` and `allow_calendar_invite` show their settings | |
| `signin_ok`, `connection_created` | A user connected an application. `filters`, `contacts`, the three `contacts_write...` fields and the three `calendar...` fields say what it may do besides its level | Check that you know it |
| `calendar_inactive` | `MCP_ALLOW_CALENDAR` is set, but calendars stay off, at the start. `no_gate`: there is no gate | [Switch to the gate](../README.md#switching-to-the-gate), or remove the setting |
| `contacts_inactive` | Contacts, or writing them, are allowed by a setting but stay off, at the start. `no_gate`: there is no gate. `write_without_contacts`: `MCP_ALLOW_CONTACT_WRITE` is set, but contacts are not active | [Switch to the gate](../README.md#switching-to-the-gate) or [contacts on](../README.md#switching-contacts-on), or remove the setting |
| `connection_refreshed` | An application renewed its access, about once an hour in use | |
| `connection_ended` | A connection was deleted. `credentials_rejected`: the app password was deleted. `revoked`: disconnected in the application. `expired`: not used for long. `refresh_reused`, `code_reused`: a token was used twice | For the last two, ask the user |
| `signin_failed` | A sign-in was refused | See above |
| `tool_call` | The AI used a tool, see `outcome`. `count` is a number, for a change the number of messages changed, for `select_messages` the number selected, for `find_events` the events found, for a change to an appointment 1 or 0 | |
| `forwarding_added` | A change added forwardings to a script (put, activate or take over). `count` is their number, **never an address**. It counts additions to a script, not forwardings that run: an inactive script is logged when stored, and again when activated, unless the script that was active until then already forwards to the same address. Activating `sogo` is never logged. **If the result of storing or activating is `uncertain`, there is no such line,** only the `tool_call` | Ask the user whether they wanted it |
| `client_registered`, `client_document_fetched` | An application introduced itself | |
| `client_document_refused`, `oauth_rejected` | An application made a mistake, or somebody tries things out | Watch if there are many |
| `token_rejected` | An expired or unknown token. Normal now and then | **Do not ban the address** |
| `request_rejected` | A malformed or refused request, or too many at once (`server_busy`) | Watch if there are many |
| `storage_limit_reached` | More than 1,000 unused registrations or sign-ins. Somebody floods the add-on | CrowdSec or a firewall |
| `forwarding_inactive` | Dovecot does not trust the add-on, so netfilter bans nobody | [Troubleshooting](troubleshooting.md) |
| `purge_incomplete` | Expired data could not be removed yet | Watch if it repeats |
| `internal_error` | A fault of the add-on | Please report it with this line |

**The gate** has a log of its own, with six events. Many refusals of one kind become one line a minute, with their number in `count`:

| Event | Meaning | What to do |
|---|---|---|
| `gate_started`, `gate_stopped` | The gate started, or stopped in good order | |
| `gate_connected` | It connected the add-on with a host on the internet, see `client` | See [Every day](#every-day) |
| `gate_refused` | It refused a connection. `address_refused`: the host is not public. `request_malformed`: the add-on asked in a wrong way. `wrong_side`: a container used a port that is not for it. `busy`: too many at once | The first two can come from anybody who starts a sign-in with an invented address. **Many `address_refused` are an alarm,** see [every day](#every-day). **`wrong_side` is never normal:** find out which container it is |
| `gate_unreachable` | A target did not answer, see `target`: `addon`, `dovecot`, `postfix`, `nginx` (only for contacts and calendars) or `internet` | Normal during a restart. `internet` can also be a wrong host in somebody's sign-in. **Many of these are an alarm,** see [every day](#every-day) |
| `internal_error` | A fault of the gate | Please report it with this line |

The outcomes of `tool_call` and all reasons are listed in section 6 of the [design](superpowers/specs/2026-12-23-mailcow-mcp-design.md). Most explain themselves. `uncertain` means that a mail may have been sent, or a change made. `too_many_this_hour` means that the hourly limit for changes through selections was reached, and nothing was done. `change_limit` means that the limit of 30 changes per hour or 100 per day in the calendars of a mailbox was reached, and nothing was done; a restart of the add-on begins again at zero. `permission_denied` means that an AI tried something that the user had not allowed. `filter_refused` means that a filter contained something that is not allowed, `script_exists` that a filter with this name was there already, and `sieve_not_allowed` that Sieve was taken from the app password or the mailbox. `dav_not_allowed` means the same for DAV and contacts, and `contacts_unavailable` that the server offers no contacts for this mailbox. Writing contacts has four outcomes of its own: `not_writable`, the contact is in no address book of the user's own, or this card cannot be changed here because of its unusual file name; `address_change_forbidden`, an existing e-mail address would have changed without the right, so nothing was written; `conflict`, the contact changed while the add-on was writing it or exists already, so nothing was written; `rejected`, SOGo forbade the write.

**Tools for calendars** have these outcomes of their own:

| Outcome | Meaning |
|---|---|
| `calendar_not_allowed` | DAV was taken from the app password or the mailbox |
| `calendar_unavailable` | The server offers no calendar for this mailbox |
| `changed_meanwhile` | The appointment is not as the AI had read it. Nothing was written |
| `scope_needed` | The AI did not say whether it means one time of a series or all. Nothing was written |
| `series_has_exceptions` | The times of the whole series cannot be changed because it has exceptions. Nothing was written |
| `has_participants` | The appointment has participants or an organizer, so SOGo could send mail. Nothing was written. **If it repeats, ask the user** |
| `unsupported_event` | The appointment, or the change, has a form that cannot be written safely. Nothing was written |
| `foreign_calendar` | The calendar belongs to somebody else, and the connection lacks the right for that. Nothing was written |

`not_writable` and `rejected` occur for calendars, too: the user may only read the calendar, or SOGo forbade the change. At a sign-in with **Read calendars**, the reasons are the same as for contacts, `dav_not_allowed` and `contacts_unavailable`.

## Compare with mailcow's own logs

**If somebody took over the add-on, its own log would be worthless.** The logs of the gate, Dovecot and Postfix would not: the add-on cannot change them. It can only fill the gate's log with invented hosts until old lines are gone. Compare daily during a test, later from time to time, and whenever something is strange.

**An unexpected line is an alarm. But if there is none, that does not prove that all is well.** Whoever controls the container can hide its address: Dovecot logs the address that the container reports, because of `login_trusted_networks`. Some ports of Postfix (10025, 10465 and 10587) also accept a reported address. With the gate, the add-on reaches only 10465, and the gate itself writes the address there. Without it, the add-on could choose one. And an IPv6 address from before the last start is not found. If you suspect a break-in, do not rely on these commands.

**Run the first block of this page before you stop the containers.** Afterwards the IPv6 address cannot be found out.

**Mailboxes that the add-on opened,** according to Dovecot:

```bash
docker compose logs --no-log-prefix --since 24h dovecot-mailcow | fromaddon | grep -o 'Login: user=<[^>]*>' | sort | uniq -c
```

There must be no mailbox whose owner has not connected an application. These are the sign-ins for tool calls. When a user signs in on the page, Dovecot logs the user's address instead. Each call of a tool for filters signs in once more, with ManageSieve.

**Mails that the add-on sent,** according to Postfix:

```bash
docker compose logs --no-log-prefix --since 24h postfix-mailcow | grep -F "client=" | fromaddon | grep -o 'sasl_username=.*' | sort | uniq -c
```

The numbers must match those of "sent mails" above. With the gate, Postfix logs these mails with `postfix/smtps-haproxy/smtpd` and the add-on's address in its own network, `10.222.211.x`. If another proxy of yours uses port 10465, its mails are counted, too.

**Mails without a sign-in.** The add-on always signs in, so this must show nothing. **If it shows a line, treat mailcow as taken over:** stop the add-on, keep the logs, and change the passwords. If it shows nothing, that is no proof of the opposite.

```bash
docker compose logs --no-log-prefix --since 24h postfix-mailcow | grep -F ": client=" | fromaddon | grep -v sasl_username=
```

**If the containers are stopped and your mailcow uses IPv6,** also look at all IPv6 addresses of mailcow's network. With mailcow's default they begin with `fd4d:6169:6c63:6f77:`. Lines of mailcow's other containers can be among them:

```bash
docker compose logs --no-log-prefix --since 24h postfix-mailcow | grep -F ": client=" | grep -F "[fd4d:6169:6c63:6f77:" | grep -v sasl_username=
```

**netfilter's view** of wrong passwords:

```bash
docker compose logs --no-log-prefix --since 24h netfilter-mailcow | grep -E 'matched rule id|more attempts|Banning'
```

For each `signin_failed` with `bad_credentials` there must be a line `<address> matched rule id ...` with the same address. After 10 (mailcow's default), `Banning <address> for ... minutes` follows. If it is the address of the first block instead, Dovecot does not trust the add-on. Such lines without a `signin_failed` are harmless: they come when an app password was deleted that an application still uses, with the gate also with an address `10.222.211.x`. netfilter does not ban private addresses.

**nginx** logs all requests, those of the sign-in pages without the part after the `?`:

```bash
docker compose logs --no-log-prefix --since 24h nginx-mailcow | grep -E '"(GET|POST|HEAD|OPTIONS|DELETE) [^" ]*/mcp' | awk '{ print $1, $9 }' | sort | uniq -c | sort -rn | head
```

This shows how often each address got which status. 401 is normal at the start of each connection.

**With contacts or calendars, nginx's own log names people.** The add-on reads and writes SOGo through nginx, so nginx logs the path of each request, also of each write (`PUT` and `DELETE`). **The path has the mailbox, and for one contact also the name of the card. In the address list of the domain, that name is the address of a person.** For calendars, the path has the mailbox, the name of the calendar and, for one appointment, the name of its file, but no title. mailcow logs the same for every phone that syncs contacts or calendars. So remove these lines, too, before you post a log in public.

The add-on names itself in each request. This shows its requests. It has not yet been run against a live mailcow:

```bash
docker compose logs --no-log-prefix --since 24h nginx-mailcow | grep -F '"mailcow-mcp/'
```

**Refused sign-ins that are normal.** To recognise a main password, the add-on tries Sieve and POP3 at each sign-in; with **Manage filters** ticked, Sieve has to work and only POP3 is meant to fail. For a good app password, mailcow refuses these and logs `Login denied for user ... with service sieve` or `... pop3`, with the user's address. netfilter does not count these lines, only `Login failed`.

## Which lines are for CrowdSec and netfilter

| Line | Use for bans? |
|---|---|
| `signin_failed` with `bad_credentials` | **Yes.** The address is that of a person. netfilter gets the same from mailcow, CrowdSec from this log |
| `signin_failed` with another reason | No. An outage or a mistake |
| `token_rejected`, `oauth_rejected`, `request_rejected`, `client_registered` | **No.** The address often belongs to an AI provider and stands for all of its users |
| everything else | No address, or nothing to ban |

The supplied scenario for CrowdSec, `local/mailcow-mcp-bf`, counts only the first line. netfilter does not read the add-on's log. It reacts to mailcow's own message about the wrong password.

**CrowdSec also reads nginx's log,** and there its general scenarios can ban an AI provider for normal refusals, such as a few expired tokens. The optional file `mailcow-mcp-ai-providers.yaml` prevents that. On the other hand, the scenario `http-generic-403-bf` from CrowdSec's hub bans after about seven wrong passwords on the sign-in page, earlier than ours.
