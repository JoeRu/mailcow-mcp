# Troubleshooting

Look at the logs first: `docker compose logs --no-log-prefix --since 10m mailcow-mcp mailcow-mcp-gate`. The events are explained in [logs.md](logs.md). `$PROJECT` and other variables are those of [step 1 of the installation](../README.md#1-get-the-files-and-note-your-values). If you have the add-on [without the gate](../README.md#without-the-gate-for-docker-older-than-28), leave out `mailcow-mcp-gate` in all commands. With it, `ps` and `logs` only say `no such service: mailcow-mcp-gate`, and show nothing of the add-on either.

## Installation and operation

| Problem | Likely cause and solution |
|---|---|
| mailcow does not start | `docker compose rm -sf mailcow-mcp mailcow-mcp-gate`, take the lines `include:` and `- docker-compose.mailcow-mcp.yml` out of `docker-compose.override.yml`, then `docker compose up -d`. Without the gate, take out the service and the two volumes |
| "unknown gateway mode isolated" | Docker is older than 28, perhaps after going back to an older version. Seen with Docker 27. Until you have solved this, mailcow does not start either: see the line above. Docker 26 creates the network without a message, but not isolated: a container in it reached SSH and other services of the host. Docker 24 and 25 were not tried. `docker version` shows yours, under **Server**. Update it, or use the add-on [without the gate](../README.md#without-the-gate-for-docker-older-than-28) |
| "Pool overlaps with other one on this address space" | Another Docker network uses the subnet of the add-on. Choose a free one as in [step 2 of the installation](../README.md#2-check-the-network-the-image-and-the-address), set `MCP_INNER_NETWORK`, then `docker compose up -d mailcow-mcp` |
| "Additional property include is not allowed", or "no such service: mailcow-mcp" although the files are there | Docker Compose is older than 2.20.3: `docker compose version`. With the first message, mailcow does not start either. Seen with 2.17.3; 2.19.1 ignores the `include` without a message. Update Compose, or take the lines of the `include` out of `docker-compose.override.yml` and use the add-on [without the gate](../README.md#without-the-gate-for-docker-older-than-28) |
| "conflicts with imported resource" | The service `mailcow-mcp` is in `docker-compose.override.yml` and in `docker-compose.mailcow-mcp.yml`. Take it out of the first, with its two volumes. Newer versions of Compose do not complain, but then the add-on is still in mailcow's network: the networks in [step 7](../README.md#7-verify) show that |
| "Address already in use" at the start | If you are switching to the gate, the old container still has the address: `docker compose rm -sf mailcow-mcp`, then start again. Otherwise another container has it. Choose another one as in step 2 of the installation, set `MCP_IPV4_ADDRESS`, and change `extra.conf` |
| `mailcow-mcp` restarts again and again | The log names a wrong setting in one line, such as `mailcow-mcp: MCP_MAX_PERMISSION must be read, organise or send` |
| `mailcow-mcp-gate` restarts again and again, or is not `healthy` | Its log says why in one line. `No module named mailcow_mcp.gate`: the line `image:` names a version older than 0.4.0. `MCP_GATE_ADDRESS is not an address of this container`: run `docker compose up -d mailcow-mcp`. If it does not help, open an issue with this line |
| Dovecot does not start | Mistake in `extra.conf`. Restore your backup, then `docker compose up -d dovecot-mailcow` |
| nginx does not start | Remove `site.mailcow-mcp.custom` and `mailcow-mcp.conf` from `data/conf/nginx/`, then `docker compose restart nginx-mailcow` |
| 503 at `/mcp` | The add-on or its gate is not running. If both run, the gate cannot reach the add-on: look for `gate_unreachable` with `addon` in its log. Right after switching to the gate, with both containers `healthy`, this means the host drops traffic inside the isolated network — almost always a strict reverse-path filter together with `net.bridge.bridge-nf-call-iptables=1`; the [network check](../README.md#2-check-the-network-the-image-and-the-address) now catches this before you switch. `gate_refused` with `busy` means too many connections at once. After a start, wait a minute |
| 503 for about 45 seconds after a restart | The gate was restarted with `docker compose restart`, and waited for open connections. There is [a faster way](../README.md#updating) |
| 503 only at `/mcp/signin` and `/mcp/authorize` | `mailcow-mcp.conf` is missing in `data/conf/nginx/` |
| 504 | The add-on did not finish its answer. If a mail was being sent, look into **Sent** before you repeat it |
| 404 at `/mcp` | `site.mailcow-mcp.custom` is missing, or nginx was not reloaded |
| `forwarding_inactive` with `not_trusted` | Step 5 of the installation is missing, the address is wrong, or Dovecot was not reloaded |
| `forwarding_inactive` with `check_failed` | Dovecot could not be reached, for example during a restart of mailcow. Watch whether it repeats |
| `certificate` as reason or outcome | mailcow's certificate is not valid for `MAILCOW_HOSTNAME`. For a private CA, see [below](#private-ca) |
| `request_rejected` with `host_refused` | The client used another name than `MAILCOW_HOSTNAME`, or HTTPS has another port. Use that name, or set `MCP_PUBLIC_URL` |
| `internal_error` | A fault of the add-on, or it needed too long to stop (`shutdown_timeout`). Please open an issue with this line |
| `purge_incomplete` with `failed`, and `oauth_rejected` with `storage_unavailable`, again and again | The add-on cannot use its database, see [below](#damaged-database) |
| A mailbox at its limit cannot send for much longer than an hour, or all connections are gone after a restart | The server's clock was wrong, see [below](#wrong-time) |

### Private CA

1. Put its certificate into `data/assets/ssl/mailcow-mcp-ca.pem`, and run `chmod 644` on it.
2. Mount it with [a file of your own](../README.md#settings). Without the gate, remove the `#` before the line with `/ca.pem` in `docker-compose.override.yml` instead.
3. Add `MCP_TLS_CA_FILE=/ca.pem` to `mailcow.conf`, then run `docker compose up -d mailcow-mcp`.

AI clients must trust the certificate, too. Those of large providers accept only public CAs.

### Damaged database

The add-on starts and is `healthy`, but nobody can sign in, and AI clients get "The server is not available at the moment." The log repeats `purge_incomplete` with `failed` every minute, and `oauth_rejected` with `storage_unavailable` at each request.

First check that the disk is not full: `df -h`. If it is not, the database is probably damaged. Stop the add-on and delete **only the data volume**, not `mailcow-mcp-secret`. In the mailcow directory:

```bash
PROJECT=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' mailcow.conf)
docker compose rm -sf mailcow-mcp && docker volume rm "${PROJECT}_mailcow-mcp-data" && docker compose up -d mailcow-mcp
```

All connections are gone, and everybody has to sign in again in their AI application. No mail is lost: it is not in this database.

### Wrong time

**Check the server's time first:** `timedatectl` must show the right time and `System clock synchronized: yes`.

- If the clock was set back, a mailbox that has reached its send limit waits longer, by the same amount of time.
- If the clock is far ahead when the add-on starts, it takes connections for expired and deletes them. Correcting the clock does not bring them back. The users have to sign in again.

## Sign-in

| The page or client says | Likely cause and solution |
|---|---|
| "Sign-in failed" | Wrong address or password, or IMAP is not allowed for the app password. Mind spaces when copying |
| "This password allows too much" | A main password, or an app password that allows nearly everything. Create one with only IMAP, plus SMTP for sending, plus Sieve for filters |
| "This password also allows POP3" | **If it is your main password, do not use it here:** create an app password instead. If it is an app password, create one without POP3. mailcow ticks POP3 for you, so untick it |
| "This password also allows Sieve" | **If it is your main password, do not use it here:** create an app password instead. The page cannot tell the two apart if POP3 is disabled for the mailbox. If it is an app password, tick **Manage filters** if the application may manage filters. If not, create one without Sieve |
| "This app password does not allow Sieve" | **Manage filters** is ticked. Allow Sieve for the app password in mailcow, or remove the tick. If you have just allowed it, wait up to 5 minutes, because Dovecot remembers passwords. If it still fails, an admin may have disabled Sieve for the mailbox |
| "This app password cannot send mail" | SMTP is not allowed for it. Create another one, or remove the tick at **Send** |
| "This app password does not allow DAV" | **Read contacts** is ticked. Select DAV under **Allowed protocols** of the app password in mailcow, or remove the tick |
| "No contacts for this mailbox" | **Read contacts** is ticked, but SOGo offers none: SOGo is switched off (`SKIP_SOGO=y` in `mailcow.conf`), or the address has one of `'`, `#`, `/`, `?` or `~`, which SOGo cannot handle. Remove the tick. Mail works |
| "The mail server did not answer in time", only with a tick at **Read contacts** | See [Contacts](#contacts) |
| "The mail server did not answer in time" | Try again. It can happen once after `doveadm reload`. If it repeats, look for many `signin_failed` and for `forwarding_inactive` |
| "This sign-in is no longer valid" | More than 10 minutes, or another browser. Start again in the AI application |
| "Sign-in not possible", and the server is not set up completely | nginx did not pass on the address of the user. Copy both nginx files again |
| The client cannot find the server | Not reachable from the internet, another port than 443, or the certificate is not valid |

## In use

| Problem | Likely cause and solution |
|---|---|
| A tool is missing | The permission was not ticked, or `MCP_MAX_PERMISSION`, `MCP_ALLOW_FILTERS`, `MCP_ALLOW_CONTACTS`, `MCP_ALLOW_CONTACT_WRITE` or `MCP_ALLOW_CALENDAR` forbids it. Disconnect and connect again. See also [Contacts](#contacts) and [Calendars](#calendars) |
| The AI does not find a new tool after an update | The application can keep the list of tools that it loaded before. First try to refresh the list in the application, or disconnect and connect again. If that does not help, delete the connector in the application and create it again. ChatGPT needed this after the update to 0.2.0, claude.ai did not. The tools for filters always need a new sign-in with **Manage filters** ticked |
| The client has to sign in again | The app password was deleted, the connection was unused for 90 days, or a refresh token was used twice (`refresh_reused`) |
| "Too many requests for this mailbox are running" | About ten slow requests at once. Try again |
| "The server is processing other large messages" | The memory for large mail is in use. Try again in a minute |
| Attachment too large | `MCP_ATTACHMENT_MAX_MB` or, for a forward, `MCP_FORWARD_MAX_MB` |
| "The app password of this connection does not allow managing filters (any more)" | Sieve was taken from the app password or the mailbox. Allow it again, and wait 10 minutes, or connect again with another app password |
| A filter is refused | It contains something that is [not allowed](../README.md#filters), such as a forwarding without the [right](../README.md#critical-rights) or to an address that is not listed, or `\d` in a regular expression, is too complex, looks for too much in the text or the headers of mails, or names a folder that does not exist. The answer says what, and often what to use instead, for example `:contains` instead of a complex `:regex`. Or make the filter in webmail |
| A filter that worked before cannot be activated or changed: "compares too much in the headers and flags" or "may name at most ..." or "may have at most ..." | It was stored before 0.4.0, which has limits for this. If it is active, it keeps running. Let the AI application replace it with one within the limits, for example with `:is` and whole addresses instead of `:contains`, or with fewer headers |
| Spam lands in a folder instead of Junk | A filter with `fileinto` has moved it. mailcow sorts spam only after that, and only mail that is still kept. Ask the AI application to add the condition `not header :contains "X-Spam-Flag" "YES"` |
| A box for a critical right is missing | `allow_forward`, `allow_delete` or `allow_shared` is `false` in `started`, or the level it needs is not offered: **Manage filters** for forwarding and deleting, **Organise** for shared folders. See [critical rights](../README.md#critical-rights) |
| "A destination address is missing or not valid" at sign-in | **Filters may forward mail to others** is ticked. List at least one valid address, or remove the tick |
| `MCP_ALLOW_FILTER_FORWARD=false`, `MCP_ALLOW_FILTER_DELETE=false` or `MCP_ALLOW_SHARED_FOLDERS=false` has no effect | The Compose file is older than 0.6 and lacks the lines. See [New settings](../README.md#new-settings) |
| A forwarding began, but there is no `forwarding_added` in the log | The line counts new forwardings that the add-on's tools stored or activated, so some have none: the result was `uncertain` (only the `tool_call` records the attempt); `sogo` itself was activated; the script that was active until then already forwarded to the same address; or the forwarding was set up without the add-on, for example in webmail. Look at the active script |
| `MCP_ALLOW_FILTERS=false` has no effect | The add-on was installed before 0.3.0, and the line for it is missing in the Compose file. See [New settings](../README.md#new-settings) |
| Mail is sorted, or answered, though the access has ended | Filters stay. See [below](#a-filter-that-nobody-wants-any-more) |
| Filters, forwarding or automatic reply of the webmail stopped working | Another script is active. Ask the AI application to activate `sogo` again, or activate it in webmail. To keep both, see [taking over your webmail filters](../README.md#taking-over-your-webmail-filters) |
| Mail cannot be moved to a shared folder, or out of one | It needs the box **Move mail into and out of shared folders**, then connect again. See [critical rights](../README.md#critical-rights). A move into a Trash folder of another person is always refused, and so is moving to the trash from a shared folder |
| Many clients of one provider fail at once | Look whether the provider's address is banned: in the Fail2ban parameters of mailcow, and with `cscli decisions list` in CrowdSec. See [logs.md](logs.md#which-lines-are-for-crowdsec-and-netfilter) |

## Contacts

**Is it on?** The line `started` must show `"allow_contacts":true`:

```bash
docker compose logs --no-log-prefix mailcow-mcp | grep '"event":"started"' | tail -n 1
```

| Problem | Likely cause and solution |
|---|---|
| No box **Read contacts** on the sign-in page | `allow_contacts` is `false` in `started`. `MCP_ALLOW_CONTACTS=true` is missing in `mailcow.conf`, or the Compose file does not pass it on, see [Switching contacts on](../README.md#switching-contacts-on). If the log has `contacts_inactive` with `no_gate`, there is no gate: [switch to it](../README.md#switching-to-the-gate). The file for installations without a gate does not pass the setting on, so then there is no such line either. If the field is missing, the image is older than contacts |
| Sign-in with contacts, or a tool, answers "try again" | The add-on could not reach SOGo. Look for `gate_unreachable` with `nginx` in the gate's log. **If the gate's log has nothing,** the gate may not listen for it: its image is older than the add-on's, or its lines `MCP_ALLOW_CONTACTS` and `HTTPS_PORT` are missing. Then `docker compose up -d mailcow-mcp`. A wrong `HTTPS_PORT` stops contacts, and the gate says `HTTPS_PORT is no port`. Contacts are not supported with `NGINX_USE_PROXY_PROTOCOL=y` in `mailcow.conf` |
| `certificate` as reason or outcome | nginx's certificate is not valid for `MAILCOW_HOSTNAME`, as for mail |
| "The app password of this connection does not allow reading contacts (any more)" (`dav_not_allowed`) | DAV was taken from the app password or the mailbox. Allow it again, and wait 10 minutes, or connect again with another app password. If the password was deleted, the connection ends instead |
| "This mail server offers no contacts for this mailbox" (`contacts_unavailable`) | SOGo answers for this mailbox with "not found", for example because it is switched off |
| "The contact does not exist (any more), or it cannot be read here" (`not_found`) | It was deleted or moved. Search again |
| "The contact is larger than this server allows" (`too_large`) | The card is larger than 1 MB, often because of its photo |
| "The query needs at least 2 characters besides spaces" (`invalid_input`) | Ask for more of the name |
| "This connection does not have the permission 'Read contacts'" (`permission_denied`) | Connect again and tick it. If the text names `MCP_ALLOW_CONTACTS`, the administrator does not allow it |
| Nobody is found, although the person exists | Words must be in the name, an e-mail address or the company. "Mueller" does not find "Müller". Only the first 20 e-mail addresses of a contact are searched. A shared address book is only searched after the user has subscribed to it in SOGo |
| The answer has `incomplete` | Some books were not searched completely, so a person can be missing. The reason: `time`, more than 30 seconds; `too_large`, more than 50 MB or 20,000 cards; `failed`, SOGo did not give the book; `unreadable_cards`, some cards could not be read; `too_many_books`, only 20 books are searched |
| No box **Write contacts** on the sign-in page | `allow_contact_write` is `false` in `started`: `MCP_ALLOW_CONTACT_WRITE=true` is missing, the Compose file does not pass it on, see [Switching writing on](../README.md#switching-writing-on), or contacts themselves are off. The log then has `contacts_inactive` with `write_without_contacts` |
| "Only your own address books can be written here" (`not_writable`) | The contact is in the address list of the domain or in a book that somebody else shares, or the user has no own address book. Change it in SOGo, with the rights needed there |
| "An existing e-mail address of the contact would change ..." (`address_change_forbidden`) | The connection lacks **Change or remove an existing e-mail address**. Removing, replacing, reordering, or putting a new address first all count; only adding at the end is allowed without it. Connect again and tick the box, or make the change in SOGo. Nothing was written |
| "The contact changed while the add-on was working on it ..." (`conflict`) | The contact changed while the add-on was changing it. The AI should read it again and retry once. If it fails again, do it in SOGo. A deletion does not give this answer: SOGo carries it out even if the contact changed meanwhile. A change made in SOGo between an earlier read by the AI and the write does not give this answer either: read the contact again just before changing a list, because the whole list is replaced |
| "This contact cannot be changed here; change it in SOGo." (`not_writable`) | The book is the user's own, but the card has an unusual file name. Change or delete it in SOGo |
| "The server did not allow this change to the contact" (`rejected`) | SOGo answered "forbidden" although the add-on allowed the write. Look at the access rights of the address book in SOGo |
| Writing a contact answers "try again" or is `uncertain` | As for reading, see above. With `NGINX_USE_PROXY_PROTOCOL=y` in `mailcow.conf` it is persistent: contacts are not supported there. After `uncertain`, look in SOGo before trying again |
| Phone numbers or postal addresses disappeared after a change | The contact had more than 20 of a kind. An update replaces the whole list, and the read tools show only the first 20. Edit such contacts in SOGo |
| The address list of the domain is missing (`domain_list` is `not_available`) | It is switched off for the domain: **Global Address List** in the domain's settings in mailcow. A change takes effect when SOGo is started again. Or the mailbox has no list. `failed` means that it is there but could not be read completely |

## Calendars

**Is it on?** The line `started` must show `"allow_calendar":"read"` or `"write"`:

```bash
docker compose logs --no-log-prefix mailcow-mcp | grep '"event":"started"' | tail -n 1
```

| Problem | Likely cause and solution |
|---|---|
| No box **Read calendars** on the sign-in page | `allow_calendar` is `no` in `started`: `MCP_ALLOW_CALENDAR` is missing in `mailcow.conf`, or the Compose file does not pass it on, see [Switching calendars on](../README.md#switching-calendars-on). If the log has `calendar_inactive` with `no_gate`, there is no gate: [switch to it](../README.md#switching-to-the-gate) |
| No box **Create, change and delete appointments** | `MCP_ALLOW_CALENDAR` is `read`. It must be `write` |
| Sign-in with calendars, or a tool, answers "try again" | The add-on could not reach SOGo. Look for `gate_unreachable` with `nginx` in the gate's log. **If the gate's log has nothing,** its image may be older than the add-on's, or its lines `MCP_ALLOW_CALENDAR` and `HTTPS_PORT` are missing. With a wrong `HTTPS_PORT`, the gate says `HTTPS_PORT is no port`. Calendars are not supported with `NGINX_USE_PROXY_PROTOCOL=y` in `mailcow.conf` |
| "This app password does not allow DAV" at sign-in, or `calendar_not_allowed` later | Allow DAV for the app password in mailcow. For a connection that exists, wait 10 minutes, or connect again |
| "No calendars or contacts for this mailbox" at sign-in, or `calendar_unavailable` later | SOGo offers none, for example because it is switched off (`SKIP_SOGO=y`), or the address has one of `'`, `#`, `/`, `?` or `~` |
| `permission_denied` | The box for it was not ticked: connect again. If the text names `MCP_ALLOW_CALENDAR`, the administrator does not allow it |
| `has_participants` | The appointment has participants or an organizer. It can only be read here. Change it in SOGo |
| `foreign_calendar` | The calendar belongs to somebody else. It needs the box **Write into calendars that belong to others**, a [critical right](../README.md#critical-rights) |
| `changed_meanwhile` | The appointment changed after the AI had read it. Nothing was written. The AI should read it again |
| `change_limit` | 30 changes per hour or 100 per day were reached for this mailbox. Wait |
| The result is `uncertain` | The change may have been made. Look in SOGo before trying again |

The other outcomes are in [logs.md](logs.md#all-events), the limits in the [README](../README.md#calendar).

### A filter that nobody wants any more

Filters are kept by mailcow, not by the add-on, so they work on when the app password is deleted or the add-on is removed.

1. **Look at it:** sign in to mailcow with the mailbox and choose **Show active user sieve filter**. If it shows nothing, no script is active. mailcow's own filters, which admins manage, are not shown there.
2. **Switch it off:** ask the AI application to activate another script, change the filters in webmail and let it activate its own script, or use a mail program that can manage Sieve scripts.
3. **As admin,** you can do it without the user's password. This lists the scripts of a mailbox, and then switches all of them off:

   ```bash
   docker compose exec dovecot-mailcow doveadm sieve list -u user@example.org
   docker compose exec dovecot-mailcow doveadm sieve deactivate -u user@example.org
   ```

   This also ends the filters, the forwarding and the automatic reply of the webmail, if its script `sogo` was the active one.
