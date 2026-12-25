# Troubleshooting

Look at the log first: `docker compose logs --no-log-prefix --since 10m mailcow-mcp`. The events are explained in [logs.md](logs.md). `$PROJECT` and other variables are those of [step 1 of the installation](../README.md#1-get-the-files-and-note-your-values).

## Installation and operation

| Problem | Likely cause and solution |
|---|---|
| mailcow does not start | `docker compose rm -sf mailcow-mcp`, take the service and the two volumes out of `docker-compose.override.yml`, then `docker compose up -d` |
| "Address already in use" at the start | Another container has the address. Choose another one as in step 2 of the installation, set `MCP_IPV4_ADDRESS`, and change `extra.conf` |
| `mailcow-mcp` restarts again and again | The log names a wrong setting in one line, such as `mailcow-mcp: MCP_MAX_PERMISSION must be read, organise or send` |
| Dovecot does not start | Mistake in `extra.conf`. Restore your backup, then `docker compose up -d dovecot-mailcow` |
| nginx does not start | Remove `site.mailcow-mcp.custom` and `mailcow-mcp.conf` from `data/conf/nginx/`, then `docker compose restart nginx-mailcow` |
| 503 at `/mcp` | The add-on is not running |
| 503 only at `/mcp/signin` and `/mcp/authorize` | `mailcow-mcp.conf` is missing in `data/conf/nginx/` |
| 504 | The add-on did not finish its answer. If a mail was being sent, look into **Sent** before you repeat it |
| 404 at `/mcp` | `site.mailcow-mcp.custom` is missing, or nginx was not reloaded |
| `forwarding_inactive` with `not_trusted` | Step 5 of the installation is missing, the address is wrong, or Dovecot was not reloaded |
| `forwarding_inactive` with `check_failed` | Dovecot could not be reached, for example during a restart of mailcow. Watch whether it repeats |
| `certificate` as reason or outcome | mailcow's certificate is not valid for `MAILCOW_HOSTNAME`. For a private CA, see below |
| `request_rejected` with `host_refused` | The client used another name than `MAILCOW_HOSTNAME`, or HTTPS has another port. Use that name, or set `MCP_PUBLIC_URL` |
| `internal_error` | A fault of the add-on, or it needed too long to stop (`shutdown_timeout`). Please open an issue with this line |
| `purge_incomplete` with `failed`, and `oauth_rejected` with `storage_unavailable`, again and again | The add-on cannot use its database, see [below](#damaged-database) |
| A mailbox at its limit cannot send for much longer than an hour, or all connections are gone after a restart | The server's clock was wrong, see [below](#wrong-time) |

**Private CA:** put its certificate into `data/assets/ssl/mailcow-mcp-ca.pem`, run `chmod 644` on it, remove the `#` before the line with `/ca.pem` in the Compose file, add `MCP_TLS_CA_FILE=/ca.pem` to `mailcow.conf`, then run `docker compose up -d mailcow-mcp`. AI clients must trust the certificate, too. Those of large providers accept only public CAs.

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
| "This password also allows Sieve" | **If it is your main password, do not use it here:** create an app password instead. The page cannot tell the two apart if POP3 is disabled for the mailbox. If it is an app password, tick **Manage filters** if the application may manage filters. If not, create one without Sieve |
| "This app password does not allow Sieve" | **Manage filters** is ticked. Allow Sieve for the app password in mailcow, or remove the tick. If you have just allowed it, wait up to 5 minutes, because Dovecot remembers passwords. If it still fails, an admin may have disabled Sieve for the mailbox |
| "This app password cannot send mail" | SMTP is not allowed for it. Create another one, or remove the tick at **Send** |
| "The mail server did not answer in time" | Try again. It can happen once after `doveadm reload`. If it repeats, look for many `signin_failed` and for `forwarding_inactive` |
| "This sign-in is no longer valid" | More than 10 minutes, or another browser. Start again in the AI application |
| "Sign-in not possible", and the server is not set up completely | nginx did not pass on the address of the user. Copy both nginx files again |
| The client cannot find the server | Not reachable from the internet, another port than 443, or the certificate is not valid |

## In use

| Problem | Likely cause and solution |
|---|---|
| A tool is missing | The permission was not ticked, or `MCP_MAX_PERMISSION` or `MCP_ALLOW_FILTERS` forbids it. Disconnect and connect again |
| The AI does not find a new tool after an update | The application can keep the list of tools that it loaded before. First try to refresh the list in the application, or disconnect and connect again. If that does not help, delete the connector in the application and create it again. ChatGPT needed this after the update to 0.2.0, claude.ai did not. The tools for filters always need a new sign-in with **Manage filters** ticked |
| The client has to sign in again | The app password was deleted, the connection was unused for 90 days, or a refresh token was used twice (`refresh_reused`) |
| "Too many requests for this mailbox are running" | About ten slow requests at once. Try again |
| "The server is processing other large messages" | The memory for large mail is in use. Try again in a minute |
| Attachment too large | `MCP_ATTACHMENT_MAX_MB` or, for a forward, `MCP_FORWARD_MAX_MB` |
| "The app password of this connection does not allow managing filters (any more)" | Sieve was taken from the app password or the mailbox. Allow it again, and wait 10 minutes, or connect again with another app password |
| A filter is refused | It contains something that is [not allowed](../README.md#filters), such as a forwarding or `\d` in a regular expression, is too complex, looks for too much in the text of mails, or names a folder that does not exist. The answer says what, and often what to use instead, for example `:contains` instead of a complex `:regex`. Or make the filter in webmail |
| Spam lands in a folder instead of Junk | A filter with `fileinto` has moved it. mailcow sorts spam only after that, and only mail that is still kept. Ask the AI application to add the condition `not header :contains "X-Spam-Flag" "YES"` |
| `MCP_ALLOW_FILTERS=false` has no effect | The add-on was installed before 0.3.0, and the line for it is missing in the Compose file. See [New settings](../README.md#new-settings) |
| Mail is sorted, or answered, though the access has ended | Filters stay. See [below](#a-filter-that-nobody-wants-any-more) |
| Filters, forwarding or automatic reply of the webmail stopped working | Another script is active. Ask the AI application to activate `sogo` again, or activate it in webmail |
| Mail cannot be moved to a shared folder | On purpose, see the [roadmap](roadmap.md) |
| Many clients of one provider fail at once | Look whether the provider's address is banned: in the Fail2ban parameters of mailcow, and with `cscli decisions list` in CrowdSec. See [logs.md](logs.md#which-lines-are-for-crowdsec-and-netfilter) |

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
