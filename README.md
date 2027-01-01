# mailcow-mcp

Lets the users of a [mailcow: dockerized](https://github.com/mailcow/mailcow-dockerized) server connect their own AI client to their mailbox, over the Model Context Protocol (MCP). It adds two small containers through `docker-compose.override.yml`. No file that mailcow tracks is changed.

> **Early version 0.6, not production ready.** Test it with a separate mailbox first, and read [what has not been tested](#not-tested-yet).

> **What the AI reads leaves your server.** The text and attachments of every mail that an AI client opens go to the provider of that AI, and so do the contacts and appointments that it finds, if you allow these. Tell your users.

## What this does

- **Read:** list folders, search and read mail, show conversations, get attachments
- **Organise:** mark, label, move, move to the trash, save drafts, manage folders, also [many messages at once](#many-messages-at-once). Moving into and out of folders that others share with you is a [critical right](#critical-rights)
- **Send:** send, reply and forward. Off unless the user ticks it, and admins can forbid it
- **Manage filters:** read, create, change and delete the user's mail filters (Sieve). Off unless the user ticks it, and admins can forbid it. [Filters that forward, reject or delete mail are refused](#filters), unless the user ticks a [critical right](#critical-rights) for it. The rules of the webmail can be [taken over](#taking-over-your-webmail-filters)
- **Read contacts:** find people in the user's address books and in the address list of the domain, and read their details. **Off** until the admin allows it, [see below](#switching-contacts-on)
- **Write contacts:** create, change and delete contacts in the user's own address books. **Off** until the admin allows it too, and the user ticks it; [changing an existing e-mail address and deleting need boxes of their own](#changing-contacts)
- **Calendar:** list calendars, find and read appointments, find free time, and, if allowed, create, change and delete appointments. Nobody can be invited. **Off** until the admin allows it, [see below](#switching-calendars-on)
- **App passwords only:** users sign in on a page of your own server with an [app password](#create-an-app-password). Main passwords are refused
- **No new open port, no DNS record, no API key:** everything goes through mailcow's nginx, at `https://<your mailcow>/mcp`
- **Kept apart from mailcow:** the add-on is in a network of its own. [A gate](#architecture) passes on only what it needs
- **Works with mailcow's protection:** netfilter can ban whoever guesses passwords. Files for CrowdSec are included

## Quickstart

You need mailcow 2026-12c, the tested version, Docker 28 or later with Docker Compose 2.20.3 or later, a valid HTTPS certificate for its name, and port 443 reachable from the internet, see the [prerequisites](#prerequisites).

The commands are for a standard mailcow in `/opt/mailcow-dockerized` that has no `docker-compose.override.yml` and no `data/conf/dovecot/extra.conf`. They check this first. If they print `STOP`, use the [full installation](#installation), which also covers mailcow together with other add-ons such as CrowdSec. Its commands need the variables from its step 1, also if you begin at a later step.

**1. Start the add-on.** Run this as root:

```bash
[ -e /opt/mailcow-mcp ] || git clone --branch v0.6.0 https://github.com/JoeRu/mailcow-mcp /opt/mailcow-mcp
cd /opt/mailcow-dockerized && (
  SRC=/opt/mailcow-mcp/deploy
  IMAGE=ghcr.io/joeru/mailcow-mcp:latest
  PROJECT=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' mailcow.conf)
  NET=$(sed -n 's/^IPV4_NETWORK=//p' mailcow.conf)
  INNER=$(sed -n "s/^MCP_INNER_NETWORK=[ \"']*\([0-9./]*\).*/\1/p" mailcow.conf | tail -n 1)
  stop() { echo "STOP: $1"; exit 1; }
  [ -d "$SRC" ] || stop "the files of the add-on are missing"
  git -C "$SRC" tag --points-at HEAD | grep -qxF v0.6.0 || stop "/opt/mailcow-mcp is not at v0.6.0. Get that version there, or move the directory away"
  [ "${NET:-172.22.1}" = 172.22.1 ] || stop "mailcow uses another network"
  for f in docker-compose.override.yml docker-compose.mailcow-mcp.yml data/conf/dovecot/extra.conf data/conf/nginx/site.mailcow-mcp.custom data/conf/nginx/mailcow-mcp.conf; do
    if [ -e "$f" ] || [ -L "$f" ]; then stop "$f exists already"; fi
  done
  [ "$(docker version -f '{{.Server.Version}}' | cut -d. -f1)" -ge 28 ] 2>/dev/null || stop "Docker is older than 28, or does not answer. For an older one, see the full installation"
  docker pull "$IMAGE" || stop "no image"
  docker run --rm --entrypoint python3 "$IMAGE" -c 'import mailcow_mcp.gate as g; raise SystemExit(0 if hasattr(g, "reach") else 1)' 2>/dev/null || stop "the image is older than 0.4.1 and cannot run the network check; use 0.4.1 or later"
  docker network create --internal --subnet "${INNER:-10.222.211.0/28}" -o com.docker.network.bridge.gateway_mode_ipv4=isolated mcp-try >/dev/null || stop "the network for the add-on cannot be created, see the message above. Either another network uses ${INNER:-10.222.211.0/28}: set MCP_INNER_NETWORK in mailcow.conf to a free subnet. Or mcp-try is left from an earlier try: docker network rm mcp-try"
  docker run -d --rm --name mcp-try-listen --network mcp-try --entrypoint python3 "$IMAGE" -m mailcow_mcp.gate --reach-listen 8080 >/dev/null
  reached=
  for _ in 1 2 3 4 5 6 7 8; do
    if docker run --rm --network mcp-try --entrypoint python3 "$IMAGE" -m mailcow_mcp.gate --reach mcp-try-listen 8080 >/dev/null 2>&1; then reached=1; break; fi
    sleep 1
  done
  docker rm -f mcp-try-listen >/dev/null 2>&1; docker network rm mcp-try >/dev/null
  [ -n "$reached" ] || stop "two containers cannot reach each other in the isolated network: the host drops the traffic, almost always a strict reverse-path filter with net.bridge.bridge-nf-call-iptables=1. Install without the gate, or add a narrow host exception for the subnet ${INNER:-10.222.211.0/28}"
  docker run --rm --network "${PROJECT}_mailcow-network" --ip 172.22.1.211 --entrypoint true "$IMAGE" || stop "the address 172.22.1.211 is not free"
  if cp "$SRC/docker-compose.mailcow-mcp.yml" "$SRC/docker-compose.override.yml" . && docker compose up -d --wait mailcow-mcp; then echo "OK, go on with step 2"
  else
    docker compose rm -sf mailcow-mcp mailcow-mcp-gate
    docker network rm "${PROJECT}_mailcow-mcp-inner" 2>/dev/null
    rm -f docker-compose.override.yml docker-compose.mailcow-mcp.yml
    stop "the add-on did not start and was removed again"
  fi
)
```

**2. Connect it to mailcow,** only after `OK`. Dovecot then sees who signs in, so that netfilter can ban whoever guesses passwords, and nginx opens the address `/mcp`:

```bash
cd /opt/mailcow-dockerized && (
  SRC=/opt/mailcow-mcp/deploy
  stop() { echo "STOP: $1"; exit 1; }
  grep -q 'mailcow-mcp:' docker-compose.mailcow-mcp.yml || stop "do step 1 first"
  for f in data/conf/dovecot/extra.conf data/conf/nginx/site.mailcow-mcp.custom data/conf/nginx/mailcow-mcp.conf; do
    if [ -e "$f" ] || [ -L "$f" ]; then stop "$f exists already"; fi
  done
  if cp "$SRC/data/conf/dovecot/extra.conf" data/conf/dovecot/ &&
    docker compose exec -T dovecot-mailcow doveconf login_trusted_networks | grep -wF 172.22.1.211; then
    docker compose exec -T dovecot-mailcow doveadm reload || stop "Dovecot was not reloaded. The service and extra.conf remain. Go on with the reload in step 5 of the full installation"
  else
    rm -f data/conf/dovecot/extra.conf
    stop "Dovecot does not accept the setting, it was removed again"
  fi
  if cp "$SRC/data/conf/nginx/site.mailcow-mcp.custom" "$SRC/data/conf/nginx/mailcow-mcp.conf" data/conf/nginx/ &&
    docker compose exec -T nginx-mailcow nginx -t; then
    docker compose exec -T nginx-mailcow nginx -s reload || stop "nginx was not reloaded. All files remain. Go on with the reload in step 6 of the full installation"
    echo "OK, go on with step 3"
  else
    rm -f data/conf/nginx/site.mailcow-mcp.custom data/conf/nginx/mailcow-mcp.conf
    stop "nginx does not accept the files, they were removed again. The service and extra.conf remain. Go on with step 6 of the full installation"
  fi
)
```

**3. Create an app password** in mailcow, signed in with the mailbox, under **App passwords**. Allow only **IMAP**, plus **SMTP** if the AI may send, plus **Sieve** if it may manage mail filters. With Sieve, also tick **Manage filters** in step 4, or the password is refused.

**4. Connect your AI client** to `https://<your mailcow>/mcp`, for example in Claude as a custom connector. Sign in with the mailbox and the app password, and tick what the AI may do. Then ask it: "List my mail folders."

**Before others use it,** do the [checks of step 7](#7-verify): they show whether netfilter can really ban attackers. More about [clients](#connect-an-ai-client), [settings](#settings), for example `MCP_MAX_PERMISSION=organise` to forbid sending and `MCP_ALLOW_FILTERS=false` to forbid filters, and [uninstalling](#uninstalling).

## Architecture

```
AI client ─────HTTPS────> mailcow's nginx ───> ┌──────┐ ───> ┌─────────────┐
Your browser ──HTTPS────> (signs in once,      │      │      │             │
                          with app password)   │ gate │      │ mailcow-mcp │
Dovecot (IMAP, Sieve, POP3) <───────TLS─────── │      │ <─── │             │
Postfix (SMTP, with a password) <───TLS─────── │      │      └─────────────┘
Public web servers <───────────────HTTPS────── │      │
mailcow's nginx (contacts, calendars) <─HTTPS─ └──────┘

└────────────── mailcow's network ────────────────┘  └── its own network ──┘
```

**Why there is a gate.** mailcow's containers trust each other: in their network, one can send mail as anybody or control other containers, without a password. That is mailcow's design, and fine for its own parts. But this add-on is not part of mailcow, and it talks to AI providers on the internet. So it does not get that trust. It is in a network of its own, and the gate, a second small container from the same image, passes on only what is needed: IMAP, Sieve and POP3 to Dovecot, sending to Postfix with a password, and HTTPS to public addresses. Only if you allow contacts or calendars, it also passes HTTPS on to mailcow's nginx, which serves mailcow's public website and SOGo's address books and calendars. If somebody takes over the add-on, it does not reach mailcow's internal services. [Some risks remain](#security-notes).

Neither container has root rights, access to Docker or a published port. The add-on keeps its connections in one volume and the secret for them in another. The gate stores nothing.

## Prerequisites

- mailcow, installed and running, reachable by its host name. A bare IP address is not enough. **Tested with mailcow 2026-12c.** Other releases are not tested; [compare first](docs/pilot.md#11-look-at-the-version-of-mailcow)
- a valid HTTPS certificate for that name
- port 443 reachable from the internet, for AI clients that connect from their provider's servers, such as Claude and ChatGPT
- Docker 28 or later (`docker version`), Docker Compose 2.20.3 or later (`docker compose version`), and root access. With an older Docker, use the add-on [without the gate](#without-the-gate-for-docker-older-than-28)
- memory: about 100 MB when idle, at most 768 MB for the add-on and 512 MB for the gate
- a local disk for Docker's volumes, not NFS or SMB

## Installation

To try it on a live server and remove it again on the same day, follow [docs/pilot.md](docs/pilot.md) instead.

**Keep to this order.** If a service in the Compose file cannot start, Compose may not start the rest of mailcow either, also at the next update.

### 1. Get the files and note your values

Run all commands as root, in your mailcow directory and in the same shell. Use bash. Other shells, such as zsh, read some commands differently:

```bash
bash
```

```bash
git clone --branch v0.6.0 https://github.com/JoeRu/mailcow-mcp /opt/mailcow-mcp
```

Go to your mailcow directory. Change the path if yours is different:

```bash
cd /opt/mailcow-dockerized
```

Set the variables. **Repeat this in every new shell:**

```bash
SRC=/opt/mailcow-mcp/deploy
IMAGE=ghcr.io/joeru/mailcow-mcp:latest
MAIL_HOST=$(sed -n 's/^MAILCOW_HOSTNAME=//p' mailcow.conf)
PROJECT=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' mailcow.conf)
NET=$(sed -n 's/^IPV4_NETWORK=//p' mailcow.conf)
ADDRESS=${NET:-172.22.1}.211
INNER=$(sed -n "s/^MCP_INNER_NETWORK=[ \"']*\([0-9./]*\).*/\1/p" mailcow.conf | tail -n 1)
INNER=${INNER:-10.222.211.0/28}
echo "$MAIL_HOST $PROJECT $ADDRESS $INNER"
```

The last line must show your host name, your project (usually `mailcowdockerized`), an address such as `172.22.1.211`, and `10.222.211.0/28`, the network for the add-on.

Back up the files that you are going to change:

```bash
BACKUP=/root/mailcow-mcp-backup-$(date +%F-%H%M%S)
if [ -f mailcow.conf ] && mkdir -m 700 "$BACKUP"; then
  for f in docker-compose.override.yml docker-compose.mailcow-mcp.yml my-changes.yml mailcow.conf post_update_hook.sh data/conf/dovecot/extra.conf; do
    if [ -L "$f" ] && [ ! -e "$f" ]; then echo "STOP, symbolic link to a file that does not exist: $f"
    elif [ ! -e "$f" ]; then echo "does not exist: $f"
    elif cp -aL --parents "$f" "$BACKUP/" && cmp "$f" "$BACKUP/$f"; then echo "saved: $f"
    else echo "STOP, not saved: $f"; fi
  done
else
  echo "STOP: no backup. Are you in the mailcow directory?"
fi
```

Go on only if you see `saved: mailcow.conf` and no `STOP`.

### 2. Check the network, the image and the address

Nothing in mailcow changes yet. **Do not skip the first command:** if Docker cannot create the network later, mailcow does not start.

```bash
if [ "$(docker version -f '{{.Server.Version}}' | cut -d. -f1)" -ge 28 ] 2>/dev/null; then
  if docker network create --internal --subnet "$INNER" -o com.docker.network.bridge.gateway_mode_ipv4=isolated mcp-try >/dev/null; then
    docker pull "$IMAGE" >/dev/null
    if docker run --rm --entrypoint python3 "$IMAGE" -c 'import mailcow_mcp.gate as g; raise SystemExit(0 if hasattr(g, "reach") else 1)' 2>/dev/null; then
      docker run -d --rm --name mcp-try-listen --network mcp-try --entrypoint python3 "$IMAGE" -m mailcow_mcp.gate --reach-listen 8080 >/dev/null
      ok=
      for _ in 1 2 3 4 5 6 7 8; do
        if docker run --rm --network mcp-try --entrypoint python3 "$IMAGE" -m mailcow_mcp.gate --reach mcp-try-listen 8080 >/dev/null 2>&1; then ok=1; break; fi
        sleep 1
      done
      docker rm -f mcp-try-listen >/dev/null 2>&1
      [ -n "$ok" ] && echo "network works" || echo "STOP: two containers cannot reach each other in the isolated network"
    else echo "STOP: the image is older than 0.4.1 and cannot run this check; use 0.4.1 or later"; fi
    docker network rm mcp-try >/dev/null
  else echo "STOP: the isolated network cannot be created, see the message above"; fi
else echo "STOP: Docker is older than 28, or does not answer"; fi
```

You must see `network works`. If not:

| Message | What to do |
|---|---|
| `STOP: Docker is older than 28`, or `unknown gateway mode isolated` | Docker is too old. Update it, or install [without the gate](#without-the-gate-for-docker-older-than-28) |
| `Pool overlaps with other one` | Another Docker network uses these addresses. Set `INNER` to a free subnet, for example `INNER=10.222.212.0/28`, and check again. Then add `MCP_INNER_NETWORK=<subnet>` to `mailcow.conf` |
| `network with name mcp-try already exists` | It is left from an earlier try: `docker network rm mcp-try` |
| `STOP: two containers cannot reach each other` | The isolated network exists, but the host drops traffic between two containers in it. Almost always a strict reverse-path filter on the host together with `net.bridge.bridge-nf-call-iptables=1`. Either install [without the gate](#without-the-gate-for-docker-older-than-28), or add a narrow exception on the host that lets the inner subnet (`$INNER`) reach itself |
| `STOP: the image is older than 0.4.1` | `$IMAGE` points at an image from before this check existed. Set it to `latest` or a version `0.4.1` or later, then check again |

```bash
docker pull "$IMAGE"
[ -n "$ADDRESS" ] && docker run --rm --network "${PROJECT}_mailcow-network" --ip "$ADDRESS" --entrypoint true "$IMAGE" && echo "address works"
[ -n "$ADDRESS" ] && docker compose config -q && { docker compose config | grep -wF "$ADDRESS" || echo "address is not in the Compose files"; }
```

You must see `address works` and `address is not in the Compose files`. If not, set `ADDRESS` to another one in the same network, check again, and add `MCP_IPV4_ADDRESS=<address>` to `mailcow.conf`.

### 3. Add the service

The add-on and its gate are in a file of their own. `docker-compose.override.yml` only names it:

```bash
for f in docker-compose.mailcow-mcp.yml docker-compose.override.yml; do
  if [ -e "$f" ]; then echo "You have $f. It was not copied."
  else cp "$SRC/$f" . && echo "copied: $f"; fi
done
```

**You have a `docker-compose.override.yml` already, for example with CrowdSec?** Then add these two lines at its end, without spaces before `include`. If it has an `include:`, add only the second line there:

```yaml
include:
  - docker-compose.mailcow-mcp.yml
```

**Recommended if your users do not need to send, or to manage filters:** add these lines, or one of them, to `mailcow.conf`. All [settings](#settings) go there.

```
MCP_MAX_PERMISSION=organise
MCP_ALLOW_FILTERS=false
```

### 4. Start only the add-on

```bash
docker compose config -q && docker compose up -d mailcow-mcp
docker compose ps mailcow-mcp mailcow-mcp-gate
```

This also starts the gate. After a few seconds, both must be `healthy`.

**If it says** `no such service: mailcow-mcp` or `Additional property include is not allowed`, Docker Compose is [older than 2.20.3](docs/troubleshooting.md#installation-and-operation). **If it fails,** remove both containers and their network:

```bash
docker compose rm -sf mailcow-mcp mailcow-mcp-gate
docker network rm "${PROJECT}_mailcow-mcp-inner"
```

Then take the two lines out of `docker-compose.override.yml` again, or delete the file if nothing else is in it, and delete `docker-compose.mailcow-mcp.yml`. See [troubleshooting](docs/troubleshooting.md).

### 5. Let Dovecot trust the add-on

This passes the real address of whoever signs in to Dovecot. **Without it, nobody who guesses passwords is banned, and one attacker makes all others wait about 20 seconds to sign in.**

Edit `data/conf/dovecot/extra.conf`:

| Your file | What to do |
|---|---|
| does not exist | copy ours, see below. If your address is not `172.22.1.211`, change it in the last line |
| has no `login_trusted_networks` | add the line `login_trusted_networks = 172.22.1.211` with your address |
| has `login_trusted_networks` | add your address to that line, separated by a space and before a comment (`#`). Dovecot uses only the last such line |

```bash
if [ -e data/conf/dovecot/extra.conf ]; then echo "You have one. Nothing was copied."
else cp "$SRC/data/conf/dovecot/extra.conf" data/conf/dovecot/; fi
```

**Check first:**

```bash
docker compose exec dovecot-mailcow doveconf login_trusted_networks
```

It must show your address. **If it reports an error, undo the change at once.** Dovecot goes on running, but would not start again, and the reload does not tell you. Then activate it:

```bash
docker compose exec dovecot-mailcow doveadm reload
```

### 6. Open the web addresses

```bash
command cp "$SRC/data/conf/nginx/site.mailcow-mcp.custom" "$SRC/data/conf/nginx/mailcow-mcp.conf" data/conf/nginx/ &&
  docker compose exec nginx-mailcow nginx -t && docker compose exec nginx-mailcow nginx -s reload
```

Both files are needed. **If `nginx -t` reports an error, remove both files again.** Otherwise nginx will not start the next time.

### 7. Verify

```bash
docker compose ps mailcow-mcp mailcow-mcp-gate
docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$(docker compose ps -q mailcow-mcp)"
curl -s "https://$MAIL_HOST/.well-known/oauth-protected-resource/mcp"; echo
curl -si -X POST "https://$MAIL_HOST/mcp" | grep -iE '^HTTP|^www-authenticate'
```

You must see `healthy` twice, then only one network, whose name ends with `_mailcow-mcp-inner`, then JSON with `https://<your mailcow>/mcp`, then status 401 and a line `www-authenticate`. If the two `curl` show nothing, leave out `-s` to see why. With a private CA, add `--cacert data/assets/ssl/mailcow-mcp-ca.pem` to both.

One line `forwarding_inactive` from the first start is normal. **Wait 6 minutes** after the reload of Dovecot, then this must show nothing:

```bash
docker compose logs --no-log-prefix --since 5m mailcow-mcp | grep forwarding_inactive
```

**Does nginx see real addresses?** Open `https://<your mailcow>/` on a phone without Wi-Fi, then:

```bash
docker compose logs --no-log-prefix --since 2m nginx-mailcow | tail
```

You must see the phone's public address. If you see one like `172.22.1.1` instead, Docker hides the addresses of the clients. Then netfilter cannot ban anybody, and an attacker can invent the address that gets banned. This is a matter of Docker and mailcow, and affects mailcow's own pages, too. It can also happen with IPv6 only, so test both.

### 8. Optional: updates and CrowdSec

**After mailcow's updates**, a hook can fetch the newest version of the add-on. If you have no `post_update_hook.sh`:

```bash
if [ -e post_update_hook.sh ]; then echo "You have one. Nothing was copied."
else cp "$SRC/post_update_hook.sh.example" post_update_hook.sh; fi
```

If you have one, add the content without the comment at its top. If yours ends with `exit`, put it before that line:

```bash
F=post_update_hook.sh
if [ ! -s "$F" ] || [ ! -r "$SRC/$F.example" ]; then echo "STOP: you have no hook, or SRC is not set. Nothing was changed."
elif grep -q update_mailcow_mcp "$F"; then echo "It is there already. Nothing was changed."
else
  [ -z "$(tail -c1 "$F")" ] || echo >> "$F"
  sed -n '/^update_mailcow_mcp()/,$p' "$SRC/$F.example" >> "$F"
  bash -n "$F" && echo "added"
fi
```

**CrowdSec,** if it runs in the same Compose project, as with Mailcow-Crowdsec:

```bash
cp -rn "$SRC/crowdsec" .
```

Because of `-n`, files that exist already are kept. Some versions of `cp` warn about this option; ignore that.

Check the container name in `crowdsec/acquis.d/mailcow-mcp.yaml`, and add the mounts that this file lists to your CrowdSec service. Then:

```bash
docker compose config -q && docker compose up -d crowdsec
```

The file `mailcow-mcp-ai-providers.yaml` is optional, but recommended if CrowdSec reads nginx's log. It [prevents bans of AI providers](docs/logs.md#which-lines-are-for-crowdsec-and-netfilter); its header explains the price.

### Without the gate, for Docker older than 28

`docker-compose.without-gate.yml` installs the add-on as version 0.3.0 did: one container, in mailcow's network. **It works, but without the protection of the gate,** see the [security notes](#security-notes). Follow the steps above with these changes:

- Step 2: leave out the first command.
- Step 3: if you have no `docker-compose.override.yml`, copy only this file: `cp "$SRC/docker-compose.without-gate.yml" docker-compose.override.yml`. **If you have one, do not overwrite it:** copy the block `mailcow-mcp:` to the end of its `services:` section instead, indented like your other services, and the lines `mailcow-mcp-data:` and `mailcow-mcp-secret:` into its `volumes:` section. If there is no `volumes:`, add it at the end.
- In all commands of this page, leave out `mailcow-mcp-gate` and the network `mailcow-mcp-inner`. With it, `ps` and `logs` only say `no such service: mailcow-mcp-gate`, and show nothing of the add-on either. In step 7, the network is `<project>_mailcow-network`.
- Where this page names `docker-compose.mailcow-mcp.yml`, your lines are in `docker-compose.override.yml`.

With Docker 28 or later, you can [switch to the gate](#switching-to-the-gate) at any time.

## Create an app password

For each user:

1. Sign in to mailcow with the mailbox and open **App passwords**.
2. Create one, for example with the name `Claude`. Under **Allowed protocols**, choose only **IMAP**, plus **SMTP** if the AI may send, plus **Sieve** if it may manage filters, plus **DAV** (CardDAV/CalDAV) if it may read or write contacts, or use calendars. **DAV always opens both, contacts and calendars.** mailcow has one switch for them.
3. Copy the password. mailcow shows it only once.

Do not add other protocols. mailcow ticks some for you, so look at all of them. An app password with Sieve is refused if **Manage filters** is not ticked on the sign-in page, and one with POP3 always. One with DAV is accepted without a tick at **Read contacts** or **Read calendars**, but then it opens more than the add-on needs.

## Connect an AI client

The address is always `https://<your mailcow>/mcp`.

**Claude** (web and desktop, all plans, [Anthropic's guide](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)): on the page for connectors, choose **Add**, then **Add custom connector**. Enter the address, keep OAuth as the sign-in method, and connect. In Team and Enterprise plans, an owner adds it first.

**Claude Code:**

```bash
claude mcp add --transport http --scope user mailcow https://mail.example.org/mcp
```

Then enter `/mcp` in Claude Code and sign in.

**ChatGPT** (on the web, for some plans, [OpenAI's guide](https://help.openai.com/en/articles/12584461-developer-mode-and-mcp-apps-in-chatgpt)): in **Plugins**, choose the plus button, then **Add custom MCP server**.

**On the sign-in page:**

1. Check **Who gets access** and **Access is sent to**. Continue only if you have just started this yourself.
2. Enter the mailbox and the app password.
3. Choose what the application may do. **Organise is ticked already**; remove the tick for read only. The button names your choice:

| Permission | Allows | Default |
|---|---|---|
| Read | everything that changes nothing. Mail stays unread | always on |
| Organise | mark, move, trash, drafts, folders | on |
| Send | send, reply, forward. Includes Organise | **off** |
| Manage filters | read, create, change and delete mail filters. Can be combined with each of the others. **[Filters stay when the access ends](#filters)** | **off** |
| Read contacts | [find people and read their details](#contacts). Can be combined with each of the others. Shown only if the admin [has switched contacts on](#switching-contacts-on). Needs an app password with DAV, **which also opens the calendar** | **off** |
| Read calendars | [list calendars, find and read appointments, find free time](#calendar). Can be combined with each of the others. Shown only if the admin [has switched calendars on](#switching-calendars-on). Needs an app password with DAV, **which also opens the contacts** | **off** |
| Create, change and delete appointments | [changes in the user's own calendars](#calendar). Needs **Read calendars**. Shown only if the admin allows `write` | **off** |

Below **Organise** and **Manage filters** there are boxes for [critical rights](#critical-rights). Below **Read contacts**, if the admin has switched writing on, there is **Write contacts**, with its own two boxes, see [changing contacts](#changing-contacts). Below the boxes for calendars there is one more critical right, for calendars of others. None of them is ticked.

The check takes 3 to 5 seconds, longer during an attack. The page is valid for 10 minutes and only in the browser that opened it. To change the permission later, disconnect and connect again.

**To end access:** disconnect in the AI application, and delete the app password in mailcow. See [ending access](#ending-access).

## Settings

Add them to `mailcow.conf`, then run `docker compose up -d mailcow-mcp`. Missing or empty means the default. If one is wrong, the add-on does not start, and its log names it.

| Setting | Default | Meaning |
|---|---|---|
| `MCP_MAX_PERMISSION` | `send` | The most that users can allow: `read`, `organise` or `send`. Also limits existing connections |
| `MCP_ALLOW_FILTERS` | `true` | Let users allow the management of filters. `false` also takes it from existing connections. **Installed before 0.3.0?** Then it needs [a new line in the Compose file](#new-settings) first |
| `MCP_ALLOW_FILTER_FORWARD` | `true` | Offer the box **Filters may forward mail to others**. It needs **Manage filters** and at least one listed address. `false` removes the box and takes the right from existing connections |
| `MCP_ALLOW_FILTER_DELETE` | `true` | Offer the box **Filters may delete or reject mail**, which lets filters `discard`, `reject` and `ereject`. Needs **Manage filters**. `false` also takes it from existing connections |
| `MCP_ALLOW_SHARED_FOLDERS` | `true` | Offer the box **Move mail into and out of shared folders**. Needs **Organise**. `false` also takes it from existing connections |
| `MCP_ALLOW_CONTACTS` | `false` | Let users allow reading [contacts](#contacts). Needs the gate. `false` also takes it from existing connections. See [Switching contacts on](#switching-contacts-on) |
| `MCP_ALLOW_CONTACT_WRITE` | `false` | Let users allow [changing contacts](#changing-contacts). Needs `MCP_ALLOW_CONTACTS`. `false` also takes it from existing connections. See [Switching writing on](#switching-writing-on) |
| `MCP_ALLOW_CALENDAR` | `no` | Let users allow calendars: `no`, `read` or `write`. Needs the gate. Lowering it also takes it from existing connections. `write` includes reading. See [Switching calendars on](#switching-calendars-on) |
| `MCP_ALLOW_CALENDAR_SHARED` | `true` | With `write`, offer the box **Write into calendars that belong to others**, a [critical right](#critical-rights). `false` also takes the right from existing connections |
| `MCP_ALLOW_CALENDAR_INVITE` | `false` | With `write`, offer the box **Invite people to appointments**, which also needs **Send**. **No tool uses this right yet,** so leave it at `false`, see [Calendar](#calendar). `false` also takes the right from existing connections |
| `MCP_BULK_MAX` | `1000` | The most messages in one [selection](#many-messages-at-once), at most 1000. `0` switches selections off |
| `MCP_SEND_LIMIT_PER_HOUR` | `20` | Messages per mailbox. `0`: only mailcow's own limits |
| `MCP_MAX_RECIPIENTS` | `20` | Recipients per message |
| `MCP_ATTACHMENT_MAX_MB` | `5` | Largest attachment that an AI client gets, at most 20 |
| `MCP_FORWARD_MAX_MB` | `25` | All attachments of one forwarded message together, at most 50 |
| `MCP_REFRESH_TOKEN_DAYS` | `90` | A connection ends after this many days without use |
| `MCP_REQUIRE_APP_PASSWORD` | `true` | Refuse main passwords |
| `MCP_ALLOW_DCR` | `true` | Let clients register themselves. Some need it |
| `MCP_IPV4_ADDRESS` | `<IPV4_NETWORK>.211` | Address of the gate in mailcow's network. Without the gate, that of the add-on. Change `extra.conf` with it |
| `MCP_INNER_NETWORK` | `10.222.211.0/28` | Subnet between the add-on and its gate. Change it only if another Docker network uses these addresses, and [check the new one first](#2-check-the-network-the-image-and-the-address) |
| `MCP_PUBLIC_URL` | `https://<MAILCOW_HOSTNAME>/mcp` | Only if HTTPS has another port: `https://<MAILCOW_HOSTNAME>:<port>/mcp`. Claude's servers accept only 443 |
| `MCP_TLS_CA_FILE` | not set | Only for a certificate of a private CA: `/ca.pem`. Also needs a mount, see below |

**Changes to the containers themselves,** such as a mount, belong in a file of your own. An update of our file then does not remove them. For the certificate of a private CA, create `my-changes.yml` in the mailcow directory:

```yaml
services:
  mailcow-mcp:
    volumes:
      - ./data/assets/ssl/mailcow-mcp-ca.pem:/ca.pem:ro
```

and name both files in `docker-compose.override.yml`:

```yaml
include:
  - path:
      - docker-compose.mailcow-mcp.yml
      - my-changes.yml
```

## Updating

Read the [changelog](CHANGELOG.md) first. It says what changes for your users. The commands are for the add-on with the gate; [without it](#without-the-gate-for-docker-older-than-28), use `docker-compose.override.yml` and leave out `mailcow-mcp-gate`. In your mailcow directory:

1. **Save the log if you want to keep it.** It goes away with the old containers:

   ```bash
   (umask 077; docker compose logs --no-log-prefix mailcow-mcp mailcow-mcp-gate > "/root/mailcow-mcp-$(date +%F-%H%M%S).log")
   ```

2. **Look at the image line, and write down the digest that you have now:**

   ```bash
   grep 'image:.*mailcow-mcp' docker-compose.mailcow-mcp.yml
   docker inspect -f '{{.Image}}' "$(docker compose ps -aq mailcow-mcp)" | xargs docker image inspect -f '{{index .RepoDigests 0}}'
   ```

   This one line counts for both containers. With `latest`, nothing needs to be changed. If it names a version or a digest, put in the new one. Otherwise nothing is updated.

3. **Get the new image, and compare it:**

   ```bash
   docker compose config -q && docker compose pull mailcow-mcp
   docker image inspect -f '{{index .RepoDigests 0}}' "$(docker compose config --images | grep mailcow-mcp | sort -u)"
   ```

   The digest must be the one on the [release page](https://github.com/JoeRu/mailcow-mcp/releases).

4. **Look for [new settings](#new-settings).** They come with a new version of `docker-compose.mailcow-mcp.yml`. Without it, they have no effect.

5. **Start it.** The name of the service matters: without it, Compose looks at all of mailcow.

   ```bash
   docker compose up -d mailcow-mcp
   docker compose ps mailcow-mcp mailcow-mcp-gate
   ```

   After a few seconds, both must be `healthy`.

The start replaces both containers. In the test mailcow that took 5 to 23 seconds, in which `/mcp` answered with 503. No other container is restarted, and the AI applications stay connected. If the gate is still 0.5.0 while the add-on is newer, calendars without contacts answer "try again later" until the gate is updated, too; mail works.

**To restart the add-on,** `docker compose restart mailcow-mcp` is enough. To restart the gate as well, stop both and start them again, which took 8 seconds:

```bash
docker compose stop mailcow-mcp mailcow-mcp-gate && docker compose up -d mailcow-mcp
```

Do not use `docker compose restart` for the gate, not even with both names: it stops the gate first, and that waits for open connections. Nothing is lost, but nobody has access for about 45 seconds.

**To go back to the version before,** put its number after the colon in the line `image:`, instead of `latest` or the present one, and run `docker compose up -d mailcow-mcp`. **0.3.0 and older have no gate:** for them, take the [way back](#the-way-back) to the old file. Tested from 0.3.0 to 0.2.0 and forward again, without the gate: the AI applications stay connected, and those with **Manage filters** lose only the tools for filters until 0.3.0 runs again. **Filters that are active keep running.** 0.2.0 refuses new sign-ins with an app password that has Sieve. Do not go back further than one version without trying it: this was not tested. If the add-on does not start then, or nobody can sign in, [start with an empty database](docs/troubleshooting.md#damaged-database). Everybody has to connect again after that.

**The AI does not find the new tools?** A permission takes effect with the update, but AI applications can keep the list of tools that they loaded before. First try to refresh the list in the application, or disconnect and connect again. If that does not help, **delete the connector in the application and create it again.** Seen after the update to 0.2.0: ChatGPT did not load the new tools after a new sign-in, only after the connector had been created again. claude.ai loaded them over the existing connection; it is not known whether its user had refreshed the list by hand. Tools for a permission that is new, such as **Manage filters**, need a new sign-in in any case.

**Files from this repository:** if files in `deploy/` have changed, copy them again as above. **Do not copy `docker-compose.override.yml` alone:** since 0.4.0 it names a second file, and without that, all of mailcow does not start. If you do not have the gate yet, follow [Switching to the gate](#switching-to-the-gate). To copy files, or to use the pilot guide of the new version, get the new tag in your clone:

```bash
git -C /opt/mailcow-mcp fetch --tags && git -C /opt/mailcow-mcp checkout v0.6.0
```

**The old image stays on the disk,** in case you go back. **Keep the one that is running and the one before it,** and remove older ones by their ID. The first command lists all of them, also those that have lost their name; Docker 29 hides these without `-a`. The second shows the ID of the one that is running, the third the version of any of them:

```bash
docker image ls -a --digests -f label=org.opencontainers.image.title=mailcow-mcp
docker inspect -f '{{.Image}}' "$(docker compose ps -aq mailcow-mcp)"
docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' <image ID>
docker image rm <image ID>
```

Good to know:

- mailcow's `update.sh` also fetches the image that your Compose file names.
- **`latest` installs whatever the project publishes, unchecked.** To decide yourself, name a version, such as `ghcr.io/joeru/mailcow-mcp:0.6.0`, or, safest, the digest of the image that you have tested. Then updates happen only when you change the line:

  ```bash
  docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE"
  ```

  Put the result after `image: &image` in `docker-compose.mailcow-mcp.yml`, then run `docker compose up -d mailcow-mcp`.
- Do not delete the image while mailcow is stopped, for example with `docker system prune -a`. If the registry cannot be reached then, mailcow does not start.

### New settings

**A new setting needs its line in the Compose file.** The add-on sees only those settings in `mailcow.conf` that the Compose file passes on under `environment:`. Without the line, the setting has no effect, and nothing tells you. An update of the image does not change your Compose file.

So get the new tag in your clone, see [Updating](#updating), and compare. `<` stands before your lines, `>` before the new ones:

```bash
diff docker-compose.mailcow-mcp.yml /opt/mailcow-mcp/deploy/docker-compose.mailcow-mcp.yml
```

If there is something new, copy the file. If your line `image:` names a version or a digest, put it in again:

```bash
command cp /opt/mailcow-mcp/deploy/docker-compose.mailcow-mcp.yml .
docker compose config -q && docker compose up -d mailcow-mcp
```

Then check what the add-on has read:

```bash
docker compose logs --no-log-prefix mailcow-mcp | grep '"event":"started"' | tail -n 1
```

**Without the gate,** compare the block in your `docker-compose.override.yml`, and add what is missing by hand:

```bash
diff -w <(sed -n '/^ *mailcow-mcp:/,/^volumes:/p' docker-compose.override.yml) \
  <(sed -n '/^ *mailcow-mcp:/,/^volumes:/p' /opt/mailcow-mcp/deploy/docker-compose.without-gate.yml)
```

If you installed it before 0.3.0, the line for filters is missing. You need it if you want to forbid them. With `MCP_ALLOW_FILTERS=false` in `mailcow.conf`, the last line `started` must then show `"allow_filters":false`:

```yaml
        MCP_ALLOW_FILTERS: ${MCP_ALLOW_FILTERS:-true}
```

A Compose file from before 0.6 also lacks the three lines for the [critical rights](#critical-rights). The boxes are offered without them. You need the lines only to switch a box off; the line `started` then shows `"allow_forward"`, `"allow_delete"` or `"allow_shared"` as `false`:

```yaml
        MCP_ALLOW_FILTER_FORWARD: ${MCP_ALLOW_FILTER_FORWARD:-true}
        MCP_ALLOW_FILTER_DELETE: ${MCP_ALLOW_FILTER_DELETE:-true}
        MCP_ALLOW_SHARED_FOLDERS: ${MCP_ALLOW_SHARED_FOLDERS:-true}
```

A Compose file from before 0.6 lacks the line for [writing contacts](#switching-writing-on), too. Without it, writing stays off.

It lacks the lines for calendars as well. Without them, calendars stay off. They need [the gate](#switching-calendars-on). Under `environment:` of `mailcow-mcp-gate`, add these two. The second is there already if you have added the lines for contacts. It is mailcow's own setting, and the gate needs it if your mailcow does not use port 443 for HTTPS:

```yaml
        MCP_ALLOW_CALENDAR: ${MCP_ALLOW_CALENDAR:-no}
        HTTPS_PORT: ${HTTPS_PORT:-443}
```

Under `environment:` of `mailcow-mcp`, add these three:

```yaml
        MCP_ALLOW_CALENDAR: ${MCP_ALLOW_CALENDAR:-no}
        MCP_ALLOW_CALENDAR_SHARED: ${MCP_ALLOW_CALENDAR_SHARED:-true}
        MCP_ALLOW_CALENDAR_INVITE: ${MCP_ALLOW_CALENDAR_INVITE:-false}
```

It also lacks the line for [selections](#many-messages-at-once). Without it, the default of 1000 applies. You need the line only to change that:

```yaml
        MCP_BULK_MAX: ${MCP_BULK_MAX:-1000}
```

## Switching to the gate

For those who have installed the add-on before 0.4.0. **It is voluntary:** the new image also works with your old file, as before. But then a break-in into the add-on is [a break-in into all of mailcow](#security-notes).

**Which kind do you have?** Look for `gate` in this line. `true` is with the gate, `false` is without. If the word is missing, the image is older than 0.4.0:

```bash
docker compose logs --no-log-prefix mailcow-mcp | grep '"event":"started"' | tail -n 1
```

In the test mailcow, `/mcp` was away for about 10 seconds during the switch. Nobody has to sign in again, and nothing changes in Dovecot and nginx.

1. **Get the new files,** and set the variables of [step 1](#1-get-the-files-and-note-your-values) again. Then make the backup described there. **Do not repeat it after step 3 below:** the way back needs your old files:

   ```bash
   git -C /opt/mailcow-mcp fetch --tags && git -C /opt/mailcow-mcp checkout v0.6.0
   ```

2. **Try the network** with the first command of [step 2](#2-check-the-network-the-image-and-the-address). It must print `network works`. Then see whether the image has a gate:

   ```bash
   docker pull "$IMAGE" && docker run --rm --entrypoint python3 "$IMAGE" -c 'import mailcow_mcp.gate' && echo "gate works"
   ```

   **Go on only if you have seen both.** Until here, nothing has changed.

3. **Change the files.** First the new one:

   ```bash
   command cp "$SRC/docker-compose.mailcow-mcp.yml" .
   ```

   If only the add-on is in your `docker-compose.override.yml`, replace that, too: `command cp "$SRC/docker-compose.override.yml" .`

   If there is more in it, take out the whole block `mailcow-mcp:` and the lines `mailcow-mcp-data:` and `mailcow-mcp-secret:`, and add the two lines of [step 3](#3-add-the-service). The data stays: the volumes keep their names.

   Have you changed something in the old block? If its line `image:` named a version, name one in the new file, 0.4.0 or later. A mount goes into [a file of your own](#settings). The settings in `mailcow.conf` stay as they are.

4. **Check the files.** This must print `isolated`, and no error. Whether the running containers are isolated, step 7 of the installation shows afterwards:

   ```bash
   docker compose config -q
   docker compose config --format json | jq -r '.services["mailcow-mcp"].networks | keys | if . == ["mailcow-mcp-inner"] then "isolated" else "STOP: the add-on is still in another network. Remove the service mailcow-mcp from docker-compose.override.yml" end'
   ```

5. **Remove the old container, then start both.** The first command frees the address for the gate. The old log goes away with the container, so [save it](#updating) first if you want to keep it:

   ```bash
   docker compose rm -sf mailcow-mcp && docker compose up -d mailcow-mcp
   docker compose ps mailcow-mcp mailcow-mcp-gate
   ```

6. **Do [step 7](#7-verify).** If you use the [hook](#8-optional-updates-and-crowdsec), it needs the new version, or it updates only the add-on and not the gate. This takes the old one out. Then add the new one as in step 8:

   ```bash
   sed -i '/^update_mailcow_mcp()/,/^update_mailcow_mcp || true/d' post_update_hook.sh
   ```

### The way back

If something does not work, go back. In the test mailcow, this took 8 to 12 seconds. **It restores the whole `docker-compose.override.yml`:** what you have added since the backup, for example for CrowdSec, you must add again.

Find the backup from before the switch, and set `BACKUP` to its directory. If the first command shows several, take the last one. If the block below then prints `STOP` because of the backup, take the one before:

```bash
grep -l '^ *mailcow-mcp:' /root/mailcow-mcp-backup-*/docker-compose.override.yml
BACKUP=/root/mailcow-mcp-backup-<date>
```

If it shows none, for example because you began with the gate, there is no way back. Then do steps 4 and 5 of [Uninstalling](#uninstalling), without the line `sed`, and steps 3 and 4 of the installation [without the gate](#without-the-gate-for-docker-older-than-28). With a private CA, also remove the `#` before the line with `/ca.pem`. The data stays.

```bash
(
  stop() { echo "STOP: $1"; exit 1; }
  OLD=$BACKUP/docker-compose.override.yml
  PROJECT=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' mailcow.conf)
  grep -qs '^ *mailcow-mcp:' "$OLD" && ! grep -q '^[^#]*docker-compose\.mailcow-mcp\.yml' "$OLD" ||
    stop "BACKUP is not set, or that backup is not from before the switch. Nothing was changed"
  docker compose rm -sf mailcow-mcp mailcow-mcp-gate || stop "the containers were not removed. The files are unchanged"
  command cp "$OLD" docker-compose.override.yml || stop "docker-compose.override.yml was not restored. Copy it from $BACKUP by hand"
  rm -f docker-compose.mailcow-mcp.yml
  docker compose config -q || stop "mailcow would not start like this. Correct docker-compose.override.yml now"
  docker compose up -d mailcow-mcp || stop "the add-on did not start. See the message above"
  docker network rm "${PROJECT}_mailcow-mcp-inner"
  echo "the old add-on is back"
)
```

**An older image needs the old file:** 0.3.0 has no gate. And bring back the old hook, if you had one.

## Switching contacts on

Contacts are off. **An update alone changes nothing:** there is no new box on the sign-in page and no new tool. [What the AI can do with them](#contacts) is described below.

**Before you switch them on:**

- **The address list of your domain contains all active mailboxes of the domain.** So it is useful even if nobody keeps contacts in SOGo. Every user who ticks the box can search it.
- **What is found goes to the provider of the AI.** That includes data of colleagues who do not know about it. Tell your users.
- You can switch the list off for each domain in mailcow: **Global Address List** in the settings of the domain. The change takes effect when SOGo is started again. The users' own address books are still searched.
- Users need an app password with DAV, **which also opens their calendar.**
- Read the [security notes](#security-notes).

Contacts are installed and switched on on a live mailcow, the pilot. Finding and reading contacts there has not been verified yet.

1. **You need the gate.** If you do not have it, [switch to the gate](#switching-to-the-gate) first. Without it, contacts stay off.
2. **Update the add-on**, see [Updating](#updating). Both containers need the new image. A new installation from the files of this version has the lines of the next point already.
3. **Older Compose file? Add three lines** to `docker-compose.mailcow-mcp.yml`. Under `environment:` of `mailcow-mcp-gate`:

   ```yaml
        MCP_ALLOW_CONTACTS: ${MCP_ALLOW_CONTACTS:-false}
        HTTPS_PORT: ${HTTPS_PORT:-443}
   ```

   and under `environment:` of `mailcow-mcp`:

   ```yaml
        MCP_ALLOW_CONTACTS: ${MCP_ALLOW_CONTACTS:-false}
   ```

   Or copy the file again, as in [New settings](#new-settings). `HTTPS_PORT` is mailcow's own setting. The gate needs it if your mailcow does not use port 443 for HTTPS.
4. **Allow contacts** in `mailcow.conf`, then start:

   ```
   MCP_ALLOW_CONTACTS=true
   ```

   ```bash
   docker compose config -q && docker compose up -d mailcow-mcp
   docker compose logs --no-log-prefix mailcow-mcp | grep '"event":"started"' | tail -n 1
   ```

   The line must show `"allow_contacts":true`.
5. **Each user** creates an app password with DAV, or adds DAV to the present one. Then they disconnect, connect again and tick **Read contacts**.

### Switching writing on

Writing is off, and an update alone changes nothing. It needs contacts switched on, as above. **Read [changing contacts](#changing-contacts) first.**

1. **Older Compose file? Add one line** to `docker-compose.mailcow-mcp.yml`, under `environment:` of `mailcow-mcp`, not of the gate:

   ```yaml
        MCP_ALLOW_CONTACT_WRITE: ${MCP_ALLOW_CONTACT_WRITE:-false}
   ```

2. Add `MCP_ALLOW_CONTACT_WRITE=true` to `mailcow.conf`, then `docker compose up -d mailcow-mcp`. The line `started` must show `"allow_contact_write":true`.
3. **Each user** disconnects, connects again and ticks **Write contacts**, and, if wanted, the boxes below it. The app password needs DAV, as for reading.

To switch it off again, set `MCP_ALLOW_CONTACT_WRITE=false` and run `docker compose up -d mailcow-mcp`. All connections lose the three rights at once; reading contacts stays.

### Switching contacts off again

Set `MCP_ALLOW_CONTACTS=false` in `mailcow.conf`, then `docker compose up -d mailcow-mcp`. All connections lose the permission at once. Mail stays. Users can then take DAV away from their app passwords again, unless they use calendars. Going back to the version before is possible, too: older versions ignore permissions that they do not know. This was read in the code, and tried only with filters.

## Switching calendars on

Calendars are off. **An update alone changes nothing:** no new box, no new tool, and connections that exist already get nothing. [What the AI can do with them](#calendar) is described below.

**Before you switch them on:**

- **What is read goes to the provider of the AI,** also from calendars that colleagues share with the user. Tell your users.
- Users need an app password with DAV, **which also opens their contacts.**
- Calendars have been tried only in a test mailcow with its SOGo, **not yet** on a live server or with a real AI application.
- Read the [security notes](#security-notes).

1. **You need the gate.** If you do not have it, [switch to the gate](#switching-to-the-gate) first. Without it, calendars stay off, and the log has `calendar_inactive`.
2. **Update the add-on**, see [Updating](#updating). Both containers need the new image.
3. **Older Compose file?** Copy it again, or add the lines by hand, see [New settings](#new-settings). **The gate needs two of them,** `MCP_ALLOW_CALENDAR` and `HTTPS_PORT`.
4. **Allow calendars** in `mailcow.conf`, with `read` or `write`. `write` includes reading. The third line is the default, keep it so, because [no tool invites yet](#calendar):

   ```
   MCP_ALLOW_CALENDAR=write
   MCP_ALLOW_CALENDAR_SHARED=false
   MCP_ALLOW_CALENDAR_INVITE=false
   ```

   Leave out the second line if users may let the AI write into calendars of others, a [critical right](#critical-rights). Then start:

   ```bash
   docker compose config -q && docker compose up -d mailcow-mcp
   docker compose logs --no-log-prefix mailcow-mcp | grep '"event":"started"' | tail -n 1
   ```

   The line must show `"allow_calendar":"write"`, or `"read"`. This does not check the two lines of the gate; compare them with step 3.
5. **Each user** creates an app password with DAV, or adds DAV to the present one. Then they disconnect, connect again and tick **Read calendars**, and, if wanted, the boxes below it.

**To switch them off again,** set `MCP_ALLOW_CALENDAR=no`, or `read` to forbid only changes, and run `docker compose up -d mailcow-mcp`. All connections lose the rights at once. Appointments that were created stay.

## Uninstalling

If you are in a new shell, start `bash`, go to the mailcow directory and set the variables of [step 1](#1-get-the-files-and-note-your-values) again. If you chose another address, set `ADDRESS` to it.

1. Users disconnect in their AI applications and delete their app passwords in mailcow.
2. Take the add-on off the web:

   ```bash
   rm -f data/conf/nginx/site.mailcow-mcp.custom data/conf/nginx/mailcow-mcp.conf
   docker compose exec nginx-mailcow nginx -t && docker compose exec nginx-mailcow nginx -s reload
   ```

3. Take its address out of `data/conf/dovecot/extra.conf`, or delete the file if you copied ours. **Do not skip this:** Dovecot would trust the next container that gets this address. The first command must no longer show it:

   ```bash
   docker compose exec dovecot-mailcow doveconf login_trusted_networks &&
     docker compose exec dovecot-mailcow doveadm reload
   ```

4. Remove the containers and their network **before** you change the Compose files:

   ```bash
   docker compose rm -sf mailcow-mcp mailcow-mcp-gate
   docker network rm "${PROJECT}_mailcow-mcp-inner"
   ```

5. Take the lines of the `include` out of `docker-compose.override.yml`, or delete the file if nothing else is in it. Then delete our file and the one with your changes to it, remove the settings, and check. If you go on without the gate and have a private CA, also remove the `#` before the line with `/ca.pem` in the new file:

   ```bash
   rm -f docker-compose.mailcow-mcp.yml my-changes.yml
   sed -i -E '/^MCP_(MAX_PERMISSION|ALLOW_FILTERS|ALLOW_CONTACTS|ALLOW_CONTACT_WRITE|ALLOW_CALENDAR|ALLOW_CALENDAR_SHARED|ALLOW_CALENDAR_INVITE|ALLOW_FILTER_FORWARD|ALLOW_FILTER_DELETE|ALLOW_SHARED_FOLDERS|BULK_MAX|SEND_LIMIT_PER_HOUR|MAX_RECIPIENTS|ATTACHMENT_MAX_MB|FORWARD_MAX_MB|REFRESH_TOKEN_DAYS|REQUIRE_APP_PASSWORD|ALLOW_DCR|IPV4_ADDRESS|INNER_NETWORK|PUBLIC_URL|TLS_CA_FILE)=/d' mailcow.conf
   docker compose config -q
   ```

6. If you installed them, take our part out of `post_update_hook.sh`, and the mounts out of your CrowdSec service. Run `docker compose up -d crowdsec`, then remove the files:

   ```bash
   rm -f crowdsec/acquis.d/mailcow-mcp.yaml crowdsec/parsers/s01-parse/mailcow-mcp.yaml \
     crowdsec/parsers/s02-enrich/mailcow-mcp-ai-providers.yaml crowdsec/scenarios/mailcow-mcp-bf.yaml
   rmdir crowdsec/acquis.d crowdsec/parsers/s01-parse crowdsec/parsers/s02-enrich crowdsec/parsers crowdsec/scenarios crowdsec 2>/dev/null
   ```

   `rmdir` removes only directories that are empty.

7. Delete the data and the image. **This cannot be undone:**

   ```bash
   docker volume rm "${PROJECT}_mailcow-mcp-data" "${PROJECT}_mailcow-mcp-secret"
   docker image rm "$IMAGE"
   docker image ls -a -f label=org.opencontainers.image.title=mailcow-mcp
   ```

   Each update leaves the image before it on the disk. It can be listed without a name. Remove all that are still listed, with `docker image rm <image ID>`. If you had a private CA, also delete `data/assets/ssl/mailcow-mcp-ca.pem`.

8. Nothing must be left:

   ```bash
   docker ps -a | grep mailcow-mcp
   docker network ls | grep mailcow-mcp
   docker volume ls | grep mailcow-mcp
   docker image ls -aq -f label=org.opencontainers.image.title=mailcow-mcp
   grep -rlE 'mailcow-mcp|mailcow_mcp|MCP_' docker-compose.override.yml docker-compose.mailcow-mcp.yml my-changes.yml mailcow.conf post_update_hook.sh crowdsec data/conf/nginx data/conf/dovecot 2>/dev/null
   grep -sF "${ADDRESS:?is not set}" data/conf/dovecot/extra.conf
   ```

Then delete `/opt/mailcow-mcp` and your backup.

**If mailcow does not start and you have no time:** `docker compose rm -sf mailcow-mcp mailcow-mcp-gate`, take the two lines out of `docker-compose.override.yml`, `docker compose up -d`.

## Good to know

### Ending access

- **Disconnecting** in the AI application ends access at once if the application tells the server. The log then shows `connection_ended` with `revoked`.
- **Filters stay,** whatever you do here. [Look at the active one](#filters) if the application could manage filters.
- **Deleting the app password** always works, but it can be accepted for up to about 10 minutes more.
- **To be sure at once,** stop the add-on: `docker compose stop mailcow-mcp`. This cuts off everybody.
- Taking IMAP away from a mailbox does **not** stop its app passwords. mailcow treats them separately.

### Filters

A filter is stronger than the other tools: it works for every future mail, without the AI, **and it goes on when the access has ended or the app password is deleted.** So the add-on checks each script itself, before it is stored and before it is activated, and does not rely on the AI.

**To see the active filter,** sign in to mailcow with the mailbox and choose **Show active user sieve filter**. It shows the text. The filters in webmail (SOGo) show only what was made there. To switch a filter off, let the AI application activate another script, or change your filters in webmail and let SOGo activate its own script again.

| | |
|---|---|
| Possible | Sort mail into the user's own folders, which must exist; mark it; keep it; stop. Conditions on sender, recipient, subject and other headers, text, size and date, with `*` and `?` |
| Only together with **Send** | Automatic replies. They must have `:days` with at least 1, so that nobody gets an answer to every mail |
| Only with a [critical right](#critical-rights) | Forwarding (`redirect`) to listed addresses; rejecting and deleting (`discard`, `reject`, `ereject`) |
| Refused | The flag `\Deleted`, notifying, other scripts (`include`), changing headers, variables, and everything else that is not on [the list](docs/superpowers/specs/2026-12-25-sieve-filters-design.md#5-rules-for-scripts) |

- **Without the right for it,** a rule that forwards, rejects or deletes is accepted only if **exactly the same rule** is in the script `sogo` or in the active script. Only spaces, line ends and comments may differ. A different address or condition makes it a new rule, and it is refused. The same holds for an automatic reply without **Send**, and for a folder that does not exist. So the AI can keep such a rule, move it or leave it out, but not write a new one.
- **For a filter that is refused, use webmail,** or give the connection the right. A script with a refused rule that is not in the webmail's script can be read by the AI, but not changed, renamed or deleted under its name. While it is the active script, the AI can copy it under a new name; otherwise it cannot.
- **Instead of deleting mail,** a filter can move it to the trash.
- **Only one script is active at a time.** Activating one switches the one before off, also an automatic reply in it.
- **webmail (SOGo)** keeps its filters, forwarding and automatic reply in one script with the name `sogo`. The AI can read and activate it, but not change it. If another script is active, those of SOGo do not work, also not one that the user saves in the webmail afterwards. SOGo then shows a warning that an external script is active, and a button to take over. Seen with a real SOGo; the button was not tried.
- **An AI can activate `sogo` again,** including a forwarding that the user has set up there.
- **While `sogo` is active, activating another script changes nothing at first.** The AI gets the question back and has to say what happens to the webmail's rules, see [below](#taking-over-your-webmail-filters).
- **A filter that moves mail keeps mailcow from sorting spam.** mailcow's own filters are not visible to the add-on. Those that run before the user's always run. Those that run after it, such as the one that puts spam into Junk, run only if the mail is still kept. So spam that matches a `fileinto` of the user lands in that folder, not in Junk. This was tested. To avoid it, a filter can ask first: `if allof (not header :contains "X-Spam-Flag" "YES", ...)`. The description of the tool tells the AI to do so.
- What a tool overwrites or deletes is returned to the AI application, so the text is not lost at once. The add-on keeps no copy.
- A script may have 64 KB, its name 128 characters and 200 bytes. Umlauts take two bytes, emoji four.
- All that a script looks for in the text of mails (`body`) may have 500 bytes together, and each term counts one more: about 30 terms of 15 letters. More would keep Dovecot busy for a long time with a large mail.
- What a script compares with headers, such as sender, recipient and subject, or with flags is limited, too (since 0.4.0). Normal filters are far below: about 1,000 addresses looked for in three headers still fit. **What you can reach first is the number of rules,** at about 200 with three headers each: then put more addresses into one rule instead of making many rules, and use `:is` with whole addresses. [All limits](docs/superpowers/specs/2026-12-25-sieve-filters-design.md#5-rules-for-scripts).
- A script that was stored before and is above this limit keeps running. The AI can read, rename and delete it, but not activate it, and can replace it only with one within the limit.
- Regular expressions (`:regex`) are allowed in the POSIX syntax, for example `^\[?(invoice|rechnung)[ #:-]*[0-9]{4,10}`. `\d`, `\w` and references such as `\1` are not: write `[0-9]` and `[[:alnum:]_]`. `^` and `$` mean the beginning and end of the whole text, not of a line. Very complex ones are refused, because some of 30 bytes already use up the memory of Dovecot, and in the text of mails only simple ones are allowed. Dovecot reads a letter such as `ä` as two characters, so write `(u|ü)` instead of `[uü]`. [The spec](docs/superpowers/specs/2026-12-25-sieve-filters-design.md#5-rules-for-scripts) has the details.
- If the AI application leaves before a change was sent to Dovecot, the change is given up. After that, it is finished, and nobody sees the result.

**For admins:** do not add `variables` or `encoded-character` to `sieve_implicit_extensions` in Dovecot. mailcow does not. Scripts could then use them without naming them, and a folder name could become another one after the add-on's check.

### Many messages at once

`move_messages`, `trash_messages`, `set_flags` and `set_labels` take up to 50 messages by ID. For more, the AI first fixes a **selection**, with **Organise**:

1. `select_messages` picks messages of one folder by the filters of `search_messages`. It changes nothing, and says how many messages there are, how many are unread, their period, the most frequent senders, and the newest and oldest ones. The selection is fixed: new mail is not added. It is kept for 15 minutes.
2. The AI passes the selection to one of the four tools, with the source folder and the expected number of messages. If they do not match, nothing happens. Many applications show this input before the call, so you can judge it: "812 messages from INBOX to Archive".
3. The answer says how many were changed, not changed and unknown. It can give two new selections, both kept for 24 hours: `undo`, the changed messages, for the way back, and `rest`, what was not begun because the connection ended, to go on with.

`undo` does not always have every changed message. A moved message whose new ID is not known is missing, and so is a message that had one of the marks or labels already: take one mark or label per call to have all in `undo`.

| Limit | Value |
|---|---|
| Messages in one selection | 1,000. [`MCP_BULK_MAX`](#settings) lowers it, `0` switches selections off. If more match, no selection is made |
| Into or out of the junk folder | 100 per call, because it also trains the spam filter |
| Changed through selections | 5,000 per mailbox and hour |
| Calls with a selection | one at a time for each mailbox |

Selections are kept in memory only: a restart of the add-on or the end of the connection forgets them, the way back included. They never go into or out of folders of other people.

### Labels

The AI can add and remove labels with `set_labels`, show them, and search and select by them. There are five standard ones, which webmail (SOGo) and Thunderbird know: **important, work, personal, to do, later**. Besides these, only labels and keywords that the folder has already can be used (`list_labels`); **no new ones are created**, and a folder has room for 26 only. If you have renamed a label in your mail program, the add-on does not see the new name.

### Critical rights

Four things are refused unless the user ticks a box of their own on the sign-in page. **No box is ticked by default,** and a connection that exists already gets none by an update: disconnect and connect again. An administrator can [remove each box](#settings).

| Box | Needs | What it allows, and the risk |
|---|---|---|
| **Filters may forward mail to others** | **Manage filters** | `redirect`, **only to the addresses that you list below the box**, one per line or separated by commas. Without a valid address the sign-in page does not go on. A script may have at most 10 forwardings that you do not have already. **A new address needs a new sign-in.** Forwarded mail leaves your mailbox, also after the access has ended. A hostile mail may try to make the AI set up a forwarding, and only the list limits where it can go |
| **Filters may delete or reject mail** | **Manage filters** | `discard`, `reject` and `ereject`. **Such mail may be lost for good,** also after the access has ended. `reject` and `ereject` also make the mail server **send a bounce** to the sender's address, which can be forged (backscatter). So this right can cause outgoing mail even without **Send** |
| **Move mail into and out of shared folders** | **Organise** | Moving messages into folders of **another person** that are shared with you, and out of them. Others can read what is moved there, and what is moved out is gone for them. Into such a folder, only messages given by ID go (at most 50, never a selection), and only if you may add and read messages there. A Trash folder of another person is refused as the target, and `trash_messages` still refuses messages in shared folders. **Known limitation:** folders of your own that you share with others are not covered. The AI can move messages there as into any folder of yours, also with a selection, and filters can file mail there, without this right and without a warning |
| **Write into calendars that belong to others** | **Create, change and delete appointments** | [Creating, changing and deleting appointments](#calendar) in calendars that others share with you, if SOGo allows it, too. **Others see what is written there, and what is changed or deleted is changed for them.** Offered only if the admin has [switched calendars on](#switching-calendars-on) with `write` |

The listed addresses are never written to the log. The log has a line [`forwarding_added`](docs/logs.md#all-events) with the number of new forwardings. Variables, `include`, `notify` and the flag `\Deleted` stay refused with every box.

### Taking over your webmail filters

Only one script is active at a time, and webmail (SOGo) shows only its own. So that your forwarding, automatic reply and sorting do not stop when the AI's script becomes active, the AI can take them over:

1. `take_over_sogo_rules`, with a name for the new script, copies the text of `sogo` unchanged into it. The copy is **not active**, and `sogo` is not changed. No critical right is needed for this: the rules are yours.
2. `put_sieve_script` with `replace` adds the AI's rules to the copy. Your rules that forward or delete must stay exactly as they are, unless the connection has the right for them.
3. `activate_sieve_script` first changes nothing and answers `decision_needed`: how many rules of `sogo` the new script does not have, and whether forwardings or an automatic reply are among the webmail's rules. **You choose,** and the AI calls it again with `sogo_rules`: `taken_over`, accepted only if every rule of `sogo` is in the new script, or `switch_off`, then the missing rules stop. Or keep `sogo` active.

The add-on cannot check that the AI really asked you. What to know:

- **Changes that you make in webmail afterwards have no effect** while the AI's script is active. `list_sieve_scripts` says how many of SOGo's rules the active script does not have, so that the AI can offer to take them over.
- **The way back:** activate `sogo` again. It is unchanged.
- Rules that are switched off in SOGo are not in its script, so they are not taken over.
- If `sogo` uses `variables`, `encoded-character` or `include`, **nothing is created.** This includes SOGo's notification to another address. Switch these parts off in webmail, or stay with SOGo.

### Programs for Sieve

To see or change the active script without the AI:

- **See it:** sign in to mailcow with the mailbox and choose **Show active user sieve filter**.
- **Edit it:** a program that speaks ManageSieve, with the server `MAILCOW_HOSTNAME`, port 4190, STARTTLS, and an app password that allows Sieve. No such program has been tried with this add-on yet.
- **Check it:** the tool `check_sieve_script` checks a script before it is stored. A test mail shows what it does.

### Contacts

With **Read contacts**, the AI has two tools that only read. With **Write contacts**, it has [three more](#changing-contacts).

- **`find_contacts`** searches the user's own address books in SOGo, the address list of the domain, and the books that others share with the user, once the user has subscribed to them in SOGo. Each word of the query must appear in the name, an e-mail address or the company, in any order, ignoring case. It returns at most 25 people, with name, e-mail addresses, company and the book.
- **`get_contact`** reads one of them: also phone numbers, postal addresses, nickname, title, birthday and note. It says whether there is a photo, but does not pass it on.

No tool lists a whole address book. The add-on keeps no copy: each search reads the books again. If a book could not be read completely, the answer says so.

It works only if all three are true: the admin allows it, the user ticked it, and the app password allows DAV. Connections that exist already do not get it by an update.

#### Changing contacts

The admin allows it with `MCP_ALLOW_CONTACT_WRITE=true`, and the user ticks a box on the sign-in page. **No box is ticked by default.** It needs **Read contacts**, and an app password with DAV.

| Box | Needs | What it allows |
|---|---|---|
| **Write contacts** | **Read contacts** | `create_contact`; `update_contact` for name, nickname, title, company, phones, postal addresses, note and birthday, and for **adding** an e-mail address after those the contact has |
| **Change or remove an existing e-mail address** | **Write contacts** | Also removing, replacing or reordering addresses, or putting a new one before them. **A changed address can send later mail to somebody else** |
| **Delete a contact** | **Write contacts** | `delete_contact`, one contact per call. **A deleted contact may be lost for good** |

- **Only the user's own address books are written.** The address list of the domain and books that others share stay read-only.
- **It never silently changes an address.** Without the second box, such a change is refused and nothing is written. With it, the result of the change lists the addresses before and after.
- A **change** is written only if the contact did not change while the add-on was writing it; otherwise nothing happens and the answer says to read it again. A **deletion** is not guarded this way: SOGo carries out a delete even if the contact changed meanwhile, so a delete can discard a change made in SOGo in between. **In either case, a change made in SOGo between an earlier read by the AI and the write is not detected.** So the AI should read the contact again just before it changes a list, because the whole list is replaced: a phone number added in SOGo meanwhile would be lost without notice.
- A list given to `update_contact` replaces the whole list of that kind. See the [limits](#limits) for contacts with more than 20 values.

### Calendar

Off until the admin [switches it on](#switching-calendars-on). The app password needs DAV. **No box is ticked by default:**

| Box | Needs | What it allows |
|---|---|---|
| **Read calendars** | | `list_calendars`; `find_events`, for at most 92 days; `get_event`, everything about one appointment; `find_free_time`, gaps in the user's own calendars, for at most 31 days |
| **Create, change and delete appointments** | **Read calendars** | `create_event`, `change_event` and `delete_event` in the user's own calendars |
| **Write into calendars that belong to others** | the box above | The same in calendars that others share with the user, if SOGo allows it, too. A [critical right](#critical-rights) |

**The box "Invite people to appointments" is not offered,** because no tool uses this right yet: nobody can be invited. Do not set `MCP_ALLOW_CALENDAR_INVITE=true`: a connection with the tick could get the ability with a later update.

- **SOGo sends mail by itself** when an appointment with participants is stored, changed or deleted. So the add-on writes no participants and no organizer, and **an appointment that has any can be read, but not changed or deleted.** Use SOGo for it.
- **New appointments are private.** By mailcow's defaults, everybody in the domain can read the normal ones of the others, and sees only the time of private ones. A changed appointment stays as it was, and the answer says who may read it.
- **A series** can be changed or deleted as a whole, or one time of it; "this and all following" is not possible. The AI has to say which. The times of a whole series cannot be changed if it has exceptions. With a new start for the whole series, its first time moves: a start at or after its second time is refused, because the times before would be lost. So a daily series cannot be moved by a whole day to later.
- **A change is written only if the appointment is still as the AI read it.** Parts that the add-on does not know are kept. Afterwards it is read again, and the answer says if something differs.
- **SOGo does not check this when deleting.** The add-on reads the appointment directly before. What somebody changes within that moment is lost, and if they add participants, SOGo may send these a cancellation. In the same way, an appointment that somebody deletes directly before a change can come back.
- **A deleted appointment cannot be restored completely.** The answer has what the tools can create again, and names what is lost, such as other alarms.
- **What could not be read is reported,** never shown as "no appointments" or as free time. This also holds for rules of series that the add-on cannot calculate.
- The add-on does not know the user's time zone. The AI has to give one, or ask.

| Limit | Value |
|---|---|
| Changes | 30 per hour and 100 per day for each mailbox: creating, changing and deleting together. What was sent to SOGo counts, also if SOGo refused it. **Kept in memory only: a restart of the add-on begins again at zero** |
| Events in a result of `find_events`; gaps in one of `find_free_time` | 25, at most 50, plus up to 20 whose times are not known; 20. More are reported |
| Calendars in a call; answer of one calendar | 20; 20 MB |
| One appointment when reading; when writing | 1 MB; 256 KB |
| Title and place; description | 500 characters each; 10,000 |
| A new series | At most 730 times, or an end within 10 years, or no end. **With a number of times, a monthly series of more than 656 is refused,** and a yearly one of more than 644: the add-on could not calculate all of them. It is fewer for days that not every month has, such as the 31st. Use an end date, or none |
| Requests to SOGo at a time | 1 for each mailbox, 4 for the server, together with contacts. A call takes at most 30 seconds |

**Known limitations:**

- **A series at a time that the change to summer time skips,** such as 02:30: the add-on and SOGo show that one day differently, for example 03:30 and 01:30. The AI can delete this one time, but not change it alone.
- **A private appointment of somebody else may be reported as public.** SOGo shows the user only "(Private event)", without saying that it is private. No more than that is passed on.
- **A calendar shared with the role "create only" is listed as writable,** although nothing in it can be read.
- For a few time zones with irregular summer time, such as Asia/Jerusalem or America/Santiago, the description of the zone that is stored with an appointment is wrong for some years. Another program that relies on it may show a wrong time.
- Not included: tasks, answering invitations, new calendars, sharing, free time of other people, alarms by mail, attachments and links. Links in an appointment are shown to the AI, but the add-on never opens them.

### Limits

- Moving mail works only within a user's own folders, unless the connection has the right for [shared folders](#critical-rights). Without it, messages in shared folders can be read and marked, but not moved out of them (since 0.4.0): they would be gone for everybody who uses the folder. Moving to the trash never works from a shared folder.
- Folders can be created, renamed and deleted only among a user's own ones, and not the special ones, such as Inbox and Sent. **Deleting moves a folder to the trash** with everything in it. Only the user can delete it for good, in webmail or a mail program.
- After renaming or deleting a folder, filter rules and mail programs still use its old name.
- A new folder inside one that you share with others is shared with them, too.
- Conversations are searched in one folder, among the messages nearest to the given one: at most 10,000, and fewer if the server takes more than 20 seconds. The answer then has `incomplete`. Messages with only the same subject are not joined.
- A search for sender, recipient, subject or text goes back in time: 30 days, then periods that double. After 25 seconds it returns what it found, with `reached_back`, without `total`, and with a `next_cursor` to go on.
- With mailcow's full-text search, which new installations have, sender and subject are found by the beginning of a word: `voice` does not find "Invoice".
- With full-text search, the first search in the text of a very large folder can end with "took too long", because the mail server is still building its index. Try again after a few minutes. In a test with 100,000 small messages, it worked after about five minutes.
- About ten slow requests at once over one connection can get "Too many requests for this mailbox are running". Nothing is lost; try again.
- Drafts do not keep Bcc recipients.
- If the connection breaks while a mail is being sent, the answer is that it may have been sent. Look into **Sent** before you repeat it. The add-on never repeats a send by itself.
- After `doveadm reload`, the first sign-in with **Send** may fail once.
- Clients need MCP 2026-07-28 or 2025-11-25. The version 2025-03-26 is not supported.
- Nobody can be invited to appointments. The [calendar](#calendar) has its own limits. See also the [roadmap](docs/roadmap.md).
- There are no distribution lists and no photos, and no bulk changes or merging of duplicates.
- **Editing a contact that has more than 20 phone numbers or postal addresses can lose the ones beyond 20:** an update replaces the whole list, and the read tools show only the first 20. Edit such a contact in SOGo.
- A change to an e-mail address beyond the first 20 of a contact may not be visible in the result of the change, although the check for the second box still covers it.
- A search looks only at the first 20 e-mail addresses of a contact. "Mueller" does not find "Müller".
- Contacts and calendars are not supported with `NGINX_USE_PROXY_PROTOCOL=y` in `mailcow.conf`. This was not tried.
- Mailboxes with `'`, `#`, `/`, `?` or `~` in their address have no contacts and no calendars, because SOGo cannot handle them. Mail works.

### Not tested yet

- the gate with a public certificate: on the separate machine of the next point, it came from a private CA
- the gate on more servers than two: the test mailcow with Docker 29.10.2, and on 2026-12-27 a separate machine with Docker 28.5.2 and 29.10.2, its firewall and its published ports. Both had Compose 5.8.1. With Compose 2.20.3 to 2.40.3, only whether it reads the files correctly was tried. Docker 24 and 25 were not tried at all
- the gate with a real AI application. On the separate machine, a script signed in with the published description of Claude Code, which the add-on fetched through the gate
- a ban by CrowdSec, other than offline. netfilter banned a real IPv4 address with the finished gate, and an IPv6 address with a trial version of it, each after the tenth wrong password
- real AI applications for more than a few hours. In a first pilot with version 0.1.0, Claude Code used all tools of that time, ChatGPT read and sent mail, and claude.ai signed in
- the [Quickstart](#quickstart) with the published files and image of this version. On the separate machine, both steps were run with Docker 29.10.2, with a copy of the files, an image from a local registry and the certificate of a private CA
- claude.ai and ChatGPT with the tools for folders and filters
- filters together with a real SOGo, beyond the take-over: in the test mailcow, the settings were saved through SOGo's API as the webmail saves them, not by clicking in it, and SOGo's button was not clicked
- the critical rights and the take-over of webmail filters with the add-on as installed, on a live server, or with a real AI application. The take-over was tried in the test mailcow with its SOGo: a filter, a forwarding and an automatic reply, with mail before and after
- a search for contacts, or reading one, with the finished add-on on a live server, or with a real AI application. Searching and reading were tried in the test mailcow with its SOGo. Also not tried: an international domain
- creating, changing and deleting contacts on a live server, or with a real AI application. Creating, changing and deleting were tried in the test mailcow with its SOGo, a kept photo and a concurrent change included
- **calendars** on a live server, or with a real AI application. The tools were tried in the test mailcow with its SOGo, also through the real gate. There, creating, changing and deleting sent no mail to two mailboxes of the server; mail to other addresses was not watched
- the new box **Manage filters** on the sign-in page on an iPhone. The page of version 0.2.0 worked there
- [labels](#labels) in Thunderbird. In webmail (SOGo), the five standard ones were tried in the test mailcow
- going back by more than one version
- IPv6, apart from signing in, single calls of tools, and netfilter's count and ban
- mailcow's real `update.sh` when there is a newer mailcow. On the separate machine it ran twice with `--force`, from 2026-12a to the same version, once with the old and once with the new hook. The connections survived
- a long time in operation

## Security notes

- **A mail can contain instructions for the AI.** The add-on marks mail content as untrusted and removes much hidden text, but the AI decides. With **Send**, a hostile mail could make it forward mail to strangers. Use `MCP_MAX_PERMISSION=organise` where nobody needs to send, and let the AI application ask before each change.
- **With Read contacts, a hostile mail can make the AI read out contacts bit by bit,** and send them away, for example with **Send**. The permission makes that slower: it is off, a search returns at most 25 people, and no tool lists a book. **It does not prevent it.** Look [at the log](docs/logs.md#every-day) for many searches, and keep `MCP_ALLOW_CONTACTS=false` where nobody needs it.
- **With Write contacts, a hostile mail can make the AI create or change contacts,** and with the two boxes below it redirect later mail by changing an address, or delete contacts. The boxes are off by default. Keep `MCP_ALLOW_CONTACT_WRITE=false` where nobody needs it.
- **With Read calendars, a hostile mail can make the AI read out appointments,** and send them away, for example with **Send**. With the right to change them, it can also create, change or delete some, at most 30 per hour, and with the critical right in calendars of others, too. Keep `MCP_ALLOW_CALENDAR=no` where nobody needs it, or `read`.
- **An appointment can contain instructions, too,** for example an invitation from a stranger. The add-on marks its text as untrusted.
- **Text in a contact can contain instructions, too.** Others write into shared books and into the address list. The add-on marks all of it as untrusted.
- **With Manage filters, a hostile mail could make the AI create a filter.** Without a [critical right](#critical-rights) it cannot write a new rule that forwards, rejects or deletes mail, but it can hide it, for example in the trash or in a folder that nobody reads, and with **Send** answer automatically. Look [at the log](docs/logs.md#every-day) for changes, and set `MCP_ALLOW_FILTERS=false` where nobody needs it.
- **With a critical right, a hostile mail can do more:** forward future mail to a listed address, delete or reject mail, or move mail where others read it. Tell users to tick a box only if they need it, or remove the boxes with [the settings](#settings).
- **If somebody takes over the add-on,** they get the app passwords that are used meanwhile, and the mail behind them. But the add-on does not reach mailcow's internal services: the gate leads to none of them, and Postfix asks for a password. **With contacts or calendars, the gate also leads to mailcow's public website,** through nginx, but never to SOGo itself. So nobody can control mailcow's containers from there, or send mail through Postfix without a password. But see DAV below. What remains:
  - **The add-on's pages are on mailcow's own web address.** A taken-over add-on could show a page that acts with the mailcow session of whoever opens it, or asks for the main password. If that is an admin, all of mailcow is open. **So do not open the add-on's pages in a browser that is signed in to mailcow as admin.** Use a private window.
  - **It can guess passwords and give any client address.** A ban then hits others, not the attacker. With contacts or calendars, this works through nginx, too.
  - **With contacts or calendars, the app passwords that are used meanwhile open DAV.** DAV can also change contacts and calendar, even where the add-on itself only reads. With such a password, it can also make SOGo send invitations by e-mail to anybody in the name of these users, even without **Send** or SMTP.
  - **It reaches the server's own public web address,** like anybody on the internet. But mailcow's nginx may believe a client address that the add-on sends there. This was read in mailcow's template, not tried.
  - **It can send data to the internet.** Nobody can change [the gate's log](docs/logs.md#every-day) from the add-on, so look there. It names only hosts that were really connected. Names that do not resolve or are not public are only counted, and data can leave inside such names.
  - Whoever takes over the gate as well can do as much as without it.
- **Without the gate, treat all of mailcow as taken over then.** The container is in mailcow's network, where dockerapi, PHP-FPM and Postfix ask for no password. [Switch to the gate](#switching-to-the-gate) if you can. Until then, [watch the logs](docs/logs.md), and [pin the image](#updating).
- **`mynetworks` in Postfix's `extra.cf` can undo a part of this.** Postfix asks no password from the addresses in it. Look: `docker compose exec postfix-mailcow postconf mynetworks`. Bad are `10.0.0.0/8` and any other entry that contains the add-on's network, `10.222.211.0/28` or your `MCP_INNER_NETWORK`, or a part of it.
- **With Docker's normal settings, any container on the server can send mail through mailcow without a password,** with or without this add-on. It uses mailcow's published ports, and Postfix takes it for a part of mailcow's network. The add-on behind its gate is the exception: it cannot reach these ports.
- **The sign-in page is one more place to try passwords**, also if you have closed the IMAP port to the internet. So step 5 and real client addresses matter.
- **In two cases, a main password is accepted.** The add-on recognises it by trying protocols that an app password for this purpose does not have: Sieve and POP3, or only POP3 if **Manage filters** is ticked. So the main password gets in if both Sieve and POP3 are disabled for the mailbox, and with **Manage filters** if POP3 is disabled. In the second case, without the tick, the page cannot tell it from an app password with Sieve, and says first not to use a main password. A third case is rare: if mailcow's PHP answers the POP3 check with an unusual error, such as 403 or 429, right after the other checks have worked, Dovecot reports a wrong password, and the add-on takes the main password for an app password. This was read in mailcow's source, not tested.
- **Do not ban the servers of AI providers.** One address stands for all users of that provider. Normal refusals, such as expired tokens, come from there.
- **Floods of requests are the job of CrowdSec, netfilter or a web application firewall.** The add-on limits its own memory and storage, but a flood can push out sign-ins that are not finished, and fills the log.
- nginx disconnects clients that do not read an answer for 60 seconds.
- **Backups:** keep the volume `mailcow-mcp-secret` apart from `mailcow-mcp-data`. App passwords are encrypted in the database. Opening them needs both volumes and a token that only the AI application has.
- **`HTTP_REDIRECT=n` in `mailcow.conf`:** the add-on then answers without TLS, too. Use that only behind a proxy that adds TLS.

An AI-assisted [security review](docs/security-review.md) lists the known weaknesses. To report one, see [SECURITY.md](SECURITY.md).

## Compatibility with mailcow updates

git ignores the files of steps 3, 5 and 6, so mailcow's `update.sh` does not touch them. An exception is `docker-compose.mailcow-mcp.yml`: `git status` shows it as a new file. `update.sh` leaves it alone, too; only after a merge conflict it commits the file locally, and it stays in place. The conflict was read in its source, not tried. `post_update_hook.sh` and a `my-changes.yml` are shown as new files, too, and stay. Docker Compose merges `docker-compose.override.yml` with mailcow's own file at every start. After an update, repeat [step 7](#7-verify).

## File overview

```
deploy/
  docker-compose.mailcow-mcp.yml              ← the add-on and its gate
  docker-compose.override.yml                 ← names the file above, to copy or merge
  docker-compose.without-gate.yml             ← instead of both, for Docker older than 28
  post_update_hook.sh.example                 ← optional: updates the add-on after mailcow
  data/conf/nginx/
    site.mailcow-mcp.custom                   ← the web addresses
    mailcow-mcp.conf                          ← keeps sign-in data out of nginx's log
  data/conf/dovecot/
    extra.conf                                ← one line to add
  crowdsec/                                   ← optional
    acquis.d/mailcow-mcp.yaml                 ← which log to read, and the mounts
    parsers/s01-parse/mailcow-mcp.yaml        ← reads the log
    parsers/s02-enrich/mailcow-mcp-ai-providers.yaml  ← no bans for AI providers
    scenarios/mailcow-mcp-bf.yaml             ← bans after more than 10 wrong passwords
```

## More documentation

- [Pilot](docs/pilot.md): install, test and remove on one day
- [Reading the logs](docs/logs.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Security review](docs/security-review.md)
- [Roadmap](docs/roadmap.md) and [changelog](CHANGELOG.md). For maintainers: [releasing](docs/releasing.md)
- [mailcow's documentation](https://docs.mailcow.email/)

## Licence

[MIT](LICENSE)
