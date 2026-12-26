# mailcow-mcp

Lets the users of a [mailcow: dockerized](https://github.com/mailcow/mailcow-dockerized) server connect their own AI client to their mailbox, over the Model Context Protocol (MCP). It is one more container, added through `docker-compose.override.yml`. No file that mailcow tracks is changed.

> **Early version 0.3, not production ready.** Test it with a separate mailbox first, and read [what has not been tested](#not-tested-yet).

> **What the AI reads leaves your server.** The text and attachments of every mail that an AI client opens go to the provider of that AI. Tell your users.

## What this does

- **Read:** list folders, search and read mail, show conversations, get attachments
- **Organise:** mark, move, move to the trash, save drafts, manage folders
- **Send:** send, reply and forward. Off unless the user ticks it, and admins can forbid it
- **Manage filters:** read, create, change and delete the user's mail filters (Sieve). Off unless the user ticks it, and admins can forbid it. [Filters that forward, reject or delete mail are refused](#filters)
- **App passwords only:** users sign in on a page of your own server with an [app password](#create-an-app-password). Main passwords are refused
- **No new open port, no DNS record, no API key:** everything goes through mailcow's nginx, at `https://<your mailcow>/mcp`
- **Works with mailcow's protection:** netfilter can ban whoever guesses passwords. Files for CrowdSec are included

## Quickstart

You need mailcow 2026-12a, the tested version, Docker 28 or later with Docker Compose 2.20.3 or later, a valid HTTPS certificate for its name, and port 443 reachable from the internet, see the [prerequisites](#prerequisites).

The commands are for a standard mailcow in `/opt/mailcow-dockerized` that has no `docker-compose.override.yml` and no `data/conf/dovecot/extra.conf`. They check this first. If they print `STOP`, use the [full installation](#installation), which also covers mailcow together with other add-ons such as CrowdSec. Its commands need the variables from its step 1, also if you begin at a later step.

**1. Start the add-on.** Run this as root:

```bash
[ -e /opt/mailcow-mcp ] || git clone --branch v0.3.0 https://github.com/JoeRu/mailcow-mcp /opt/mailcow-mcp
cd /opt/mailcow-dockerized && (
  SRC=/opt/mailcow-mcp/deploy
  IMAGE=ghcr.io/joeru/mailcow-mcp:latest
  PROJECT=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' mailcow.conf)
  NET=$(sed -n 's/^IPV4_NETWORK=//p' mailcow.conf)
  INNER=$(sed -n 's/^MCP_INNER_NETWORK=//p' mailcow.conf)
  stop() { echo "STOP: $1"; exit 1; }
  [ -d "$SRC" ] || stop "the files of the add-on are missing"
  git -C "$SRC" tag --points-at HEAD | grep -qxF v0.3.0 || stop "/opt/mailcow-mcp is not at v0.3.0. Get that version there, or move the directory away"
  [ "${NET:-172.22.1}" = 172.22.1 ] || stop "mailcow uses another network"
  for f in docker-compose.override.yml docker-compose.mailcow-mcp.yml data/conf/dovecot/extra.conf data/conf/nginx/site.mailcow-mcp.custom data/conf/nginx/mailcow-mcp.conf; do
    if [ -e "$f" ] || [ -L "$f" ]; then stop "$f exists already"; fi
  done
  docker network create --internal --subnet "${INNER:-10.222.211.0/28}" -o com.docker.network.bridge.gateway_mode_ipv4=isolated mcp-try >/dev/null &&
    docker network rm mcp-try >/dev/null || stop "the network for the add-on cannot be created, see the message above. Either Docker is older than 28: see the full installation. Or another network uses ${INNER:-10.222.211.0/28}: set MCP_INNER_NETWORK in mailcow.conf to a free subnet. Or mcp-try is left from an earlier try: docker network rm mcp-try"
  docker pull "$IMAGE" || stop "no image"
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
AI client ──HTTPS──> mailcow's nginx ──> mailcow-mcp ──TLS──> Dovecot (IMAP, Sieve), Postfix (SMTP)
                          ▲
Your browser ─────────────┘  signs in once, with an app password
```

The container has no root rights, no access to Docker and no published port. It keeps its connections in one volume and the secret for them in another.

## Prerequisites

- mailcow, installed and running, reachable by its host name. A bare IP address is not enough. **Tested with mailcow 2026-12a.** Other releases are not tested; [compare first](docs/pilot.md#11-look-at-the-version-of-mailcow)
- a valid HTTPS certificate for that name
- port 443 reachable from the internet, for AI clients that connect from their provider's servers, such as Claude and ChatGPT
- Docker Compose v2 and root access
- memory: about 70 MB when idle, at most 768 MB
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
git clone --branch v0.3.0 https://github.com/JoeRu/mailcow-mcp /opt/mailcow-mcp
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
echo "$MAIL_HOST $PROJECT $ADDRESS"
```

The last line must show your host name, your project (usually `mailcowdockerized`) and an address such as `172.22.1.211`.

Back up the files that you are going to change:

```bash
BACKUP=/root/mailcow-mcp-backup-$(date +%F-%H%M%S)
if [ -f mailcow.conf ] && mkdir -m 700 "$BACKUP"; then
  for f in docker-compose.override.yml mailcow.conf post_update_hook.sh data/conf/dovecot/extra.conf; do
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

### 2. Get the image and check the address

Nothing in mailcow changes yet.

```bash
docker pull "$IMAGE"
[ -n "$ADDRESS" ] && docker run --rm --network "${PROJECT}_mailcow-network" --ip "$ADDRESS" --entrypoint true "$IMAGE" && echo "address works"
[ -n "$ADDRESS" ] && docker compose config -q && { docker compose config | grep -wF "$ADDRESS" || echo "address is not in the Compose files"; }
```

You must see `address works` and `address is not in the Compose files`. If not, set `ADDRESS` to another one in the same network, check again, and add `MCP_IPV4_ADDRESS=<address>` to `mailcow.conf`.

### 3. Add the service

- **You have no `docker-compose.override.yml`:**

  ```bash
  if [ -e docker-compose.override.yml ]; then echo "You have one. Nothing was copied."
  else cp "$SRC/docker-compose.override.yml" .; fi
  ```

- **You have one, for example with CrowdSec:** do not overwrite it. Open both files. Copy the block `mailcow-mcp:` to the end of your `services:` section, and the lines `mailcow-mcp-data:` and `mailcow-mcp-secret:` into your `volumes:` section. Add `volumes:` at the end of the file if it is missing. The block must be indented like your other services:

  ```yaml
  services:
      crowdsec:
        # ... stays as it is
      mailcow-mcp:
        image: ghcr.io/joeru/mailcow-mcp:latest
        # ... the rest of the block

  volumes:
      crowdsec-db:
      mailcow-mcp-data:
      mailcow-mcp-secret:
  ```

**Recommended if your users do not need to send, or to manage filters:** add these lines, or one of them, to `mailcow.conf`. All [settings](#settings) go there.

```
MCP_MAX_PERMISSION=organise
MCP_ALLOW_FILTERS=false
```

### 4. Start only the add-on

```bash
docker compose config -q && docker compose up -d mailcow-mcp
docker compose ps mailcow-mcp
```

After a few seconds, the status must be `healthy`.

**If it fails:** run `docker compose rm -sf mailcow-mcp`, then take the service and the two volumes out of the file again. See [troubleshooting](docs/troubleshooting.md).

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
docker compose ps mailcow-mcp
curl -s "https://$MAIL_HOST/.well-known/oauth-protected-resource/mcp"; echo
curl -si -X POST "https://$MAIL_HOST/mcp" | grep -iE '^HTTP|^www-authenticate'
```

You must see `healthy`, then JSON with `https://<your mailcow>/mcp`, then status 401 and a line `www-authenticate`.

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

## Create an app password

For each user:

1. Sign in to mailcow with the mailbox and open **App passwords**.
2. Create one, for example with the name `Claude`. Under **Allowed protocols**, choose only **IMAP**, plus **SMTP** if the AI may send, plus **Sieve** if it may manage filters.
3. Copy the password. mailcow shows it only once.

Do not add other protocols. mailcow ticks some for you, so look at all of them. An app password with Sieve is refused if **Manage filters** is not ticked on the sign-in page, and one with Sieve and POP3 always.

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

The check takes 3 to 5 seconds, longer during an attack. The page is valid for 10 minutes and only in the browser that opened it. To change the permission later, disconnect and connect again.

**To end access:** disconnect in the AI application, and delete the app password in mailcow. See [ending access](#ending-access).

## Settings

Add them to `mailcow.conf`, then run `docker compose up -d mailcow-mcp`. Missing or empty means the default. If one is wrong, the add-on does not start, and its log names it.

| Setting | Default | Meaning |
|---|---|---|
| `MCP_MAX_PERMISSION` | `send` | The most that users can allow: `read`, `organise` or `send`. Also limits existing connections |
| `MCP_ALLOW_FILTERS` | `true` | Let users allow the management of filters. `false` also takes it from existing connections. **Installed before 0.3.0?** Then it needs [a new line in the Compose file](#new-settings) first |
| `MCP_SEND_LIMIT_PER_HOUR` | `20` | Messages per mailbox. `0`: only mailcow's own limits |
| `MCP_MAX_RECIPIENTS` | `20` | Recipients per message |
| `MCP_ATTACHMENT_MAX_MB` | `5` | Largest attachment that an AI client gets, at most 20 |
| `MCP_FORWARD_MAX_MB` | `25` | All attachments of one forwarded message together, at most 50 |
| `MCP_REFRESH_TOKEN_DAYS` | `90` | A connection ends after this many days without use |
| `MCP_REQUIRE_APP_PASSWORD` | `true` | Refuse main passwords |
| `MCP_ALLOW_DCR` | `true` | Let clients register themselves. Some need it |
| `MCP_IPV4_ADDRESS` | `<IPV4_NETWORK>.211` | Address of the container. Change `extra.conf` with it |
| `MCP_PUBLIC_URL` | `https://<MAILCOW_HOSTNAME>/mcp` | Only if HTTPS has another port: `https://<MAILCOW_HOSTNAME>:<port>/mcp`. Claude's servers accept only 443 |
| `MCP_TLS_CA_FILE` | not set | Only for a certificate of a private CA: `/ca.pem`. Also needs the line for `/ca.pem` in the Compose file |

## Updating

Read the [changelog](CHANGELOG.md) first. It says what changes for your users. Then, in your mailcow directory:

1. **Save the log if you want to keep it.** It goes away with the old container:

   ```bash
   (umask 077; docker compose logs --no-log-prefix mailcow-mcp > "/root/mailcow-mcp-$(date +%F-%H%M%S).log")
   ```

2. **Look at the image line, and write down the digest that you have now:**

   ```bash
   grep 'image:.*mailcow-mcp' docker-compose.override.yml
   docker inspect -f '{{.Image}}' "$(docker compose ps -aq mailcow-mcp)" | xargs docker image inspect -f '{{index .RepoDigests 0}}'
   ```

   With `latest`, nothing needs to be changed. If the line names a version or a digest, put in the new one. Otherwise nothing is updated.

3. **Get the new image, and compare it:**

   ```bash
   docker compose config -q && docker compose pull mailcow-mcp
   docker image inspect -f '{{index .RepoDigests 0}}' "$(docker compose config --images | grep mailcow-mcp)"
   ```

   The digest must be the one on the [release page](https://github.com/JoeRu/mailcow-mcp/releases).

4. **Look for [new settings](#new-settings).** Each one needs a new line in your Compose file, or it has no effect. For 0.3.0, that is `MCP_ALLOW_FILTERS`.

5. **Start it.** The name of the service matters: without it, Compose looks at all of mailcow.

   ```bash
   docker compose up -d mailcow-mcp
   docker compose ps mailcow-mcp
   ```

   After a few seconds, the status must be `healthy`.

In the first update on a live mailcow, from 0.1.0 to 0.2.0, `/mcp` answered with 503 for one to two seconds. No other container was restarted, and Claude Code went on without a new sign-in. From 0.2.0 to 0.3.0 it was a single 503 in 80 requests, one every half second.

**To go back to the version before,** put its number after the colon in the line `image:`, instead of `latest` or the present one, and run `docker compose up -d mailcow-mcp`. Tested from 0.3.0 to 0.2.0 and forward again: the AI applications stay connected, and those with **Manage filters** lose only the tools for filters until 0.3.0 runs again. **Filters that are active keep running.** 0.2.0 refuses new sign-ins with an app password that has Sieve. Do not go back further than one version without trying it: this was not tested.

**The AI does not find the new tools?** A permission takes effect with the update, but AI applications can keep the list of tools that they loaded before. First try to refresh the list in the application, or disconnect and connect again. If that does not help, **delete the connector in the application and create it again.** Seen after the update to 0.2.0: ChatGPT did not load the new tools after a new sign-in, only after the connector had been created again. claude.ai loaded them over the existing connection; it is not known whether its user had refreshed the list by hand. Tools for a permission that is new, such as **Manage filters**, need a new sign-in in any case.

**Files from this repository:** if files in `deploy/` have changed, copy them again as above. For that, or to use the pilot guide of the new version, get the new tag in your clone:

```bash
git -C /opt/mailcow-mcp fetch --tags && git -C /opt/mailcow-mcp checkout v0.3.0
```

**Going back:** put the version before, or the digest from step 2, after `image:` in `docker-compose.override.yml`, and repeat step 5. **This has not been tried yet.** According to the code, connections survive going back from 0.3.0 to 0.2.0, which ignores the permission for filters. Filters that are active stay active. If the add-on does not start then, or nobody can sign in, [start with an empty database](docs/troubleshooting.md#damaged-database). Everybody has to connect again after that.

**The old image stays on the disk,** in case you go back. Remove it by its ID when you do not need it any more:

```bash
docker image ls --digests | grep mailcow-mcp
docker image rm <image ID>
```

Good to know:

- mailcow's `update.sh` also fetches the image that your Compose file names.
- **`latest` installs whatever the project publishes, unchecked.** To decide yourself, name a version, such as `ghcr.io/joeru/mailcow-mcp:0.3.0`, or, safest, the digest of the image that you have tested. Then updates happen only when you change the line:

  ```bash
  docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE"
  ```

  Put the result after `image:` in `docker-compose.override.yml`, then run `docker compose up -d mailcow-mcp`.
- Do not delete the image while mailcow is stopped, for example with `docker system prune -a`. If the registry cannot be reached then, mailcow does not start.

### New settings

**A new setting needs its line in the Compose file.** The add-on sees only those settings in `mailcow.conf` that the block of the service passes on under `environment:`. Without the line, the setting has no effect, and nothing tells you. An update of the image does not change your Compose file.

**New in 0.3.0:** if you have installed the add-on before, add this line under `environment:` of `mailcow-mcp`, also if you want to forbid filters:

```yaml
        MCP_ALLOW_FILTERS: ${MCP_ALLOW_FILTERS:-true}
```

Then run `docker compose up -d mailcow-mcp`, and check what the add-on has read:

```bash
docker compose logs --no-log-prefix mailcow-mcp | grep '"event":"started"' | tail -n 1
```

With `MCP_ALLOW_FILTERS=false` in `mailcow.conf`, it must show `"allow_filters":false`.

**To find what is missing in your block,** compare it with the new file, after you have got the new tag in your clone, see [Updating](#updating). This shows the lines that only one of the two has, `<` for yours and `>` for the new ones:

```bash
diff -w <(sed -n '/^ *mailcow-mcp:/,/^volumes:/p' docker-compose.override.yml) \
  <(sed -n '/^ *mailcow-mcp:/,/^volumes:/p' /opt/mailcow-mcp/deploy/docker-compose.override.yml)
```

Lines that you have changed yourself, such as the image, are shown, too. Keep those.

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

4. Remove the container **before** you change the Compose file:

   ```bash
   docker compose rm -sf mailcow-mcp
   ```

5. Take the service and the two volumes out of `docker-compose.override.yml`, or delete the file if you copied ours. Remove the settings, and check:

   ```bash
   sed -i -E '/^MCP_(MAX_PERMISSION|ALLOW_FILTERS|SEND_LIMIT_PER_HOUR|MAX_RECIPIENTS|ATTACHMENT_MAX_MB|FORWARD_MAX_MB|REFRESH_TOKEN_DAYS|REQUIRE_APP_PASSWORD|ALLOW_DCR|IPV4_ADDRESS|PUBLIC_URL|TLS_CA_FILE)=/d' mailcow.conf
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
   docker image ls | grep mailcow-mcp
   ```

   Each update leaves the image before it on the disk. Remove all that are still listed, with `docker image rm <image ID>`.

8. Nothing must be left:

   ```bash
   docker ps -a | grep mailcow-mcp
   docker volume ls | grep mailcow-mcp
   docker image ls | grep mailcow-mcp
   grep -rlE 'mailcow-mcp|mailcow_mcp|MCP_' docker-compose.override.yml mailcow.conf post_update_hook.sh crowdsec data/conf/nginx data/conf/dovecot 2>/dev/null
   grep -F "${ADDRESS:?is not set}" data/conf/dovecot/extra.conf
   ```

Then delete `/opt/mailcow-mcp` and your backup.

**If mailcow does not start and you have no time:** `docker compose rm -sf mailcow-mcp`, take the service out of the file, `docker compose up -d`.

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
| Refused | Forwarding (`redirect`), rejecting, deleting (`discard`, the flag `\Deleted`), notifying, other scripts (`include`), changing headers, variables, and everything else that is not on [the list](docs/superpowers/specs/2026-12-25-sieve-filters-design.md#5-rules-for-scripts) |

- **For a forwarding, or another filter that is refused, use webmail.** A script that contains something like that can be read by the AI, but not changed, copied or activated.
- **Instead of deleting mail,** a filter can move it to the trash.
- **Only one script is active at a time.** Activating one switches the one before off, also an automatic reply in it.
- **webmail (SOGo)** keeps its filters, forwarding and automatic reply in one script with the name `sogo`. The AI can read and activate it, but not change it. If another script is active, those of SOGo do not work, also not one that the user saves in the webmail afterwards. SOGo then shows a warning that an external script is active, and a button to take over. Seen with a real SOGo; the button was not tried.
- **An AI can activate `sogo` again,** including a forwarding that the user has set up there.
- **A filter that moves mail keeps mailcow from sorting spam.** mailcow's own filters are not visible to the add-on. Those that run before the user's always run. Those that run after it, such as the one that puts spam into Junk, run only if the mail is still kept. So spam that matches a `fileinto` of the user lands in that folder, not in Junk. This was tested. To avoid it, a filter can ask first: `if allof (not header :contains "X-Spam-Flag" "YES", ...)`. The description of the tool tells the AI to do so.
- What a tool overwrites or deletes is returned to the AI application, so the text is not lost at once. The add-on keeps no copy.
- A script may have 64 KB, its name 128 characters and 200 bytes. Umlauts take two bytes, emoji four.
- All that a script looks for in the text of mails (`body`) may have 500 bytes together, and each term counts one more: about 30 terms of 15 letters. More would keep Dovecot busy for a long time with a large mail. There is no such limit for sender, recipient and subject.
- Regular expressions (`:regex`) are allowed in the POSIX syntax, for example `^\[?(invoice|rechnung)[ #:-]*[0-9]{4,10}`. `\d`, `\w` and references such as `\1` are not: write `[0-9]` and `[[:alnum:]_]`. `^` and `$` mean the beginning and end of the whole text, not of a line. Very complex ones are refused, because some of 30 bytes already use up the memory of Dovecot, and in the text of mails only simple ones are allowed. Dovecot reads a letter such as `ä` as two characters, so write `(u|ü)` instead of `[uü]`. [The spec](docs/superpowers/specs/2026-12-25-sieve-filters-design.md#5-rules-for-scripts) has the details.
- If the AI application leaves before a change was sent to Dovecot, the change is given up. After that, it is finished, and nobody sees the result.

**For admins:** do not add `variables` or `encoded-character` to `sieve_implicit_extensions` in Dovecot. mailcow does not. Scripts could then use them without naming them, and a folder name could become another one after the add-on's check.

### Limits

- Moving mail works only within a user's own folders. Shared folders can be read.
- Folders can be created, renamed and deleted only among a user's own ones, and not the special ones, such as Inbox and Sent. **Deleting moves a folder to the trash** with everything in it. Only the user can delete it for good, in webmail or a mail program.
- After renaming or deleting a folder, filter rules and mail programs still use its old name.
- A new folder inside one that you share with others is shared with them, too.
- Conversations are searched in one folder, among the 1,000 messages nearest to the given one. Messages with only the same subject are not joined.
- Searching by sender or subject in a very large folder can take longer than the limit of 30 seconds. This is an estimate. A shorter date range helps, and so does a second attempt.
- About ten slow requests at once over one connection can get "Too many requests for this mailbox are running". Nothing is lost; try again.
- Drafts do not keep Bcc recipients.
- If the connection breaks while a mail is being sent, the answer is that it may have been sent. Look into **Sent** before you repeat it. The add-on never repeats a send by itself.
- After `doveadm reload`, the first sign-in with **Send** may fail once.
- Clients need MCP 2026-07-28 or 2025-11-25. The version 2025-03-26 is not supported.
- No calendar or contacts yet. See the [roadmap](docs/roadmap.md).

### Not tested yet

- real bans by netfilter or CrowdSec. Tested: the log lines, against mailcow's own rules and in an offline CrowdSec
- real AI applications for more than a few hours. In a first pilot with version 0.1.0, Claude Code used all tools of that time, ChatGPT read and sent mail, and claude.ai signed in
- the [Quickstart](#quickstart) in its present form. Its version for 0.2.0 was run in the test mailcow on 2026-12-25, with other paths, another network and a private certificate. The later changes were tested only with a stand-in for `docker`
- claude.ai and ChatGPT with the tools for folders and filters
- filters together with a real SOGo
- the new box **Manage filters** on the sign-in page on an iPhone. The page of version 0.2.0 worked there
- going back to an older version. The update from 0.1.0 to 0.2.0 was done on a live mailcow
- IPv6, apart from signing in and netfilter's count of wrong passwords in that pilot
- mailcow's real `update.sh` with the add-on, also together with the hook. Tested: a full `down` and `up -d` of mailcow with version 0.2.0. The connection survived
- a long time in operation

## Security notes

- **A mail can contain instructions for the AI.** The add-on marks mail content as untrusted and removes much hidden text, but the AI decides. With **Send**, a hostile mail could make it forward mail to strangers. Use `MCP_MAX_PERMISSION=organise` where nobody needs to send, and let the AI application ask before each change.
- **With Manage filters, a hostile mail could make the AI create a filter.** It cannot forward, reject or delete mail, but it can hide it, for example in the trash or in a folder that nobody reads, and with **Send** answer automatically. Look [at the log](docs/logs.md#every-day) for changes, and set `MCP_ALLOW_FILTERS=false` where nobody needs it.
- **If somebody takes over the add-on, treat all of mailcow as taken over.** The container is in mailcow's network, where dockerapi, PHP-FPM and Postfix ask for no password. It can also capture app passwords while they are used, and get wrong addresses banned. A network of its own is an [open question](docs/roadmap.md). Until then, [watch the logs](docs/logs.md), and [pin the image](#updating).
- **The sign-in page is one more place to try passwords**, also if you have closed the IMAP port to the internet. So step 5 and real client addresses matter.
- **In two cases, a main password is accepted.** The add-on recognises it by trying a protocol that an app password for this purpose does not have: Sieve, or POP3 if **Manage filters** is ticked. So the main password gets in if Sieve is disabled for the mailbox, and with **Manage filters** if POP3 is disabled. In the second case, the page cannot tell it from an app password with Sieve, and says first not to use a main password. A third case is rare: if mailcow's PHP answers the POP3 check with an unusual error, such as 403 or 429, right after the other checks have worked, Dovecot reports a wrong password, and the add-on takes the main password for an app password. This was read in mailcow's source, not tested.
- **Do not ban the servers of AI providers.** One address stands for all users of that provider. Normal refusals, such as expired tokens, come from there.
- **Floods of requests are the job of CrowdSec, netfilter or a web application firewall.** The add-on limits its own memory and storage, but a flood can push out sign-ins that are not finished, and fills the log.
- nginx disconnects clients that do not read an answer for 60 seconds.
- **Backups:** keep the volume `mailcow-mcp-secret` apart from `mailcow-mcp-data`. App passwords are encrypted in the database. Opening them needs both volumes and a token that only the AI application has.
- **`HTTP_REDIRECT=n` in `mailcow.conf`:** the add-on then answers without TLS, too. Use that only behind a proxy that adds TLS.

An AI-assisted [security review](docs/security-review.md) lists the known weaknesses. To report one, see [SECURITY.md](SECURITY.md).

## Compatibility with mailcow updates

git ignores the files of steps 3, 5 and 6, so mailcow's `update.sh` does not touch them. Docker Compose merges `docker-compose.override.yml` with mailcow's own file at every start. After an update, repeat [step 7](#7-verify).

## File overview

```
deploy/
  docker-compose.override.yml                 ← the service, to copy or merge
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
