# A network of its own, with a gate: design

- **Date:** 2026-12-26
- **Status:** approved on 2026-12-26, with the suggestions in section 15 and the integration by `include` in section 7. Built and released in 0.4.0 on 2026-12-27. The port to nginx for contacts is built, not released yet
- **Planned for:** 0.4.0, before [contacts](2026-12-26-contacts-design.md)
- **Extends:** [the design of the add-on](2026-12-23-mailcow-mcp-design.md). What it says applies here, too, unless stated otherwise

**Measured** means tried in a test mailcow. **Read** means found in the source of mailcow 2026-12a or Docker, but not tried. **Untested** is an assumption that nobody has tried yet.

Updated on 2026-12-27, after the gate was built and tested in the test mailcow, with Docker 29.10.2 and Compose 5.8.1. What the tests changed in this design: 512 MB of memory, smaller pieces of data, a fixed subnet for the inner network, a sixth event.

## 1. Purpose

Today the add-on is in mailcow's internal network. Whoever takes over its container reaches everything there, and much of it asks for no password. After this change, the container reaches only what the add-on needs.

**Success criteria**

1. From the add-on's container, only the ports of the gate can be reached: no container of mailcow, no other container, not the host.
2. Nobody can send mail from there without a password.
3. netfilter still sees and bans the real address of whoever guesses passwords.
4. No file that mailcow tracks is changed, and no container of mailcow is recreated.
5. An installation with the old Compose file goes on working with the new image, without any change.

**Not included:** protecting the add-on's own users from a break-in. The add-on must be able to decrypt their app passwords. Also not included: other mail servers than mailcow. The names and ports of mailcow's services stand in one place in the gate, and that is all.

## 2. Threat model

The attacker controls the process in the add-on's container, for example through a flaw in a library. The container has no root rights and no capabilities, so the attacker cannot change its addresses or routes, or send raw packets.

| Service | What it allows today without a password | With the gate |
|---|---|---|
| SOGo, port 20000 | Contacts and calendar of every user, by naming the user in a header (read) | Closed |
| dockerapi | Control of mailcow's containers (read) | Closed |
| PHP-FPM, 9001 and 9002 | Probably running code with access to mailcow's database (read) | Closed |
| Postfix, 465 | Sending as anybody (measured) | Asks for a password (measured) |
| Postfix, 25, 587, 588, 590, 591 | The same (read) | Closed |
| nginx, 8081, 9081, 9082 | Internal pages, among them a password check (read) | Closed |
| Dovecot, 24, 10001, 12345 | Internal services (read) | Closed |
| The host, and ports that other containers publish | Whatever they offer | Closed (measured, [section 11](#11-measured-on-a-separate-machine)) |

**What remains for the attacker.** The add-on does not reach mailcow's internal services, but:

- the app passwords of connected mailboxes, as they are used, and with them the mail
- **the add-on's pages, which are on mailcow's own web address.** The attacker could show a page that acts with the mailcow session of whoever opens it, or asks for the main password. If that is an admin, all of mailcow is open. The README advises to open these pages only in a browser that is not signed in to mailcow as admin
- Dovecot on 993, 4190 and 110, with a password. The attacker can guess passwords there and give any client address, because Dovecot believes it. A ban then hits others
- the server's own public web address, through the port for the internet. mailcow's nginx may believe a client address that is sent there (read in mailcow's template, not tried)
- the internet on port 443, so data can leave the server. The gate logs only hosts that were really connected. Names that do not resolve or are not public are only counted, and data can leave inside such names
- the gate itself. Whoever takes it over, too, is where the attacker is today. So it does very little, and interprets almost nothing

## 3. Overview

```
             mailcow-network               mailcow-mcp-inner
             (172.22.1.0/24)               (internal, isolated)

nginx ─────────8080─────────> ┌────────┐ ──8080──> ┌────────┐
Dovecot  <──993, 4190, 110─── │        │ <──────── │        │
Postfix  <──10465, PROXY───── │  gate  │ <──465─── │ add-on │
internet <──443, public only─ │        │ <──3128── │        │
                              └────────┘           └────────┘
                             172.22.1.211
```

- **The add-on leaves mailcow's network.** It is only in the new one.
- **The gate is in both.** It takes over the address `172.22.1.211` and the name `mailcow-mcp` in mailcow's network. So `extra.conf` of Dovecot and both nginx files stay as they are.
- **The gate comes from the same image,** with another start command.

## 4. The gate

### 4.1 Process

`python3 -m mailcow_mcp.gate`, a new module that uses only Python's standard library, `mailcow_mcp.logging` and the address check of section 5. It does not load the MCP, OAuth or mail code, so a flaw in one of those libraries is not in the gate, too. Same user, read-only file system, no capabilities, no volumes, no secrets.

It is a module of its own and no argument of the present command, because older images ignore arguments: they would start a second add-on. Without the module, they stop with an error.

### 4.2 Connections

| Listens on | Side | Goes to | Added |
|---|---|---|---|
| 8080 | mailcow's network | `mailcow-mcp-app:8080` | nothing |
| 993, 4190, 110 | inner | `dovecot`, same port | nothing |
| 465 | inner | `postfix:10465` | a PROXY header |
| 3128 | inner | a public host, port 443 | section 5 |

With contacts, 443 to nginx is added, only if they are allowed. See [their design](2026-12-26-contacts-design.md).

- **Targets are fixed in the code.** Nothing that a client sends chooses one, apart from section 5. Names are looked up for each connection, IPv4 only, because Dovecot trusts only the IPv4 address.
- **Each port works only on its side.** The gate compares the local address of a new connection with its own address in mailcow's network (`MCP_GATE_ADDRESS`). If the side is wrong, it closes the connection. So no other container can use the gate to reach Postfix with a header.
- **Data is passed on unread,** in pieces of 24 KB. With 64 KB, the gate would need more memory if many connections stall. If one side reads slowly, the other has to wait. If one side ends, the other is told, and can go on sending. Only the port for the internet is different, see section 5. A broken connection is passed on as broken, never as a normal end.
- TLS runs from the add-on to Dovecot and Postfix, with the certificate checked against `MAILCOW_HOSTNAME` as today. **The gate sees no mail and no app password there.** The way from nginx is not encrypted, as today, so sign-ins and tokens pass through the gate in the clear.
- Ports below 1024 need no capability in a container of Docker's present versions. Measured with this image and Docker 29.10.2.

**The inner name is `mailcow-mcp-app`, not `mailcow-mcp`:** the gate itself has the name `mailcow-mcp` in mailcow's network and could otherwise reach itself.

### 4.3 The PROXY header

Postfix trusts all of mailcow's network (`mynetworks_style = subnet`), so it would accept mail from the gate without a password. mailcow offers port 10465 for proxies: Postfix then judges the address in the header.

- **The gate writes the header** (version 1) as the first bytes to Postfix. It contains the address and port from which the add-on's connection came, in the inner network. The gate takes them from the operating system.
- **The add-on can never choose this address.** Whatever it sends comes after the header. If it sends a header of its own, that is ordinary data, and Postfix reads it as a broken TLS connection (measured).
- The gate refuses to forward if that address is a loopback address or its own.

**Measured** with a trial version of the gate, and again with the finished one:

| Through 10465 with the header | Answer |
|---|---|
| no password | refused (554) |
| app password | accepted |
| wrong password | refused (535) |
| app password, sender of another mailbox | refused (553) |
| for comparison: port 465 without the header, no password | **accepted** |

**Limit:** an administrator who has set `mynetworks` in `extra.cf` to all private addresses still trusts the add-on. The README says how to check that.

### 4.4 If a target does not answer

The gate has 5 seconds to connect.

- **Mail:** it closes the connection. The add-on treats that like a server that cannot be reached, and answers "try again".
- **The add-on does not answer on 8080:** nginx is connected to the gate already. It would answer 504, which tells clients that something may have happened. That would be wrong: nothing was passed on. So **the gate itself answers 503** with `Retry-After: 60`, `Cache-Control: no-store` and no text. This is the only HTTP that it writes. nginx passes it on, because our files replace only 502 and 504 (read).
- **The add-on breaks off later:** the gate breaks off, too, and nginx answers 504, as today.
- **The gate is missing:** nginx answers 503, as today without the add-on. nginx itself starts and runs.

### 4.5 Limits

| Limit | Value |
|---|---|
| Connections on 8080 | 512. The add-on takes 256 requests at a time |
| Connections for mail | 1,024 |
| Connections on 3128 | 32, twice as many as the documents that the add-on fetches at a time. While the gate looks up a name and connects, it does not notice that the add-on has given up, and keeps the place for up to 4 seconds more |
| Time to connect | 5 seconds |
| No data in either direction | 15 minutes. The longest wait today is 330 seconds, in nginx |
| Memory of the container | 512 MB, see below |
| Processes and threads | 64. The gate needs at most 41 (measured): itself, 32 to look up names on the internet, 8 for the other names. The health check comes on top |

Above the limit, port 8080 answers 503 as above. The others close the connection.

**Memory, measured:** 220 to 223 MiB if all places are taken and as many connections stall as the add-on itself can cause (256 requests, 112 for mail, 32 for the internet). In the complete end-to-end runs, 38 and 52 MiB. If all 1,536 connections stalled in one direction, about 700 MiB would be needed. Only somebody who has taken over the add-on can cause that, and it stops at most the add-on's own gate.

### 4.6 Start and stop

- The add-on depends on the gate in the Compose file. So `docker compose up -d mailcow-mcp` starts both, and Compose stops the add-on first.
- On `SIGTERM`, the gate takes no new connections and lets the open ones finish, for up to 40 seconds. The add-on needs up to 38.
- **Restarting or recreating only the gate takes about 45 seconds** (measured), in which `/mcp` answers 503: the add-on goes on running and keeps idle connections to Dovecot, for which the gate waits. Nothing is lost. The same happens with `docker compose restart` and both names, because Compose then begins with the gate. If both are replaced, or stopped with `docker compose stop`, the add-on ends first, and it takes 5 to 23 seconds. For this, the dependency has `restart: true`.
- The health check asks the gate on its loopback address. It says only that the gate itself works, not its targets.

## 5. Client metadata from the internet

The add-on fetches the metadata documents of AI applications over HTTPS, from hosts that it does not know in advance (CIMD). In the inner network it has no internet and no public DNS.

**Interface:** the add-on connects to port 3128 and sends exactly

```
CONNECT <host>:443 HTTP/1.1
Host: <host>:443

```

| Answer | When | Reason in the add-on's log |
|---|---|---|
| `200` | Connected. From here on, data is passed on unread | |
| `400` | Anything else than these lines, more than 1 KB, or not within 5 seconds | `client_unreachable` |
| `403` | One of the addresses is not public | `client_address_refused` |
| `502` | Name unknown, or no connection within 4 seconds | `client_unreachable` |
| `503` | All 32 places are taken | `client_fetches_busy` |

- **The port is always 443,** and the host must be a DNS name in lower case with at least two parts. No addresses.
- **The gate looks the name up, checks every address and connects to a checked one.** These are the present rules of `oauth/cimd.py`. They move to `public_address.py`, which both use.
- **TLS and all other checks stay in the add-on:** certificate, size, redirects, content.
- One connection may last 10 seconds, send 64 KB and receive 256 KB.
- **When the add-on ends the connection, the gate ends it to both sides at once,** also if only one direction was ended. TLS needs both. If the gate waited for the other server, hosts that never answer would keep the gate's places longer than those of the add-on. The other ports keep half-closed connections.
- DNS goes to mailcow's own resolver, as today.

The server's own website is public, too. So the add-on can reach it through this way, like anybody on the internet, but perhaps with a client address of its choice, see [section 2](#2-threat-model).

## 6. The add-on

One new setting, `MCP_GATE`, the name of the gate. Without it, **everything is as in 0.3.0.** With it:

- Mail goes to this name instead of `dovecot` and `postfix`. Ports and code stay the same.
- Client metadata goes through port 3128. The add-on does not look up names itself then.

`probe_forwarding` works unchanged and still logs `forwarding_inactive`: Dovecot sees the gate's address, which it trusts.

Postfix sees the add-on's inner address. netfilter bans no private addresses, so nothing changes there. Rspamd gives the same mail the same score with and without the gate, and the delivered mail does not contain the inner address (measured).

## 7. Compose file

Two services and a network are too much to paste into an override that may have other content. So they get a file of their own, `docker-compose.mailcow-mcp.yml`, next to mailcow's `docker-compose.yml`. **The override only needs:**

```yaml
include:
  - docker-compose.mailcow-mcp.yml
```

- **Measured** with Docker Compose 2.20.3, 2.24.7, 2.33.1, 2.40.3 and 5.8.1: the result is the same as with everything in one file. The included file may use `mailcow-network` without defining it, and reads `mailcow.conf`.
- An override with other services keeps them. **It must not contain `mailcow-mcp` as well:** Compose 2.40 and older refuse that ("conflicts with imported resource"), 5.8 merges both.
- For changes of one's own, such as the mount of a private CA, a second file is listed: `include: [{path: [docker-compose.mailcow-mcp.yml, my-changes.yml]}]`. Tried with Compose 2.20.3, 2.24.7, 2.33.1, 2.40.3 and 5.8.1, with `config` only. Settings belong in `mailcow.conf`, as before.
- Volumes keep their names, so nothing is lost by the change of files.
- git in mailcow's directory does not ignore the file, but does not track it either. mailcow's update leaves it alone, except after a merge conflict: then it commits it locally, and it stays in place (read).
- The present `deploy/docker-compose.override.yml` stays in the repository for Docker older than 28, under a name that says so.

`docker-compose.mailcow-mcp.yml`, shortened to what is new:

```yaml
services:

    mailcow-mcp-gate:
      image: ghcr.io/joeru/mailcow-mcp:latest
      pull_policy: missing
      restart: always
      stop_grace_period: 45s
      entrypoint: ["python3", "-m", "mailcow_mcp.gate"]
      environment:
        MCP_GATE_ADDRESS: ${MCP_IPV4_ADDRESS:-${IPV4_NETWORK:-172.22.1}.211}
      networks:
        mailcow-network:
          ipv4_address: ${MCP_IPV4_ADDRESS:-${IPV4_NETWORK:-172.22.1}.211}
          aliases:
            - mailcow-mcp
        mailcow-mcp-inner:
      dns:
        - ${IPV4_NETWORK:-172.22.1}.254
      sysctls:
        net.ipv4.ip_forward: 0
      healthcheck:
        test: ["CMD", "python3", "-m", "mailcow_mcp.gate", "--check"]
      read_only: true
      tmpfs:
        - /tmp:size=1m,mode=1777,noexec,nosuid,nodev
        - /data:size=1m,noexec,nosuid,nodev
        - /secret:size=1m,noexec,nosuid,nodev
      cap_drop: [ALL]
      security_opt: ["no-new-privileges:true"]
      mem_limit: 512m
      pids_limit: 64

    mailcow-mcp:
      # as before, but without "dns" and the old "networks"
      depends_on:
        mailcow-mcp-gate:
          condition: service_started
          restart: true
      environment:
        MCP_GATE: mailcow-mcp-gate
      networks:
        mailcow-mcp-inner:
          aliases:
            - mailcow-mcp-app

networks:
    mailcow-mcp-inner:
      internal: true
      enable_ipv6: false
      driver_opts:
        com.docker.network.bridge.gateway_mode_ipv4: isolated
      ipam:
        config:
          - subnet: ${MCP_INNER_NETWORK:-10.222.211.0/28}
```

- **`internal`** gives the network no way out. **`isolated`** also takes away the host's address in it. Without that, the host's own services are reachable there (measured).
- **`isolated` needs Docker 28** (measured). mailcow accepts Docker 24 and later (read). See decision 1 in section 15.
- **The subnet is fixed** (`MCP_INNER_NETWORK`). Otherwise Docker would choose one, and after a `down` it creates this network before mailcow's: it could take the addresses of mailcow's own network, and mailcow would not start. The default is outside the ranges from which Docker takes subnets.
- **The gate must not route packets** between its two networks, hence `ip_forward`.
- **`/data` and `/secret` as tmpfs:** the image declares both as volumes. Otherwise Docker would create two empty ones for each new gate. Measured: with them, it creates none.
- **No name for the bridge:** mailcow's `update.sh` searches the whole configuration for `com.docker.network.bridge.name` and expects one result (read).

## 8. Settings

| Setting | Container | Default | Meaning |
|---|---|---|---|
| `MCP_GATE` | add-on | not set in the code, `mailcow-mcp-gate` in the new Compose file | Name of the gate. Not meant for `mailcow.conf` |
| `MCP_GATE_ADDRESS` | gate | none, required | The gate's address in mailcow's network. Set by the Compose file |
| `MCP_IPV4_ADDRESS` | Compose | `<IPV4_NETWORK>.211` | As before, but now the gate's address. Must match `extra.conf` |
| `MCP_INNER_NETWORK` | Compose | `10.222.211.0/28` | Subnet of the inner network. To change if another Docker network uses it |

If a value is missing or wrong, the process stops and names it in one line, as the add-on does today.

## 9. Errors and log

**For users, no new error.** An unreachable gate looks like an unreachable mail server.

The gate writes the same kind of log as the add-on, one line of JSON per event:

| Event | When | Fields |
|---|---|---|
| `gate_started`, `gate_stopped` | | `version` |
| `gate_connected` | A connection to the internet was opened | `client`: the host |
| `gate_refused` | It refused a connection | `reason`: `address_refused`, `request_malformed`, `wrong_side`, `busy`; `count` |
| `gate_unreachable` | A target did not answer | `target`: `addon`, `dovecot`, `postfix`, `internet`; `count` |
| `internal_error` | A mistake in the gate's code | `detail`: type and place, never the text |

- `gate_refused` and `gate_unreachable` come at most once a minute for each reason or target. `count` says how many there were.
- **`gate_connected` helps after a break-in:** the attacker controls the add-on's log, but not this one. An unknown host there is an alarm. So are many `gate_unreachable` with `internet`, or many `address_refused`.
- `target` and `gate` (in `started` of the add-on, see 10.1) are new in the list of allowed fields. Existing events do not change, nor does the parser for CrowdSec. It needs no log from the gate.

**The commands in `docs/logs.md` change:** they read the address from the service `mailcow-mcp`, which no longer has one in mailcow's network. In Postfix's log, the add-on now appears with its inner address, in Dovecot's log with the gate's.

## 10. Update, switch and way back

### 10.1 The new image with the old Compose file

Installations that follow `latest` get the new image with mailcow's next update, without anybody looking. **So with the old file, nothing may change:** no new setting is required, the start command and health check of the image stay, the database keeps its format, and `MCP_GATE` is missing, so the add-on calls Dovecot and Postfix directly. The log line `started` gets the field `gate`, so that everybody can see which kind they have.

A test installs with the unchanged Compose file of 0.3.0 and runs the whole end-to-end test (section 12). **Without it, there is no release.**

### 10.2 Switching to the gate

Voluntary. The README describes it:

1. Look at the server's version: `docker version`. Docker 28 or later is needed. Step 2 alone does not show that: 27.5.1 refuses the network, but 26.1.4 ignores the unknown mode without a message. The network is then only `internal`, and the host's own services are reachable (measured, see section 11). 24 and 25 are untested.
2. Try out the network, which changes nothing in mailcow. If this fails, stop:

   ```bash
   docker network create --internal --subnet 10.222.211.0/28 -o com.docker.network.bridge.gateway_mode_ipv4=isolated mcp-try && docker network rm mcp-try
   ```

   If another network uses this subnet, choose a free one for `MCP_INNER_NETWORK` and try again with that.

3. Fetch the new image, then try the new command in it. If the image line names an old version, this shows it.
4. Back up `docker-compose.override.yml`, copy the new file next to it, replace the service and its two volumes in the override by the `include`, then run `docker compose config -q`.
5. `docker compose rm -sf mailcow-mcp`. **This frees the address for the gate.** Without it, the gate may not start.
6. `docker compose up -d mailcow-mcp`. Both must become `healthy`.
7. Check: sign-in works, `forwarding_inactive` does not come within 6 minutes, and Dovecot's own address cannot be reached from the add-on's container.

The add-on is away for 7 to 11 seconds (measured). Volumes, connections and sign-ins stay. AI applications need no new sign-in.

### 10.3 Way back

Put the old file back, `docker compose rm -sf mailcow-mcp mailcow-mcp-gate`, then `docker compose up -d mailcow-mcp`. The inner network can then be deleted. The add-on was away for 8 to 12 seconds (measured). Nothing in Dovecot or nginx has to be changed.

**An older image needs the old Compose file:** 0.3.0 has no gate. So whoever goes back to 0.3.0 changes both.

### 10.4 Different versions of gate and add-on

mailcow's `update.sh` fetches all images and starts everything anew, so both have the same version afterwards (read). The hook from 0.3.0 updates only the service `mailcow-mcp`. Then an old gate runs with a new add-on until the next update. **So ports and answers of the gate may be added, but not changed.** If one ever has to be, it gets a new port.

The new hook updates the gate, too, but only if the Compose file has one.

### 10.5 Risk for mailcow itself

As today, a mistake in this file can keep all of mailcow from starting. **There is now one more reason: a network that Docker cannot create.** It would show only at the next start, for example if somebody goes back to an older Docker. `docker compose config -q` does not find that. Hence step 2. The same goes for a subnet that another network uses. An admin can change it with `MCP_INNER_NETWORK`.

## 11. Measured on a separate machine

On 2026-12-26, on a virtual machine with mailcow 2026-12a, its real netfilter container, published ports and IPv6. Docker 28.5.2 and 29.10.2, each with `userland-proxy` on and off.

**From a container without root capabilities in each kind of network:**

| Network | 28.5.2, on | 28.5.2, off | 29.10.2, on | 29.10.2, off |
|---|---|---|---|---|
| **`internal` and `isolated`, as designed:** anything of the host, mailcow or the internet | nothing | nothing | nothing | nothing |
| `internal` only: the host's own services, through the gateway address | **reachable** | **reachable** | **reachable** | **reachable** |
| Ordinary network: mailcow's published ports | reachable | not reachable | reachable | reachable |
| Ordinary network: mail through Postfix **without a password**, also to other domains | **accepted** | not reachable | **accepted** | **accepted** |

- In an isolated network, the host has no address at all, with both versions.
- From an ordinary network, Postfix sees mailcow's gateway `172.22.1.1` and trusts it. One such message was delivered. For other domains, only the acceptance of the recipient was tested.
- **Docker 27.5.1 refuses the network:** "unknown gateway mode isolated". Nothing is created.

**What follows**

- Success criterion 1 holds, and the design stays as it is.
- `isolated` is needed, not only `internal`.
- A separate network with a way out would not have been enough, so the client metadata must go through the gate.
- **The README warns:** with Docker's normal settings, any container on the server can send mail through mailcow without a password, with or without this add-on.

**A trial gate on the same machine,** in both networks, with the published add-on 0.3.0 behind it:

- From behind it, only its own ports could be reached. The results of section 4.3 were the same.
- Sign-in on the page and reading over IMAP worked. The gate had its address again after a restart of Docker.
- After wrong passwords on the page, **netfilter counted the attacker's real address**, here an IPv6 address.
- **After the tenth one, it banned this address for 30 minutes.** The client got no more connections over IPv6, but still did over IPv4. This was the first real ban with this add-on.
- Ports below 1024 were opened with the capability `NET_BIND_SERVICE`. The real image does not need it, see section 4.2.

**The finished gate, on 2026-12-27,** on another virtual machine with mailcow 2026-12a, the newest one on that day, with its own `update.sh`, netfilter, published ports and IPv6. Ubuntu 24.04, Compose 5.8.1, `userland-proxy` on. The image came from a registry on the machine, and the certificate from a private CA.

| What | Docker | Result |
|---|---|---|
| The network without the check of the version | **26.1.4** | **Created without a message, and only `internal`.** The host had the gateway address, and a container reached SSH and a service on all addresses of the host through it. The README's check stops before that |
| An update with `update.sh`, the 0.3.0 file and the 0.3.0 hook | 28.5.2 | The new image runs with the old file, `"gate":false`. Existing connections go on |
| Switch as in the README | 28.5.2, 29.10.2 | `/mcp` away for at most 2.5 and 2.9 seconds, no new sign-in. The second value may include the later change to the add-on without the gate |
| From the add-on: 38 ports of the machine's public addresses, its bridges, all of mailcow's containers and the internet, IPv4 and IPv6 | both | **Nothing answers.** A container in mailcow's network and one in Docker's default network reach the host's ports and the internet |
| Names from the add-on, public and of mailcow | both | None is resolved |
| All ports of the gate from the add-on | both | 110, 465, 993, 3128, 4190, and 8080, which is broken off and logged as `wrong_side` |
| Postfix through the gate | both | No password 554, wrong one 535, somebody else's address 553, a header of the add-on's own breaks TLS, app password delivered to the inbox. Rspamd sees the add-on's inner address, score -19.60. The delivered mail does not show it |
| Client metadata: the published description of Claude Code | both | `gate_connected` with `claude.ai`, `client_document_fetched`, the sign-in works |
| Ten wrong passwords on the page over IPv4 | 28.5.2 | netfilter counted and banned the client's real address for 30 minutes. IPv6 and SSH went on working |
| `update.sh --force` with the new hook and a new image | 28.5.2 | Both containers have the new image after mailcow's `down` and `up -d`. mailcow was away for 75 seconds, as without the gate. `update.sh` fetches the image itself, so the hook has nothing left to do |
| The hook alone, with one more image | 28.5.2 | 1.7 seconds for both containers, `/mcp` away for at most 2.5 seconds |
| Restart of Docker, then of the machine | 28.5.2 | Both healthy, the gate has its address in mailcow's network. The two inner addresses can swap, which does no harm |
| Way back with no, a wrong and the right backup, then the image 0.3.0 | 29.10.2 | The first two stop and change nothing. The right one took 1.5 seconds |
| From the gate to the add-on without it, uninstalling, Quickstart | 29.10.2 | As in the README |

- **One sign-in from before the first update survived all of this,** until uninstalling. A sign-in page that was open during an update, a restart or the way back could be finished afterwards.
- **Not tried:** Docker 24 and 25, `update.sh` with a newer mailcow, a real AI application, a public certificate, nftables as Docker's firewall.

## 12. Tests

**Unit tests, without Docker**

- Forwarding: both directions, slow readers, one side ends, one side breaks, 50 MB, all limits
- The header: the exact bytes, and that the first bytes of the add-on never change it, also if they are a header
- Wrong side, own address, loopback address
- `CONNECT`: valid, malformed, too long, too slow; private, mapped and mixed addresses; the present tests of the address check
- 503 if the add-on is missing, also with a request body of 1 MB
- The gate loads no library outside the standard library
- The add-on without `MCP_GATE` connects as in 0.3.0

**In the test mailcow**

- The whole end-to-end test, once with the gate and **once with the unchanged Compose file of 0.3.0**
- The table in section 4.3 with the real gate
- Forwarding of addresses: wrong passwords in the sign-in page appear in Dovecot's log with the client's address
- From the add-on's container: every service in section 2 is unreachable
- Switch and way back, with a connection that survives both. The gate gets its address
- Old gate with new add-on, and the reverse, from the second release with a gate on
- Restart of the gate during a call, and of Dovecot; sending 50 MB; gate missing while nginx starts
- mailcow's `down` and `up -d` with both services
- Memory of the gate under load

`tests/mailcow/stack.sh` allows only one network at present, and must allow the inner one for these tests.

**On a separate machine:** section 11, first with a trial gate, then with the real gate, the real Compose file and the hook.

## 13. Documentation

- **README:** why there is a gate (the add-on is not part of mailcow and talks to the outside, so it does not get the trust that mailcow's own containers have), architecture, installation and Quickstart with the gate, the switch, the way back, Docker 28 as a condition, settings, security notes
- **Compose file and `extra.conf`:** both now say that a break-in means all of mailcow is taken over. That is right without the gate only
- **`docs/logs.md`:** new events, new way to find the addresses, `gate_connected` under "Every day"
- **`docs/troubleshooting.md`:** network cannot be created, address in use, gate not healthy
- **`docs/pilot.md`:** commands that name only `mailcow-mcp`
- **Security review and roadmap:** finding F5 and the open question about the network

## 14. Release order

1. The decisions below
2. Address check in its own module, then the gate, then `MCP_GATE` in the add-on
3. Compose file, hook, tests in the test mailcow
4. Documentation
5. **0.4.0, the gate alone.** New installations get it, existing ones choose
6. Switch the live server, after an automatic update has shown that the new image works with the old file
7. **0.5.0, contacts**

Release early in the week, so that there is time before the automatic updates of the weekend.

## 15. Open decisions

| # | Question | Suggestion |
|---|---|---|
| 1 | Docker older than 28: refuse the gate, or offer it without `isolated`? | **Refuse.** Those servers keep the old Compose file, which goes on working. A half-closed network is hard to explain and to test |
| 2 | Is the gate the standard for new installations? | Yes. The old file stays available for Docker older than 28 |
| 3 | How long is the old way supported? | At least until 1.0. It costs one more run of the end-to-end test for each release |
| 4 | Should the add-on remind of the gate in its log? | No. The field `gate` in `started` and the changelog are enough |
| 5 | Should the gate log each host on the internet? | Yes. There are few, and it is the only log that a break-in into the add-on cannot change |
