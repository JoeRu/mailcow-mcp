# Test mailcow

A throwaway mailcow for the integration tests. It is not a way to install mailcow.

```sh
tests/mailcow/stack.sh up       # about 5 minutes the first time (pulls images), safe to repeat
tests/mailcow/stack.sh seed     # test domain, mailboxes, app passwords; safe to repeat
tests/mailcow/stack.sh status
tests/mailcow/stack.sh sogo on  # or off; see below
tests/mailcow/stack.sh fts on   # or off (default): mailcow's full-text search
tests/mailcow/stack.sh down     # removes containers, volumes, networks and data; keeps images
```

Needs root, Docker with Compose 2.40 or later, `git`, `jq`, `openssl`, `curl`, `python3` and `flock`.

## What you get

| | |
|---|---|
| Compose project, bridge | `mcptest`, `br-mcptest` |
| Network | `mcptest_mailcow-network`, `10.249.77.0/24`, internal |
| Second network, only while the add-on is installed with its gate | `mcptest_mailcow-mcp-inner`, `10.249.87.0/24`, internal and isolated. Needs Docker 28 |
| Host name | `mail.mcptest.example`, certificate signed by the CA below |
| IMAP, ManageSieve | `dovecot` = `10.249.77.250` |
| SMTP | `postfix` = `10.249.77.253` |
| Web and API | `nginx`; `up` prints its address |
| SOGo, only while it is on | `sogo` = `10.249.77.248` |
| Mailboxes | `alice@mcptest.example` (alias `alice-alias@`), `bob@mcptest.example` (no ManageSieve) |

Everything generated is in `${MCPTEST_DIR:-/var/tmp/mcptest}`, readable by root only:
`credentials.env` (mailbox and app passwords), `ca.pem`, and `mailcow/` (the checkout with `mailcow.conf`).

The script creates this directory itself and refuses one that already exists. The path must be absolute,
without spaces or symbolic links. `down` deletes the directory, but only if the script created it.

Many systems delete files in `/var/tmp` after 30 days. For a longer-lived stack, set `MCPTEST_DIR`, and
use the same value for every command. If the directory or its marker file is gone while the stack still exists, `up` and
`down` refuse. Then remove the stack by hand; this touches only containers, volumes and networks of `mcptest`:

```sh
L=label=com.docker.compose.project=mcptest
docker ps -aq --filter $L | xargs -r docker rm -fv
docker volume ls -q --filter $L | xargs -r docker volume rm
docker network ls -q --filter $L | xargs -r docker network rm
```

## SOGo

SOGo is off unless you turn it on. It takes about 2.5 GB of memory with memcached and Redis.

```sh
tests/mailcow/stack.sh sogo on   # starts SOGo and memcached, waits until SOGo answers
tests/mailcow/stack.sh sogo off  # removes both containers; the address books are in MySQL and stay
```

While it is on, the file `sogo` exists in the directory of the stack, and every command of `stack.sh` includes
SOGo. Both refuse while a test runs. Of the app passwords, `ALICE_DAV` and `BOB_DAV` allow IMAP, SMTP and DAV,
and `ALICE_SIEVE_DAV` allows Sieve as well. An older stack gets them with `stack.sh seed`.

`run.sh` leaves out the tests marked `sogo` while SOGo is off.

## Organising many mails

`test_organise.py` should run once with full-text search and once without (`stack.sh fts on|off`).
The large folders in `test_imap.py` have 20,000 messages; set `MCPTEST_LARGE_SIZES=20000,100000`
for the sizes of the spec. That no ban line comes from the POP3 check is tested on the host, because
only there netfilter's channel can be read:

```sh
uv run pytest -m e2e -s tests/integration/test_signin_pop3.py
```

## Tests

`tests/integration/run.sh` runs the integration tests. Run other test clients in a container on the network:

```sh
docker run --rm --network mcptest_mailcow-network --label com.docker.compose.project=mcptest \
  -v /var/tmp/mcptest/ca.pem:/ca.pem:ro python:3.13-alpine ...
```

The label lets `down` remove containers that were left behind.

`tests/integration/test_deploy.py` installs the add-on in the test mailcow, and removes everything afterwards.
It runs on the host, once without and once with `extra.conf`. There are two kinds of the add-on:

| `MCPTEST_KIND` | Compose file |
|---|---|
| `gate`, the default | The files in `deploy/`: the add-on in a network of its own, and its gate |
| `0.3.0` | The one of version 0.3.0, unchanged. **If this kind fails, do not release:** a new image would break installations that nobody looks at |

```sh
uv run pytest -m deploy tests/integration/test_deploy.py
MCPTEST_KIND=0.3.0 MCPTEST_FORWARDING=1 uv run pytest -m deploy tests/integration/test_deploy.py
```

`tests/integration/test_gate_deploy.py` tests what only the gate changes: what the add-on's container can reach,
sending without a password, the switch from version 0.3.0 and back, the gate's limits, and restarts. It also runs
mailcow's `down` and `up -d`, which gives all containers new IDs, but keeps the volumes. It takes about 20 minutes.
`-s` shows what was measured. **If the add-on reaches anything but the gate, do not release:**

```sh
MCPTEST_FORWARDING=1 uv run pytest -m deploy -s --tb=short tests/integration/test_gate_deploy.py
```

`tests/integration/test_sieve_compare.py` compares our rules for filters with Dovecot: it compiles generated
scripts with `sievec` in the Dovecot container. **If it finds a script that we accept and that forwards, rejects
or deletes mail, do not release.** It takes about two minutes:

```sh
uv run pytest -m deploy tests/integration/test_sieve_compare.py
```

`tests/integration/test_e2e.py` uses the same installation for complete runs: all tools through nginx, real
browsers, bans, large messages, failures and mailcow's settings. It takes more than an hour, needs 40 GB of
free disk space and pulls Playwright's container image. `-s` shows what was measured:

```sh
MCPTEST_FORWARDING=1 uv run pytest -m e2e -s --tb=short tests/integration/test_e2e.py
```

`tests/integration/release.sh` runs all tests with both kinds, which takes about four hours. It writes one log for each part to
`/var/tmp/mcptest-logs/<commit>`, or to the directory that you name. First it pulls the image of version 0.3.0 if it is
missing, and stops if it cannot get it. Do not start it when a job of the host that removes unused images will run
meanwhile, such as `docker system prune`: the tests need images that no container uses all the time.

```sh
tests/integration/release.sh
```

To stop it, press Ctrl-C once. It waits until the tests have removed what they installed.

## Tests at the same time

Whoever uses the test mailcow holds the lock `/var/tmp/mcptest/lock`. Other tests wait for it:

- **Shared:** `run.sh` and `test_sieve_compare.py`. They can run at the same time.
- **Alone:** `run.sh` with `MCPTEST_FORWARDING=1`, `test_deploy.py`, `test_gate_deploy.py` and `test_e2e.py`, because they change mailcow.

`stack.sh up` and `down` take the lock alone, but do not wait: they refuse while somebody has it. The unit tests and `test_packaging.py` do not use the test mailcow.

## Safety rules

- The networks are internal. Containers cannot reach other machines, and no ports are published.
  From the host, use the container addresses.
- Mail to other domains is accepted and discarded (`mcptest-no-outbound-mail` in the Postfix log).
- `netfilter-mailcow` is an inert container. `dockerapi` is a stub without a Docker socket;
  php-fpm does not start without an answer from it.
- acme, watchdog, ofelia, dockerapi, clamd, olefy and postfix-tlspol are not started. SOGo and memcached only
  with `sogo on`.
- The tools for contacts are so far only tested with stand-ins, in
  `tests/unit/dav_server.py`. A run against a real SOGo is still open.
- `up` checks the merged Compose configuration and refuses to start if any of this is not the case.
- The check has a list of the settings that a service may have. If it refuses a new one, find out what the setting
  allows before you add it in `stack.sh`.
- **`up` knows nothing of the add-on.** The tests install it with the function `compose_addon` in `stack.sh`, which
  checks the configuration with the add-on before each call of Compose. mailcow's part has the same rules as in `up`.
  The add-on gets no published ports, no added capabilities, no file of the host but the CA certificate, and only the
  networks above. Never add the add-on in another way.
- Never run mailcow's `generate_config.sh`, `update.sh` or `helper-scripts` in the checkout.
  They can change the host.
