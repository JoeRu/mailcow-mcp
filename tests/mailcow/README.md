# Test mailcow

A throwaway mailcow for the integration tests. It is not a way to install mailcow.

```sh
tests/mailcow/stack.sh up       # about 5 minutes the first time (pulls images), safe to repeat
tests/mailcow/stack.sh seed     # test domain, mailboxes, app passwords; safe to repeat
tests/mailcow/stack.sh status
tests/mailcow/stack.sh down     # removes containers, volumes, network and data; keeps images
```

Needs root, Docker with Compose 2.24.4 or later, `git`, `jq`, `openssl`, `curl` and `python3`.

## What you get

| | |
|---|---|
| Compose project, bridge | `mcptest`, `br-mcptest` |
| Network | `mcptest_mailcow-network`, `10.249.77.0/24`, internal |
| Host name | `mail.mcptest.example`, certificate signed by the CA below |
| IMAP, ManageSieve | `dovecot` = `10.249.77.250` |
| SMTP | `postfix` = `10.249.77.253` |
| Web and API | `nginx`; `up` prints its address |
| Mailboxes | `alice@mcptest.example` (alias `alice-alias@`), `bob@mcptest.example` (no ManageSieve) |

Everything generated is in `${MCPTEST_DIR:-/var/tmp/mcptest}`, readable by root only:
`credentials.env` (mailbox and app passwords), `ca.pem`, and `mailcow/` (the checkout with `mailcow.conf`).

The script creates this directory itself and refuses one that already exists. The path must be absolute,
without spaces or symbolic links. `down` deletes the directory, but only if the script created it.

Many systems delete files in `/var/tmp` after 30 days. For a longer-lived stack, set `MCPTEST_DIR`, and
use the same value for every command. If the directory or its marker file is gone while the stack still exists, `up` and
`down` refuse. Then remove the stack by hand; this touches only containers, volumes and the network of `mcptest`:

```sh
L=label=com.docker.compose.project=mcptest
docker ps -aq --filter $L | xargs -r docker rm -fv
docker volume ls -q --filter $L | xargs -r docker volume rm
docker network ls -q --filter $L | xargs -r docker network rm
```

`tests/integration/run.sh` runs the integration tests. Run other test clients in a container on the network:

```sh
docker run --rm --network mcptest_mailcow-network --label com.docker.compose.project=mcptest \
  -v /var/tmp/mcptest/ca.pem:/ca.pem:ro python:3.13-alpine ...
```

The label lets `down` remove containers that were left behind.

`tests/integration/test_deploy.py` installs the add-on in the test mailcow with the files in `deploy/`, and
removes everything afterwards. It runs on the host, once without and once with `extra.conf`:

```sh
uv run pytest -m deploy tests/integration/test_deploy.py
MCPTEST_FORWARDING=1 uv run pytest -m deploy tests/integration/test_deploy.py
```

`tests/integration/test_sieve_compare.py` compares our rules for filters with Dovecot: it compiles generated
scripts with `sievec` in the Dovecot container. **If it finds a script that we accept and that forwards, rejects
or deletes mail, do not release.** It takes less than a minute:

```sh
uv run pytest -m deploy tests/integration/test_sieve_compare.py
```

`tests/integration/test_e2e.py` uses the same installation for complete runs: all tools through nginx, real
browsers, bans, large messages, failures and mailcow's settings. It takes more than an hour, needs 40 GB of
free disk space and pulls Playwright's container image. `-s` shows what was measured:

```sh
MCPTEST_FORWARDING=1 uv run pytest -m e2e -s --tb=short tests/integration/test_e2e.py
```

## Safety rules

- The network is internal. Containers cannot reach other machines, and no ports are published.
  From the host, use the container addresses.
- Mail to other domains is accepted and discarded (`mcptest-no-outbound-mail` in the Postfix log).
- `netfilter-mailcow` is an inert container. `dockerapi` is a stub without a Docker socket;
  php-fpm does not start without an answer from it.
- acme, watchdog, ofelia, dockerapi, clamd, olefy, sogo, memcached and postfix-tlspol are not started.
- `up` checks the merged Compose configuration and refuses to start if any of this is not the case.
- Never run mailcow's `generate_config.sh`, `update.sh` or `helper-scripts` in the checkout.
  They can change the host.
