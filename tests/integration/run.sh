#!/bin/sh
# Runs the tests marked "mailcow" in a container on the network of the test mailcow
# (tests/mailcow/stack.sh up and seed). Arguments are passed to pytest.
#
# That network has no internet access, so the Python packages are installed here first,
# for the C library of the image, and mounted read-only.
#
# With MCPTEST_FORWARDING=1, Dovecot trusts the address of the test container during the run
# (login_trusted_networks in extra.conf). Refuses to start if extra.conf exists.
#
# The tests marked "sogo" run only while SOGo is on (stack.sh sogo on).
#
# MCPTEST_LARGE_SIZES: messages in the large folders of test_imap.py, default 20000. For the
# measurement of the spec: MCPTEST_LARGE_SIZES=20000,100000.
#
# Waits for other tests: with MCPTEST_FORWARDING=1 for all of them, otherwise only for those that
# change the test mailcow.
set -eu

image=${MCPTEST_IMAGE:-python:3.13-alpine} # like the Dockerfile
stack=${MCPTEST_DIR:-/var/tmp/mcptest}
repo=$(cd "$(dirname "$0")/../.." && pwd)

for file in ca.pem credentials.env api-header; do
    [ -r "$stack/$file" ] || { echo "$stack/$file is missing: run stack.sh up and seed" >&2; exit 1; }
done
kind=-s
[ "${MCPTEST_FORWARDING:-}" != 1 ] || kind=-x
exec 9>>"$stack/lock"
flock -n $kind 9 || {
    echo "waiting for other tests in the test mailcow"
    flock $kind 9
}
[ -r "$stack/ca.pem" ] || { echo "the test mailcow was removed" >&2; exit 1; }

marks="mailcow and not sogo"
[ ! -e "$stack/sogo" ] || marks=mailcow

case $image in
    *alpine*) libc=musl ;;
    *) libc=gnu ;;
esac

dovecot=mcptest-dovecot-mailcow-1
extra=$stack/mailcow/data/conf/dovecot/extra.conf
created=

site=$(mktemp -d)
cleanup() {
    rm -rf "$site"
    if [ -n "$created" ]; then
        rm -f "$extra"
        docker exec "$dovecot" doveadm reload
        echo "extra.conf removed; $(docker exec "$dovecot" doveconf login_trusted_networks)"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

cd "$repo"
uv export --quiet --locked --no-dev --no-emit-project --no-hashes -o "$site/requirements.txt"
uv export --quiet --locked --only-group dev --no-hashes -o "$site/dev.txt"
uv pip install --quiet --target "$site/packages" --python-version 3.13 \
    --python-platform "$(uname -m)-unknown-linux-$libc" --only-binary :all: \
    -r "$site/requirements.txt" -c "$site/dev.txt" pytest
uv pip install --quiet --target "$site/packages" --python-version 3.13 --no-deps "$repo"

address=
if [ "${MCPTEST_FORWARDING:-}" = 1 ]; then
    address=10.249.77.77
    # noclobber: fails if the file exists.
    (set -C; echo "login_trusted_networks = $address" >"$extra") 2>/dev/null ||
        { echo "$extra exists or cannot be written" >&2; exit 1; }
    created=1
    docker exec "$dovecot" doveadm reload
    sleep 2
    docker exec "$dovecot" doveconf login_trusted_networks
fi

# --tb=short: longer tracebacks print function arguments, which include passwords.
docker run --rm --network mcptest_mailcow-network ${address:+--ip "$address"} \
    --label com.docker.compose.project=mcptest \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    -v "$site/packages:/site:ro" \
    -v "$repo/tests:/repo/tests:ro" \
    -v "$repo/pyproject.toml:/repo/pyproject.toml:ro" \
    -v "$stack/ca.pem:/run/mcptest/ca.pem:ro" \
    -v "$stack/credentials.env:/run/mcptest/credentials.env:ro" \
    -v "$stack/api-header:/run/mcptest/api-header:ro" \
    -e MCPTEST_FORWARDING="${MCPTEST_FORWARDING:-}" \
    -e MCPTEST_LARGE_SIZES="${MCPTEST_LARGE_SIZES:-}" \
    -e PYTHONPATH=/site -e PYTHONDONTWRITEBYTECODE=1 \
    -w /repo "$image" \
    python3 -m pytest -p no:cacheprovider -m "$marks" --tb=short tests/integration "$@"
