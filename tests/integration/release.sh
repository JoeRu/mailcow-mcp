#!/usr/bin/env bash
# All tests before a release, see docs/releasing.md. One log for each part, a summary at the end.
#
# tests/integration/release.sh [DIRECTORY]    for the logs, default /var/tmp/mcptest-logs/<commit>
set -uo pipefail
# After "release.sh &" or nohup, SIGINT may be ignored, in the parts as well, and bash cannot change
# that. But they need it to clean up.
if [ -z "${MCPTEST_RELEASE:-}" ]; then
  MCPTEST_RELEASE=1 exec python3 -Ic 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp("bash", ["bash", *sys.argv[1:]])' "${BASH_SOURCE[0]}" "$@"
fi
unset MCPTEST_RELEASE
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1
logs=${1:-/var/tmp/mcptest-logs/$(git rev-parse --short HEAD)}
# Each part gets its own below. What the caller has set could leave tests out.
unset MCPTEST_KIND MCPTEST_FORWARDING MCPTEST_IMAGE PYTEST_ADDOPTS
tests/integration/released_image.sh >/dev/null || exit 1 # first, not after two hours
mkdir -p "$logs" && uv sync --locked --quiet || exit 1
failed=0

set -m # each part in the background gets a process group of its own, with its number
stop() { # exit code
  trap '' INT TERM HUP
  local group groups signal running i
  mapfile -t groups < <(jobs -rp)
  echo "interrupted, waiting until ${#groups[@]} parts have cleaned up"
  for signal in INT TERM KILL; do # pytest removes what it has installed after INT
    for group in "${groups[@]}"; do kill -s "$signal" -- "-$group" 2>/dev/null; done
    for ((i = 0; i < 1200; i++)); do
      running=() # the number of one that has ended can soon belong to somebody else
      for group in "${groups[@]}"; do ! kill -0 -- "-$group" 2>/dev/null || running+=("$group"); done
      groups=("${running[@]}")
      [ ${#groups[@]} -gt 0 ] || exit "$1"
      sleep 0.1
    done
  done
  exit "$1"
}
trap 'stop 130' INT
trap 'stop 143' TERM
trap 'stop 129' HUP

part() { # name, command
  local name=$1
  shift
  if "$@" >"$logs/$name.log" 2>&1 </dev/null; then echo "ok      $name"; else echo "FAILED  $name: $logs/$name.log"; return 1; fi
}
alone() { # in the background, too: bash would handle a signal only after the part
  part "$@" &
  wait $! || failed=1
}
tests() { uv run --no-sync pytest -p no:cacheprovider --tb=short "$@"; }
installed() { # name, kind, forwarding, arguments
  local name=$1
  alone "$name-$2${3:+-forwarding}" env MCPTEST_KIND="$2" MCPTEST_FORWARDING="$3" \
    uv run --no-sync pytest -p no:cacheprovider --tb=short "${@:4}"
}

# These do not disturb each other.
jobs=()
files=(tests/unit/test_*.py)
for n in 0 1 2 3 4; do
  mine=()
  for i in "${!files[@]}"; do ((i % 5 != n)) || mine+=("${files[i]}"); done
  part "unit-$n" tests -q "${mine[@]}" & jobs+=($!)
done
part packaging tests -m docker tests/integration/test_packaging.py & jobs+=($!)
part mailcow tests/integration/run.sh & jobs+=($!)
part compare tests -m deploy tests/integration/test_sieve_compare.py & jobs+=($!)
for job in "${jobs[@]}"; do wait "$job" || failed=1; done

# These change the test mailcow, so one after another. Nothing else runs meanwhile, because some
# measure times.
alone mailcow-forwarding env MCPTEST_FORWARDING=1 tests/integration/run.sh
# Contacts need SOGo, which the other parts do without.
part sogo-on tests/mailcow/stack.sh sogo on || failed=1
part contacts tests/integration/run.sh tests/integration/test_dav.py tests/integration/test_contacts.py \
  tests/integration/test_calendar.py || failed=1
installed contacts gate 1 -m deploy tests/integration/test_contacts_deploy.py
installed calendar gate 1 -m deploy tests/integration/test_calendar_deploy.py
alone sogo-compare tests -m "deploy and sogo" tests/integration/test_sieve_compare.py
part sogo-off tests/mailcow/stack.sh sogo off || failed=1
for kind in 0.3.0 gate; do
  for forwarding in "" 1; do installed deploy "$kind" "$forwarding" -m deploy tests/integration/test_deploy.py; done
  [ "$kind" != gate ] || installed isolation "$kind" 1 -m deploy -s tests/integration/test_gate_deploy.py
  installed e2e "$kind" 1 -m e2e -s tests/integration/test_e2e.py
done
exit "$failed"
