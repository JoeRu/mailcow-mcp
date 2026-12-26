#!/usr/bin/env bash
# All tests before a release, see docs/releasing.md. One log for each part, a summary at the end.
#
# tests/integration/release.sh [DIRECTORY]    for the logs, default /var/tmp/mcptest-logs/<commit>
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1
logs=${1:-/var/tmp/mcptest-logs/$(git rev-parse --short HEAD)}
mkdir -p "$logs" && uv sync --locked --quiet || exit 1
failed=0
part() { # name, command
  local name=$1
  shift
  if "$@" >"$logs/$name.log" 2>&1; then echo "ok      $name"; else echo "FAILED  $name: $logs/$name.log"; return 1; fi
}
tests() { uv run --no-sync pytest -p no:cacheprovider --tb=short "$@"; }
installed() { # name, kind, forwarding, arguments
  local name=$1
  part "$name-$2${3:+-forwarding}" env MCPTEST_KIND="$2" MCPTEST_FORWARDING="$3" \
    uv run --no-sync pytest -p no:cacheprovider --tb=short "${@:4}" || failed=1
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
part mailcow-forwarding env MCPTEST_FORWARDING=1 tests/integration/run.sh || failed=1
for kind in 0.3.0 gate; do
  for forwarding in "" 1; do installed deploy "$kind" "$forwarding" -m deploy tests/integration/test_deploy.py; done
  installed e2e "$kind" 1 -m e2e -s tests/integration/test_e2e.py
done
exit "$failed"
