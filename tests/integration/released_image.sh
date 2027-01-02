#!/usr/bin/env bash
# Prints the names of the released images that release.sh needs, one a line: first the one that
# test_gate_deploy.py switches from and back to, then the last one without contacts, for
# test_contacts_deploy.py, then the one before this version, for test_contacts_deploy.py and
# test_calendar_deploy.py. Pulls what is missing, for at most 50 seconds each.
set -euo pipefail
images=(
  ghcr.io/joeru/mailcow-mcp:0.3.0@sha256:052d47adec099d9bbb5b63b47d535c6084d762cb050a4f1a349f094a64ca52a6
  ghcr.io/joeru/mailcow-mcp:0.4.0@sha256:69466ae4a7bb2eb678f37874bac38ee341c4878d5dd82b298c1fff4918ec8ffe
  ghcr.io/joeru/mailcow-mcp:0.5.0@sha256:ee1300069d47995e1d05a4a46cec50fc74f92f4811ad1733a6fa97ec817f1e8a
)

for image in "${images[@]}"; do
  end=$((SECONDS + 50))
  until docker image inspect "$image" >/dev/null 2>&1 ||
    timeout --foreground $((end - SECONDS + 1)) docker pull -q "$image" >&2; do
    sleep 10 # connections to the registry sometimes break
    ((SECONDS < end)) || { echo "cannot get $image" >&2; exit 1; }
  done
done
printf '%s\n' "${images[@]}"
