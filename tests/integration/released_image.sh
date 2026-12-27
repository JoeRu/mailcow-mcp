#!/usr/bin/env bash
# Prints the name of the released image that test_gate_deploy.py switches from and back to. Pulls
# it if it is missing, for at most 50 seconds.
set -euo pipefail
image=ghcr.io/joeru/mailcow-mcp:0.3.0@sha256:052d47adec099d9bbb5b63b47d535c6084d762cb050a4f1a349f094a64ca52a6

end=$((SECONDS + 50))
until docker image inspect "$image" >/dev/null 2>&1 ||
  timeout --foreground $((end - SECONDS + 1)) docker pull -q "$image" >&2; do
  sleep 10 # connections to the registry sometimes break
  ((SECONDS < end)) || { echo "cannot get $image" >&2; exit 1; }
done
echo "$image"
