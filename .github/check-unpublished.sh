#!/bin/sh
# Fails if a version is published already: as a release on GitHub, or as a tag of the image.
# Runs before anything is built. Otherwise "Re-run all jobs" would build another image and move
# the tag to it, while the release still names the old digest.
#
# Usage: GH_REPO=owner/repository check-unpublished.sh 1.2.3 ghcr.io/owner/image
set -eu
version=$1 image=$2

# Usage: absent WHAT PATTERN COMMAND... Succeeds if the command fails with a matching message.
absent() {
  what=$1 pattern=$2
  shift 2
  if message=$("$@" 2>&1); then
    echo "$what exists already. Published versions do not change: use a new version." >&2
    return 1
  fi
  printf '%s\n' "$message" | grep -Eqi "$pattern" && return
  # For example the network. Better stop than publish twice.
  printf 'Cannot find out whether %s exists: %s\n' "$what" "$message" >&2
  return 1
}

absent "The release v$version" "\(HTTP 404\)" gh api "repos/$GH_REPO/releases/tags/v$version"
# Before the first version, there is no package, and the registry may call that "denied".
absent "$image:$version" "not found|manifest unknown|name unknown|denied|403 forbidden" \
  docker buildx imagetools inspect "$image:$version"
