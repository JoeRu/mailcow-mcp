#!/bin/sh
# Creates the release on GitHub for a tag that exists. The notes are the version's section in
# CHANGELOG.md. A version before 1.0.0, or one like 1.0.0rc1, becomes a pre-release.
#
# Usage: create-release.sh 1.2.3 ghcr.io/owner/image@sha256:...
set -eu
version=$1 image=$2

notes=$(awk -v start="## $version " '
  index($0 " ", start) == 1 { found = 1; next }
  /^## / { found = 0 }
  found' "$(dirname "$0")/../CHANGELOG.md")
[ -n "$notes" ] || { echo "CHANGELOG.md has no section for $version" >&2; exit 1; }

kind=--prerelease
if printf '%s\n' "$version" | grep -Eqx '[1-9][0-9]*\.[0-9]+\.[0-9]+'; then
  kind=--prerelease=false
fi
printf '%s\n\nImage: `%s`\n' "$notes" "$image" |
  gh release create "v$version" --verify-tag "$kind" --title "mailcow-mcp $version" --notes-file -
