#!/bin/sh
# Whether a version gets the image tag "latest": it has the form 1.2.3, and there is no Git tag
# of a higher version of this form.
#
# Usage: git tag | is-latest.sh 1.2.3
final='[0-9]+\.[0-9]+\.[0-9]+'
printf '%s\n' "$1" | grep -Eqx "$final" || exit 1
highest=$({ grep -Ex "v$final" | cut -c2-; printf '%s\n' "$1"; } | sort -V | tail -n 1)
[ "$1" = "$highest" ]
