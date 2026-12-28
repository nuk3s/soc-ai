#!/usr/bin/env bash
# commit-msg hook: a commit message follows ASD-STE100. An em dash or an en
# dash marks an aside, and STE has no asides. The hook rejects the message and
# names the line.
#
# The match is on the UTF-8 bytes of the two dashes, so the locale does not
# change it. An error of grep rejects the message, because nothing read it.
set -euo pipefail
file="${1:?commit message file}"
status=0
hits=$(LC_ALL=C grep -naF -e $'\xe2\x80\x94' -e $'\xe2\x80\x93' -- "$file") || status=$?
if [ "$status" -gt 1 ]; then
  echo "commit-msg: grep could not read the message." >&2
  exit 2
fi
# Git drops a line that starts with "#".
hits=$(printf '%s\n' "$hits" | LC_ALL=C grep -av '^[0-9]*:#' || true)
if [ -n "$hits" ]; then
  echo "commit-msg: the message contains an em dash or an en dash. Use a period or a comma." >&2
  printf '%s\n' "$hits" | LC_ALL=C sed 's/^/  /' >&2
  exit 1
fi
