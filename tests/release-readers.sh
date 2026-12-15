#!/bin/sh
# .forgejo/module-ci.sh readers under pipefail, cut from the script and run as it runs them (bash,
# set -euo pipefail): prop_get takes the first value of a key with many lines (module.prop in the zip
# is build-user data) and is not ended by the SIGPIPE of a reader that quits after line 1 (status
# 141, no error line); a .ci-out/src that ends before its second line is judged by the built sha
# check with its error, not ended in silence by the read under set -e.
set -u

ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
CI="$ROOT/.forgejo/module-ci.sh"
for c in bash awk sed; do
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "SKIP: release readers ($c not installed)"
    exit 0
  fi
done
TMP=${TMPDIR:-/tmp}/tsoss-release-readers-test.$$
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP"
rc=0

{ printf 'id=x\nversion=v1-first\n'; awk 'BEGIN { for (i = 0; i < 40000; i++) print "version=v0-dup" }'; } > "$TMP/module.prop"
out=$(bash -c 'set -euo pipefail; eval "$(sed -n "/^prop_get() /p" "$1")"; v="$(prop_get version "$2")"; echo "v=$v"' _ "$CI" "$TMP/module.prop" 2>&1); r=$?
if [ "$r:$out" = "0:v=v1-first" ]; then
  echo "ok: prop_get of a key on 40000 lines under pipefail: the first value, no SIGPIPE exit"
else
  echo "FAIL: prop_get of a key on 40000 lines under pipefail: got '$r:$out'" >&2; rc=1
fi

base=0123456789abcdef0123456789abcdef01234567
printf 'not-a-sha\n' > "$TMP/src"
out=$(OUT="$TMP" BASE_SHA="$base" bash -c 'set -euo pipefail; eval "$(sed -n "/^die() /p; /^{ read -r SRC_SHA/p; /^\[ \"\$SRC_SHA\" = \"\$BASE_SHA\" \] || die/p" "$1")"' _ "$CI" 2>&1); r=$?
if [ "$r:$out" = "1:ERROR: built sha not-a-sha is not the dispatched commit $base" ]; then
  echo "ok: a .ci-out/src without its second line: stopped by the built sha check, with its error"
else
  echo "FAIL: a .ci-out/src without its second line: got '$r:$out'" >&2; rc=1
fi
exit "$rc"
