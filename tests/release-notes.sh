#!/bin/sh
# .forgejo/module-ci.sh notes() and the release body lines after it, cut from the script and run as
# it runs them (bash, set -euo pipefail, in a release clone).
set -u

ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
CI="$ROOT/.forgejo/module-ci.sh"
for c in bash git python3 sed; do
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "SKIP: release notes ($c not installed)"
    exit 0
  fi
done
TMP=${TMPDIR:-/tmp}/tsoss-release-notes-test.$$
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP"
rc=0
check() {
  _n=$1; shift
  if "$@"; then echo "ok: $_n"; else echo "FAIL: $_n" >&2; rc=1; fi
}

# module-ci.sh notes() and the body lines after it, cut from the script and run in a release clone
# whose update.json names the last release 1.0-ci4: the changelog section headed "... after 1.0-ci4"
# as written (backticks, $, quotes, a versionCode line) after a blank line, not the older section or
# what follows "---"; with no such section the body stays as it was
NTD="$TMP/notes"
rm -rf "$NTD"; mkdir -p "$NTD"; git init -q "$NTD"
printf '%s\n' '{"version": "1.0-ci4", "versionCode": 5}' > "$NTD/u.json"
printf '%s\n' '# Changelog' '' '### Fork fixes after 1.0-ci3' '' '* an older fix' '' '### Fork fixes after 1.0-ci4' '' \
    '* a `ctl.sh` fix for $HOME "quoted"' 'versionCode 9999' '' '---' '' '## 0.9' '' '* upstream text' > "$NTD/CL.md"
(cd "$NTD" && git add -A && git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -qm c)
nt_prog='/^notes() {/,/^\[ -z "$NOTES" \] || BODY=/p'
nt_run() { (cd "$NTD" && CHANGELOG_PATH=CL.md UPDATE_JSON_PATH=u.json SRC_SHA="$(git rev-parse HEAD)" BODY="$(printf 'Built by module-release #1.\nversionCode 6')" \
    bash -c 'set -euo pipefail; eval "$(sed -n "$2" "$1")"; printf "%s" "$BODY"' _ "$CI" "$nt_prog" 2>&1); }
nt_got=$(nt_run)
nt_want=$(printf '%s\n' 'Built by module-release #1.' 'versionCode 6' '' '### Fork fixes after 1.0-ci4' '' '* a `ctl.sh` fix for $HOME "quoted"' 'versionCode 9999')
printf '%s\n' '{"version": "1.0-ci5", "versionCode": 6}' > "$NTD/u.json"
(cd "$NTD" && git add -A && git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -qm c)
nt_none=$(nt_run)
nt_none_want=$(printf 'Built by module-release #1.\nversionCode 6')
check "release body: the changelog section after the last release, as written, after a blank line; not the older one or what follows ---" [ "$nt_got" = "$nt_want" ]
check "release body: no changelog section after the last release: the body as it was" [ "$nt_none" = "$nt_none_want" ]
exit "$rc"
