#!/bin/sh
# .forgejo/module-ci.sh release: main can move between the fetch of main and the push of the update.json
# commit (a push to main while the release ran). The refused push must not end the run with the release
# published and the feed naming the old version: the commit is redone on main's new tip, which keeps the
# commit that landed in between.
# Real: the whole release mode, draft to the feed check. Stubbed: curl (fake forge API that accepts the
# draft, the upload and the publish, serves the uploaded zip back and the feed from the bare repo). The
# repository is a local bare repo reached over file://; the seed config's release_files() (run between
# the fetch and the push) pushes one foreign commit to it once.
set -u

ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
for c in bash python3 git unzip; do
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "SKIP: release update.json push ($c not installed)"
    exit 0
  fi
done
TMP=${TMPDIR:-/tmp}/tsoss-release-update-push-test.$$
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/bin"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# fake curl: logs "METHOD URL"; -w answers 404; the release list is empty; the draft and the asset get ids;
# the uploaded file (-F attachment=@file) is kept and served to every -o download; the feed URL answers
# update.json of the bare repo's main; GET /tags/... answers the dispatched commit
cat > "$TMP/bin/curl" <<'EOF'
#!/bin/sh
m=GET; p=; w=; o=; f=; u=
for a in "$@"; do
  case "$p" in -X) m=$a ;; -w) w=$a ;; -o) o=$a ;; -F) f=$a ;; esac
  p=$a; u=$a
done
echo "$m $u" >> "$CALL_LOG"
[ -n "$w" ] && { printf '404'; exit 0; }
if [ -n "$o" ]; then cp "$ASSET" "$o"; exit; fi
case "$m $u" in
  "GET "*"/releases?limit=50") printf '[]' ;;
  "POST "*"/assets?name="*) cp "${f#attachment=@}" "$ASSET" && printf '{"id": 2}' ;;
  "POST "*"/releases") printf '{"id": 1}' ;;
  "GET "*"/releases/1/assets/2") printf '{"browser_download_url": "https://forge.invalid/attachments/2"}' ;;
  "PATCH "*"/releases/1") printf '{}' ;;
  "GET "*"/tags/"*) printf '{"commit": {"sha": "%s"}}' "$BASE_SHA" ;;
  "GET "*"/raw/branch/main/.forgejo/update.json") git --git-dir="$FORGE_GIT" show main:.forgejo/update.json ;;
  *) exit 22 ;;
esac
EOF
chmod 755 "$TMP/bin/curl"
[ "$(PATH="$TMP/bin:$PATH" command -v curl)" = "$TMP/bin/curl" ] || fail "curl stub not first on PATH"

c=$TMP/case
forge=$c/forge/owner/mod.git
mkdir -p "$c/seed/.forgejo" "$c/work/.ci-out" "$c/run"
# release_files: once, a foreign commit lands on main between the fetch of main and the push
cat > "$c/seed/.forgejo/module-ci.conf" <<'EOF'
ZIP_PREFIX=mod
release_files() {
    [ -e "$RACE_MARK" ] && return 0
    : > "$RACE_MARK"
    git clone -q --branch main "$FORGE_GIT" "$RACE_DIR" && echo foreign > "$RACE_DIR/foreign.txt" &&
        git -C "$RACE_DIR" add foreign.txt && git -C "$RACE_DIR" commit -qm foreign &&
        git -C "$RACE_DIR" push -q origin HEAD:refs/heads/main
}
EOF
printf '{"version": "v0.9", "versionCode": 50, "zipUrl": "https://forge.invalid/z.zip", "changelog": ""}\n' > "$c/seed/.forgejo/update.json"
git init -q "$c/seed" && git -C "$c/seed" add -A &&
  git -C "$c/seed" -c user.name=t -c user.email=t@example.invalid commit -qm base || fail "seed repo"
base=$(git -C "$c/seed" rev-parse HEAD)
mkdir -p "$c/forge/owner"
git init -q --bare "$forge" && git -C "$c/seed" push -q "$forge" HEAD:refs/heads/main || fail "fake forge"
printf '%s\n\n' "$base" > "$c/work/.ci-out/src"
echo 'fork main' > "$c/work/.ci-out/desc"
python3 -I -c 'import sys, zipfile
z = zipfile.ZipFile(sys.argv[1], "w")
z.writestr("module.prop", "id=mod\nversion=v1.0 (100-abc-release)\nversionCode=100\n")
z.writestr("service.sh", "true\n")
z.close()' "$c/work/.ci-out/module.zip"

(cd "$c/run" && env PATH="$TMP/bin:$PATH" CALL_LOG="$c/calls" ASSET="$c/asset.zip" FORGE_GIT="$forge" \
  RACE_MARK="$c/race-done" RACE_DIR="$c/race" \
  SERVER_URL="file://$c/forge" REPOSITORY=owner/mod BASE_SHA="$base" RUN_NUMBER=7 \
  RELEASE_TOKEN="$(printf 'fake-%s' "$$")" TMPDIR="$c" \
  bash "$ROOT/.forgejo/module-ci.sh" release "$c/work") > "$c/log" 2>&1
rc=$?

[ -e "$c/race-done" ] || fail "release did not reach the update.json commit ($(tail -n 3 "$c/log" | tr '\n' ' '))"
foreign=$(git -C "$c/race" rev-parse HEAD) || fail "foreign commit not made"
[ "$rc" -eq 0 ] || fail "main moved before the update.json push: exit $rc ($(tail -n 2 "$c/log" | tr '\n' ' '))"
git --git-dir="$forge" merge-base --is-ancestor "$foreign" main || fail "the commit that landed on main in between was lost"
feed_vc=$(git --git-dir="$forge" show main:.forgejo/update.json | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["versionCode"])')
[ "$feed_vc" = 100 ] || fail "update.json on main names versionCode '$feed_vc', expected 100"
[ "$(git --git-dir="$forge" rev-list --count main)" = 3 ] || fail "main is not base + foreign + update.json"

echo 'PASS: release update.json push: main moved between the fetch and the push, the commit is redone on the new tip (feed updated, the commit in between kept)'
