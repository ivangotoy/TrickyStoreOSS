#!/bin/sh
# The daemon ends itself with status 0 when a service it depends on died (keystore2; a soft reboot), and counts on
# being started again. After such an end the supervisor starts it again with the same argument, right after the start
# as well as after a longer run, keeps its lock, and does not give up while the daemon has stable runs in between.
set -eu

ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
TMP=${TMPDIR:-/tmp}/tsoss-clean-exit-test.$$
worker=
finish() {
  mkdir -p "$TMP/module"
  : > "$TMP/module/stop"
  [ -z "$worker" ] || kill "$worker" 2>/dev/null || true
  [ -z "$worker" ] || wait "$worker" 2>/dev/null || true
  rm -rf "$TMP"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$TMP/module"

fail() {
  echo "FAIL: $*" >&2
  [ ! -f "$TMP/log" ] || cat "$TMP/log" >&2
  exit 1
}

cp "$ROOT/module/service.sh" "$TMP/module/service.sh"
printf 'id=tricky_store\ndescription=A module.\n' > "$TMP/module/module.prop"
# run 1, 3 and 5 end at once, run 2, 4 and 6 after the stability window, run 7 stays
cat > "$TMP/module/daemon" <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" >> runs
case $(wc -l < runs | tr -d ' ') in
  1|3|5) exit 0 ;;
  2|4|6) sleep 1; exit 0 ;;
esac
waited=0
while [ ! -e stop ] && [ "$waited" -lt 60 ]; do sleep 1; waited=$((waited + 1)); done
MOCK
chmod +x "$TMP/module/daemon"

(cd "$TMP/module" && exec env TSOSS_SUPERVISOR_FOREGROUND=true TSOSS_SUPERVISOR_MAX_FAILURES=3 \
  TSOSS_SUPERVISOR_STABILITY_SECONDS=1 TSOSS_SUPERVISOR_BACKOFF_MAX=1 sh ./service.sh --worker) > "$TMP/log" 2>&1 &
worker=$!

waited=0
while [ "$(cat "$TMP/module/runs" 2>/dev/null | wc -l | tr -d ' ')" -lt 7 ]; do
  kill -0 "$worker" 2>/dev/null || fail "the supervisor ended after $(cat "$TMP/module/runs" 2>/dev/null | wc -l | tr -d ' ') runs that ended with 0"
  [ "$waited" -lt 30 ] || fail "the daemon was not started again within ${waited}s"
  sleep 1
  waited=$((waited + 1))
done
sleep 1
kill -0 "$worker" 2>/dev/null || fail "the supervisor ended while the daemon runs"
[ "$(wc -l < "$TMP/module/runs" | tr -d ' ')" -eq 7 ] || fail "the daemon was started beside one that runs"
[ "$(sort -u "$TMP/module/runs")" = "$TMP/module" ] || fail "started with other arguments: $(sort -u "$TMP/module/runs")"
[ "$(cat "$TMP/module/.service.lock/pid")" = "$worker" ] || fail "the supervisor does not hold its lock"
[ "$(sed -n 's/^description=//p' "$TMP/module/module.prop")" = 'A module.' ] || fail "the description says the daemon was stopped"

echo 'PASS: a daemon that ended with 0 is started again, at once and after stable runs, without using up the failure budget'
