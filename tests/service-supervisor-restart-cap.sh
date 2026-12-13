#!/bin/sh
# Runs that outlive the stability window reset the failure budget. A daemon that keeps
# exiting after a slow start (e.g. killed by the injector timeout) must still stop after
# TSOSS_SUPERVISOR_MAX_RESTARTS such runs, while a run of TSOSS_SUPERVISOR_HEALTHY_SECONDS
# clears that count and quick failures keep their own TSOSS_SUPERVISOR_MAX_FAILURES budget.
set -eu

ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
SERVICE="$ROOT/module/service.sh"
TMP=${TMPDIR:-/tmp}/tsoss-restart-cap-test.$$
worker=
trap 'if [ -n "$worker" ]; then kill "$worker" 2>/dev/null || true; fi; rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# run_worker <name> <limit seconds> <env...>: runs the foreground worker with a mock daemon
# driven by MOCK_PLAN ("<seconds to run> per invocation", last entry repeats); prints status count.
run_worker() {
  name=$1 limit=$2
  shift 2
  dir="$TMP/$name"
  mkdir -p "$dir"
  cp "$SERVICE" "$dir/service.sh"
  [ -z "${PROP_INIT:-}" ] || printf '%s\n' "$PROP_INIT" > "$dir/module.prop"
  cat > "$dir/daemon" <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" >> "$MOCK_LOG"
n=$(wc -l < "$MOCK_LOG" | tr -d ' ')
[ ! -f module.prop ] || cp module.prop "$MOCK_LOG.prop$n"
set -- $MOCK_PLAN
while [ "$n" -gt 1 ] && [ "$#" -gt 1 ]; do shift; n=$((n - 1)); done
[ "$1" -gt 0 ] && sleep "$1"
exit 1
MOCK
  chmod +x "$dir/daemon"
  export MOCK_LOG="$dir/invocations"
  : > "$MOCK_LOG"
  (cd "$dir" && exec env "$@" TSOSS_SUPERVISOR_BACKOFF_MAX=1 TSOSS_SUPERVISOR_FOREGROUND=true \
    sh ./service.sh --worker) > "$dir/log" 2>&1 &
  worker=$!
  waited=0
  while kill -0 "$worker" 2>/dev/null && [ "$waited" -lt "$limit" ]; do
    sleep 1
    waited=$((waited + 1))
  done
  if kill -0 "$worker" 2>/dev/null; then
    # traps are not inherited by this command-substitution subshell: stop the worker here
    kill "$worker" 2>/dev/null || true
    fail "$name: supervisor still restarting after ${waited}s ($(wc -l < "$MOCK_LOG" | tr -d ' ') runs): restart loop not bounded"
  fi
  set +e
  wait "$worker"
  status=$?
  set -e
  worker=
  [ ! -e "$dir/.service.lock" ] || fail "$name: supervisor left its lock"
  printf '%s %s\n' "$status" "$(wc -l < "$MOCK_LOG" | tr -d ' ')"
}

# Slow exits (1 s, past a 1 s stability window) stop after 3 runs. The module description then says
# the daemon was stopped; a description still marked from an earlier give-up is cleared while the
# supervisor runs and is marked once, not twice, when it gives up again.
mark='Daemon stopped by the supervisor (see logcat -s TrickyStoreOSS). '
desc='A trick of keystore but open source.'
result=$(PROP_INIT="id=tricky_store
description=$mark$desc
updateJson=https://example.invalid/update.json" MOCK_PLAN=1 run_worker slow 15 TSOSS_SUPERVISOR_MAX_RESTARTS=3 TSOSS_SUPERVISOR_STABILITY_SECONDS=1)
[ "${result%% *}" -ne 0 ] || fail "slow: capped supervisor should exit non-zero"
[ "${result##* }" -eq 3 ] || fail "slow: expected 3 daemon runs, got ${result##* }"
grep -q 'restart limit reached (3 runs past the stability window)' "$TMP/slow/log" || fail "slow: missing restart limit log line"
[ "$(sed -n 's/^description=//p' "$TMP/slow/invocations.prop1")" = "$desc" ] ||
  fail "slow: stop mark not cleared while the daemon runs: $(grep description= "$TMP/slow/invocations.prop1")"
[ "$(sed -n 's/^description=//p' "$TMP/slow/module.prop")" = "$mark$desc" ] ||
  fail "slow: description after the give-up: $(grep description= "$TMP/slow/module.prop")"
[ "$(sed -n 1p "$TMP/slow/module.prop")" = id=tricky_store ] && [ "$(sed -n 3p "$TMP/slow/module.prop")" = updateJson=https://example.invalid/update.json ] &&
  [ "$(wc -l < "$TMP/slow/module.prop" | tr -d ' ')" -eq 3 ] || fail "slow: other module.prop lines changed: $(cat "$TMP/slow/module.prop")"

# Quick failures keep their own budget even when it is larger than the restart cap.
result=$(PROP_INIT="id=tricky_store
description=$desc" MOCK_PLAN=0 run_worker quick 20 TSOSS_SUPERVISOR_MAX_RESTARTS=2 TSOSS_SUPERVISOR_MAX_FAILURES=5 TSOSS_SUPERVISOR_STABILITY_SECONDS=30)
[ "${result##* }" -eq 5 ] || fail "quick: expected 5 daemon runs (failure budget), got ${result##* }"
grep -q 'failure budget exhausted' "$TMP/quick/log" || fail "quick: missing failure budget log line"
[ "$(sed -n 's/^description=//p' "$TMP/quick/module.prop")" = "$mark$desc" ] ||
  fail "quick: description after the give-up: $(grep description= "$TMP/quick/module.prop")"

# Healthy runs (3 s >= HEALTHY_SECONDS) clear the count: 4 healthy runs, then 1 slow run reaches the cap of 2.
result=$(MOCK_PLAN="3 3 3 3 1" run_worker healthy 40 TSOSS_SUPERVISOR_MAX_RESTARTS=2 TSOSS_SUPERVISOR_STABILITY_SECONDS=1 TSOSS_SUPERVISOR_HEALTHY_SECONDS=3)
[ "${result##* }" -eq 5 ] || fail "healthy: expected 5 daemon runs (healthy runs reset the count), got ${result##* }"
grep -q 'restart limit reached (2 runs past the stability window)' "$TMP/healthy/log" || fail "healthy: missing restart limit log line"
[ ! -e "$TMP/healthy/module.prop" ] || fail "healthy: a module.prop was created where there was none"

echo 'PASS: restart cap for slow exits, quick-failure budget kept, healthy runs reset the cap, description marked on give-up and cleared on start'
