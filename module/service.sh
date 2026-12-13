# shellcheck shell=sh
# shellcheck disable=SC2034,SC2086
DEBUG=false
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=.
MODDIR=$(unset CDPATH; cd -- "$MODDIR" 2>/dev/null && pwd) || exit 1

MAX_FAILURES=${TSOSS_SUPERVISOR_MAX_FAILURES:-5}
STABILITY_SECONDS=${TSOSS_SUPERVISOR_STABILITY_SECONDS:-30}
BACKOFF_MAX=${TSOSS_SUPERVISOR_BACKOFF_MAX:-16}
MAX_RESTARTS=${TSOSS_SUPERVISOR_MAX_RESTARTS:-10}
HEALTHY_SECONDS=${TSOSS_SUPERVISOR_HEALTHY_SECONDS:-300}
LOCKDIR="$MODDIR/.service.lock"
# put in front of the module description while the supervisor has given up on the daemon
STOP_MARK='Daemon stopped by the supervisor (see logcat -s TrickyStoreOSS). '

case "$MAX_FAILURES" in
  ''|*[!0-9]*|0) MAX_FAILURES=5 ;;
esac
case "$STABILITY_SECONDS" in
  ''|*[!0-9]*|0) STABILITY_SECONDS=30 ;;
esac
case "$BACKOFF_MAX" in
  ''|*[!0-9]*|0) BACKOFF_MAX=16 ;;
esac
case "$MAX_RESTARTS" in
  ''|*[!0-9]*|0) MAX_RESTARTS=10 ;;
esac
case "$HEALTHY_SECONDS" in
  ''|*[!0-9]*|0) HEALTHY_SECONDS=300 ;;
esac
[ "$MAX_FAILURES" -gt 100 ] && MAX_FAILURES=100
[ "$STABILITY_SECONDS" -gt 86400 ] && STABILITY_SECONDS=86400
[ "$BACKOFF_MAX" -gt 300 ] && BACKOFF_MAX=300
[ "$MAX_RESTARTS" -gt 1000 ] && MAX_RESTARTS=1000
[ "$HEALTHY_SECONDS" -gt 86400 ] && HEALTHY_SECONDS=86400

if [ "${1:-}" != --worker ] && [ "${TSOSS_SUPERVISOR_FOREGROUND:-false}" != true ]; then
  if command -v log >/dev/null 2>&1; then
    sh "$0" --worker </dev/null 2>&1 | log -t TrickyStoreOSS &
  else
    sh "$0" --worker </dev/null >"$MODDIR/service.log" 2>&1 &
  fi
  exit 0
fi

process_starttime() {
  stat_line=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
  stat_line=${stat_line##*") "}
  set -- $stat_line
  [ "$#" -ge 20 ] || return 1
  printf '%s\n' "${20}"
}

is_service_process() {
  service_pid=$1
  kill -0 "$service_pid" 2>/dev/null || return 1
  service_cwd=$(readlink "/proc/$service_pid/cwd" 2>/dev/null) || return 1
  [ "$service_cwd" = "$MODDIR" ] || return 1
  service_cmdline=$(tr '\000' ' ' < "/proc/$service_pid/cmdline" 2>/dev/null) || return 1
  case "$service_cmdline" in
    *service.sh*) return 0 ;;
  esac
  return 1
}

lock_owner_state() {
  # The lock survives a reboot: a complete boot_id of another boot marks it stale, whatever else
  # is missing or left over. A shorter (partly written) boot_id is judged as before.
  lock_stale_boot=0
  lock_boot_id=$(cat "$LOCKDIR/boot_id" 2>/dev/null)
  if [ -n "$lock_boot_id" ]; then
    current_boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 2
    if [ "${#lock_boot_id}" -eq "${#current_boot_id}" ] && [ "$lock_boot_id" != "$current_boot_id" ]; then
      lock_stale_boot=1
      return 1
    fi
  fi
  owner_pid=$(cat "$LOCKDIR/pid" 2>/dev/null)
  [ -n "$owner_pid" ] || return 2
  lock_boot_id=$(cat "$LOCKDIR/boot_id" 2>/dev/null)
  lock_starttime=$(cat "$LOCKDIR/starttime" 2>/dev/null)
  if [ -n "$lock_boot_id" ] || [ -n "$lock_starttime" ]; then
    [ -n "$lock_boot_id" ] && [ -n "$lock_starttime" ] || return 2
    current_boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 2
    current_starttime=$(process_starttime "$owner_pid") || return 1
    [ "$lock_boot_id" = "$current_boot_id" ] && [ "$lock_starttime" = "$current_starttime" ] && return 0
    return 1
  fi
  if ! kill -0 "$owner_pid" 2>/dev/null; then
    return 1
  fi
  is_service_process "$owner_pid" && return 0
  service_cmdline=$(tr '\000' ' ' < "/proc/$owner_pid/cmdline" 2>/dev/null) || return 2
  [ -n "$service_cmdline" ] || return 2
  return 1
}

# mark_description add|clear: put STOP_MARK in front of module.prop's description, or take it off;
# no module.prop, or nothing to change, leaves the file alone
mark_description() {
  prop="$MODDIR/module.prop"
  [ -f "$prop" ] || return 0
  if grep -F -q -- "description=$STOP_MARK" "$prop"; then
    [ "$1" = add ] && return 0
  else
    [ "$1" = clear ] && return 0
  fi
  tmp="$prop.tmp.$$"
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      description=*)
        text=${line#description=}
        text=${text#"$STOP_MARK"}
        [ "$1" = add ] && text="$STOP_MARK$text"
        line="description=$text"
        ;;
    esac
    printf '%s\n' "$line"
  done < "$prop" > "$tmp" && mv -f "$tmp" "$prop" || rm -f "$tmp"
}

run_supervisor() {
  if ! cd "$MODDIR"; then
    echo "TrickyStoreOSS: cannot enter module directory: $MODDIR"
    return 1
  fi

  if ! mkdir "$LOCKDIR" 2>/dev/null; then
    lock_owner_state
    owner_state=$?
    [ "$owner_state" -eq 0 ] && return 0
    [ "$owner_state" -eq 2 ] && return 0
    # reapers of a lock from another boot contend on a name of this boot, so a reap dir left
    # behind by an earlier boot does not block them
    reap_dir="$LOCKDIR/reap"
    [ "$lock_stale_boot" -eq 1 ] && reap_dir="$LOCKDIR/reap.$current_boot_id"
    if ! mkdir "$reap_dir" 2>/dev/null; then
      return 0
    fi
    lock_owner_state
    owner_state=$?
    if [ "$owner_state" -ne 1 ]; then
      rmdir "$reap_dir" 2>/dev/null || true
      return 0
    fi
    # take the stale lock off the lock path in one rename, then delete it: deleting in place also
    # removes this reaper's own reap dir, so a worker reading the half-deleted lock could take a
    # reap dir of its own (same name, or the legacy one once boot_id is gone) and reap it as well
    mv "$LOCKDIR" "$LOCKDIR.reaped.$$" 2>/dev/null || return 0
    rm -rf "$LOCKDIR.reaped.$$"
    if ! mkdir "$LOCKDIR" 2>/dev/null; then
      return 0
    fi
  fi

  own_boot_id=$(cat /proc/sys/kernel/random/boot_id) || {
    rm -rf "$LOCKDIR"
    return 1
  }
  own_starttime=$(process_starttime "$$") || {
    rm -rf "$LOCKDIR"
    return 1
  }
  printf '%s\n' "$$" > "$LOCKDIR/pid" || {
    rm -rf "$LOCKDIR"
    return 1
  }
  printf '%s\n' "$own_boot_id" > "$LOCKDIR/boot_id" || {
    rm -rf "$LOCKDIR"
    return 1
  }
  printf '%s\n' "$own_starttime" > "$LOCKDIR/starttime" || {
    rm -rf "$LOCKDIR"
    return 1
  }

  cleanup() {
    owner_pid=$(cat "$LOCKDIR/pid" 2>/dev/null)
    owner_boot_id=$(cat "$LOCKDIR/boot_id" 2>/dev/null)
    owner_starttime=$(cat "$LOCKDIR/starttime" 2>/dev/null)
    if [ "$owner_pid" = "$$" ] && [ "$owner_boot_id" = "$own_boot_id" ] &&
      [ "$owner_starttime" = "$own_starttime" ]; then
      rm -rf "$LOCKDIR"
    fi
  }
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM
  mark_description clear

  failures=0
  backoff=1
  slow_exits=0

  while [ "$failures" -lt "$MAX_FAILURES" ]; do
    attempt=$((failures + 1))
    started=$(date +%s)
    ./daemon "$MODDIR"
    status=$?
    finished=$(date +%s)
    runtime=$((finished - started))

    if [ "$runtime" -ge "$STABILITY_SECONDS" ]; then
      failures=0
      backoff=1
      # Runs past the stability window reset the failure budget, so a daemon that keeps exiting after a
      # slow start (e.g. a killed hung injector) is capped here; a run of HEALTHY_SECONDS clears the count.
      [ "$runtime" -ge "$HEALTHY_SECONDS" ] && slow_exits=0
      slow_exits=$((slow_exits + 1))
      if [ "$slow_exits" -ge "$MAX_RESTARTS" ]; then
        echo "TrickyStoreOSS: daemon exited $status after ${runtime}s; restart limit reached ($slow_exits runs past the stability window)"
        mark_description add
        return 1
      fi
      echo "TrickyStoreOSS: daemon attempt $attempt exited $status after ${runtime}s; stability reset"
      continue
    fi

    failures=$((failures + 1))
    echo "TrickyStoreOSS: daemon attempt $attempt exited $status after ${runtime}s; failure $failures/$MAX_FAILURES"
    if [ "$failures" -ge "$MAX_FAILURES" ]; then
      echo "TrickyStoreOSS: daemon failure budget exhausted"
      mark_description add
      return 1
    fi

    sleep "$backoff"
    if [ "$backoff" -lt "$BACKOFF_MAX" ]; then
      backoff=$((backoff * 2))
      if [ "$backoff" -gt "$BACKOFF_MAX" ]; then
        backoff=$BACKOFF_MAX
      fi
    fi
  done
}

run_supervisor
