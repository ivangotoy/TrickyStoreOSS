#!/bin/sh
# .forgejo/module-ci.sh build: whatever the build user started is killed after the build, failed
# or not. setpriv and chown are stubs: the stub records a kill and never runs it (here the test
# user may well be the build uid, and `kill -9 -- -1` would end this session).
set -u

ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
if ! command -v bash >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
  echo 'SKIP: build step (bash or git not installed)'
  exit 0
fi
TMP=${TMPDIR:-/tmp}/tsoss-build-step-test.$$
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/bin" "$TMP/proc-none"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

cat > "$TMP/bin/setpriv" <<'EOF'
#!/bin/sh
# the kill gets PATH only: what it needs stands in files beside this stub. current: the log of this
# run; after-kill: a command run in the background once the kill is requested (a process that exits
# later); kill.rc: the exit status of a kill that fails
d=$(dirname "$0")
case " $* " in *" kill "*)
  log=$(cat "$d/current")
  echo "kill-requested $*" >> "$log"
  env > "$log.env"
  [ ! -f "$d/after-kill" ] || sh "$d/after-kill" > /dev/null 2>&1 &
  [ ! -f "$d/kill.rc" ] || exit "$(cat "$d/kill.rc")"
  exit 0 ;;
esac
while [ $# -gt 0 ]; do case "$1" in --*) shift ;; *) break ;; esac; done
exec "$@"
EOF
printf '#!/bin/sh\nexit 0\n' > "$TMP/bin/chown"
chmod 755 "$TMP/bin/setpriv" "$TMP/bin/chown"
[ "$(PATH="$TMP/bin:$PATH" command -v setpriv)" = "$TMP/bin/setpriv" ] || fail "setpriv stub not first on PATH, not run"

for kind in ok failed; do
  w="$TMP/$kind"
  mkdir -p "$w/.forgejo"
  cp "$ROOT/.forgejo/module-ci.sh" "$w/.forgejo/"
  if [ "$kind" = ok ]; then
    printf 'build() { echo zip > "$OUT/module.zip"; tr "\\000" "\\n" < /proc/$$/environ | sed "s/=.*//" > "$HOME/env-names"; printf "%%s\\n" "$GRADLE_USER_HOME" > "$HOME/gradle-home"; }\n' \
      > "$w/.forgejo/module-ci.conf"
  else
    printf 'build() { echo "stub build failed" >&2; return 1; }\n' > "$w/.forgejo/module-ci.conf"
  fi
  (cd "$w" && git init -q && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -qm t) > /dev/null 2>&1 ||
    fail "$kind: fixture repo"
  : > "$w/setpriv.log"; echo "$w/setpriv.log" > "$TMP/bin/current"
  rc=0
  # the caller's environment also holds a signing-secret name, an unrelated name and a name that
  # is not a shell identifier: the build user (code of the built tree) gets none of them
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="${proc:-$TMP/proc-none}" SERVER_URL=https://forge.invalid \
    REPOSITORY=owner/repo BASE_SHA="$(git rev-parse HEAD)" SIGN_KEY_PASSWORD="$(printf 'fake-%s' "$$")" \
    UNRELATED_NAME=1 'not.an.identifier=1' bash .forgejo/module-ci.sh build "$w") > "$w/out.log" 2>&1 || rc=$?
  if [ "$kind" = ok ]; then
    [ "$rc" -eq 0 ] && [ -f "$w/.ci-out/module.zip" ] || fail "passing build: rc=$rc, $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
    [ -s "$w/.ci-home/env-names" ] || fail "passing build: build() environment not recorded"
    extra=$(grep -v -x -E 'PATH|GIT_HTTP_LOW_SPEED_LIMIT|GIT_HTTP_LOW_SPEED_TIME|HOME|LANG|GRADLE_USER_HOME|JAVA_HOME|JAVA_HOME_21|JAVA_HOME_26|ANDROID_HOME|ANDROID_SDK_ROOT|SERVER_URL|REPOSITORY|BASE_SHA|OUT|PWD|OLDPWD|SHLVL|_' \
      "$w/.ci-home/env-names" | tr '\n' ' ')
    [ -z "$extra" ] || fail "passing build: build user got variables outside the fixed set: $extra"
    # the Gradle home belongs to this run's workspace: a home kept across runs would hand an earlier
    # build's init scripts, wrapper distributions or cached jars to this build
    case "$(cat "$w/.ci-home/gradle-home" 2>/dev/null)" in
      "$w/.ci-home"/*) ;;
      *) fail "passing build: GRADLE_USER_HOME outside the run's workspace: '$(cat "$w/.ci-home/gradle-home" 2>/dev/null)'" ;;
    esac
  else
    [ "$rc" -ne 0 ] && grep -q "stub build failed" "$w/out.log" || fail "failing build: rc=$rc, $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
  fi
  ! grep -q "unbound variable" "$w/out.log" || fail "$kind build: unbound variable"
  grep -q 'kill-requested .*--reuid=1000 .*kill -9 -- -1' "$w/setpriv.log" || fail "$kind build: build user's processes not killed"
done

# The real build() of .forgejo/module-ci.conf (no upstream check here: UPSTREAM_URL cleared) runs
# tests/run.sh before Gradle, with its TMPDIR under the build user's HOME. The fixture's suite
# records its TMPDIR and passes or fails; the gradlew stub refuses to run unless that record is
# there, then leaves a release zip in out/. In unit-failed the stub fails the JVM unit test task
# (after it left the zip): the release must stop with no module zip.
# build() rewrites upstream's NDK r29 pins (ndkVersion, the libc++ prefab) to r30 before Gradle; the
# gradlew stub refuses to run unless both read 30.0.16248370. The r30 prefab has no iostreams
# (_LIBCPP_HAS_LOCALIZATION 0): build() also edits three upstream sources (String8.h, String16.h:
# <ostream> for <iostream>, String8's operator<< through string_view; maps.cpp: <cstdlib>), and the
# stub checks those lines too. In ndk-missing, libcxx-missing and src-missing a line build() rewrites
# is not there (upstream changed it): the build stops before Gradle, no zip.
for kind in suite-ok suite-failed unit-failed ndk-missing libcxx-missing src-missing; do
  w="$TMP/$kind"
  cpp="$w/app/src/main/cpp"
  mkdir -p "$w/.forgejo" "$w/tests" "$w/app" "$w/gradle" "$cpp/external/AOSP/include/utils" "$cpp/maps"
  cp "$ROOT/.forgejo/module-ci.sh" "$ROOT/.forgejo/module-ci.conf" "$w/.forgejo/"
  ndk_line='    ndkVersion = "29.0.14206865"'
  libcxx_line='libcxx = "29.0.14206865"'
  [ "$kind" = ndk-missing ] && ndk_line='    ndkVersion = "29.0.99999999"'
  [ "$kind" = libcxx-missing ] && libcxx_line='libcxx = "29.0.99999999"'
  printf 'android {\n    compileSdk = 37\n%s\n}\n' "$ndk_line" > "$w/app/build.gradle.kts"
  printf '[versions]\nannotation = "1.11.0"\n%s\n' "$libcxx_line" > "$w/gradle/libs.versions.toml"
  os_line='    os << str.c_str();'
  [ "$kind" = src-missing ] && os_line='    os << str.string();'
  printf '#include <iostream>\n#include <string>\nstatic inline std::ostream& operator<<(std::ostream& os, const String8& str) {\n%s\n    return os;\n}\n' \
    "$os_line" > "$cpp/external/AOSP/include/utils/String8.h"
  printf '#include <iostream>\n#include <string>\n' > "$cpp/external/AOSP/include/utils/String16.h"
  printf '#include "maps.hpp"\n#include <cctype>\n#include <cstdio>\n#include <inttypes.h>\n' > "$cpp/maps/maps.cpp"
  printf '\nUPSTREAM_URL=""\n' >> "$w/.forgejo/module-ci.conf"
  rc_suite=0
  [ "$kind" = suite-failed ] && rc_suite=1
  printf '#!/bin/sh\nprintf "%%s\\n" "$TMPDIR" > "$HOME/suite-tmpdir"\necho "stub suite rc=%s" >&2\nexit %s\n' \
    "$rc_suite" "$rc_suite" > "$w/tests/run.sh"
  [ "$kind" = unit-failed ] && : > "$w/unit-fails"
  cat > "$w/gradlew" <<'EOF'
#!/bin/sh
echo "$*" > "$HOME/gradle-ran"
read -r t < "$HOME/suite-tmpdir" || exit 3
case "$t" in "$HOME"/*) ;; *) exit 4 ;; esac
grep -qx '    ndkVersion = "30.0.16248370"' app/build.gradle.kts || { echo "stub: ndkVersion not r30" >&2; exit 6; }
grep -qx 'libcxx = "30.0.16248370"' gradle/libs.versions.toml || { echo "stub: libcxx not r30" >&2; exit 7; }
u=app/src/main/cpp/external/AOSP/include/utils
{ grep -qx '#include <ostream>' $u/String8.h && ! grep -q iostream $u/String8.h &&
  grep -qx '    os << std::string_view(str.c_str());' $u/String8.h &&
  grep -qx '#include <ostream>' $u/String16.h && ! grep -q iostream $u/String16.h &&
  [ "$(sed -n 3,4p app/src/main/cpp/maps/maps.cpp | tr '\n' ' ')" = '#include <cstdio> #include <cstdlib> ' ]; } ||
  { echo "stub: sources not edited for the r30 libc++" >&2; exit 8; }
mkdir -p out && echo zip > out/stub-Release.zip
case " $* " in *" :app:testDebugUnitTest "*) [ ! -e unit-fails ] || { echo "stub unit tests failed" >&2; exit 5; } ;; esac
EOF
  (cd "$w" && git init -q && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -qm t) > /dev/null 2>&1 ||
    fail "$kind: fixture repo"
  : > "$w/setpriv.log"; echo "$w/setpriv.log" > "$TMP/bin/current"
  rc=0
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="${proc:-$TMP/proc-none}" SERVER_URL=https://forge.invalid \
    REPOSITORY=owner/repo BASE_SHA="$(git rev-parse HEAD)" bash .forgejo/module-ci.sh build "$w") > "$w/out.log" 2>&1 || rc=$?
  grep -q "stub suite rc=$rc_suite" "$w/out.log" || fail "$kind: tests/run.sh did not run ($(tail -n 2 "$w/out.log" | tr '\n' ' '))"
  case "$(cat "$w/.ci-home/suite-tmpdir" 2>/dev/null)" in
    "$w/.ci-home"/*) ;;
    *) fail "$kind: suite TMPDIR not under the build user's HOME: '$(cat "$w/.ci-home/suite-tmpdir" 2>/dev/null)'" ;;
  esac
  if [ "$kind" = suite-ok ]; then
    [ "$rc" -eq 0 ] && [ -f "$w/.ci-out/module.zip" ] || fail "passing suite: build rc=$rc, $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
    [ -f "$w/.ci-home/gradle-ran" ] || fail "passing suite: Gradle did not run"
  elif [ "$kind" = unit-failed ]; then
    [ "$rc" -ne 0 ] || fail "failing unit tests: build exit 0 (Gradle ran: $(cat "$w/.ci-home/gradle-ran" 2>/dev/null))"
    [ ! -e "$w/.ci-out/module.zip" ] || fail "failing unit tests: a module zip was left"
  elif [ "$kind" = suite-failed ]; then
    [ "$rc" -ne 0 ] || fail "failing suite: build exit 0"
    [ ! -e "$w/.ci-home/gradle-ran" ] || fail "failing suite: Gradle ran after the suite failed"
    [ ! -e "$w/.ci-out/module.zip" ] || fail "failing suite: a module zip was left"
  else
    [ "$rc" -ne 0 ] || fail "$kind: build exit 0"
    grep -q 'NDK r30 rewrite: expected line not found' "$w/out.log" || fail "$kind: no rewrite message ($(tail -n 2 "$w/out.log" | tr '\n' ' '))"
    [ ! -e "$w/.ci-home/gradle-ran" ] || fail "$kind: Gradle ran without the r30 rewrite"
    [ ! -e "$w/.ci-out/module.zip" ] || fail "$kind: a module zip was left"
  fi
  grep -q 'kill-requested .*--reuid=1000 .*kill -9 -- -1' "$w/setpriv.log" || fail "$kind build: build user's processes not killed"
done

# After the build user's processes are killed, root reads .ci-out/upstream-desc and writes
# .ci-out/desc. .ci-out and every name in it belonged to the build user: a link or a non-regular
# file left there must stop the step before root reads or writes through it.
# shape <case> <ok | text the step must log> <build() body> [<NAME=value for the step> ...]
# early=1: the step must stop before anything ran as the build user
V=$TMP/outside
mkdir -p "$V"
early=
shape() {
  w="$TMP/shape-$1"
  name=$1 want=$2 body=$3
  shift 3
  mkdir -p "$w/.forgejo"
  cp "$ROOT/.forgejo/module-ci.sh" "$w/.forgejo/"
  printf 'build() {\n%s\n}\n' "$body" > "$w/.forgejo/module-ci.conf"
  (cd "$w" && git init -q && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -qm t) > /dev/null 2>&1 ||
    fail "$name: fixture repo"
  : > "$w/setpriv.log"; echo "$w/setpriv.log" > "$TMP/bin/current"
  rc=0
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="${proc:-$TMP/proc-none}" SERVER_URL=https://forge.invalid \
    REPOSITORY=owner/repo BASE_SHA="$(git rev-parse HEAD)" "$@" bash .forgejo/module-ci.sh build "$w") > "$w/out.log" 2>&1 || rc=$?
  if [ -n "$early" ]; then
    [ ! -s "$w/setpriv.log" ] && [ ! -e "$w/.ci-out/module.zip" ] || fail "$name: the build user's code ran"
  else
    grep -q 'kill-requested .*--reuid=1000 .*kill -9 -- -1' "$w/setpriv.log" || fail "$name: build user's processes not killed"
  fi
  if [ "$want" = ok ]; then
    [ "$rc" -eq 0 ] || fail "$name: rc=$rc, $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
  else
    [ "$rc" -ne 0 ] && grep -qF -- "$want" "$w/out.log" || fail "$name: rc=$rc, expected '$want': $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
  fi
}
printf 'outside-marker\n' > "$V/marker"
echo zip > "$V/zip"
zip='echo zip > "$OUT/module.zip"'

shape updesc-regular ok "$zip; printf 'up/stream@main 0123\\nsecond\\n' > \"\$OUT/upstream-desc\""
[ "$(cat "$TMP/shape-updesc-regular/.ci-out/desc")" = 'up/stream@main 0123' ] ||
  fail "updesc-regular: desc is '$(cat "$TMP/shape-updesc-regular/.ci-out/desc")'"
shape desc-symlink '.ci-out/desc is not a regular file' "$zip; ln -s '$V/victim' \"\$OUT/desc\""
[ ! -e "$V/victim" ] || fail "desc-symlink: root wrote through the link"
shape updesc-symlink '.ci-out/upstream-desc is not a regular file' "$zip; ln -s '$V/marker' \"\$OUT/upstream-desc\""
! grep -q outside-marker "$TMP/shape-updesc-symlink/.ci-out/desc" 2>/dev/null || fail "updesc-symlink: linked file read into desc"
shape zip-symlink '.ci-out/module.zip is not a regular file' "ln -s '$V/zip' \"\$OUT/module.zip\""
shape out-symlink '.ci-out is not a directory' "mkdir '$V/out' && echo zip > '$V/out/module.zip' && rm -rf \"\$OUT\" && ln -s '$V/out' \"\$OUT\""
[ ! -e "$V/out/desc" ] || fail "out-symlink: root wrote desc through the linked .ci-out"
shape updesc-dir '.ci-out/upstream-desc is not a regular file' "$zip; mkdir \"\$OUT/upstream-desc\""
# these three failed before the checks as well; only the logged reason tells them apart
shape desc-dir '.ci-out/desc is not a regular file' "$zip; mkdir \"\$OUT/desc\""
shape zip-dir '.ci-out/module.zip is not a regular file' "mkdir \"\$OUT/module.zip\""
shape out-file '.ci-out is not a directory' "rm -rf \"\$OUT\" && echo x > \"\$OUT\""
# a hard link is a second name of a file elsewhere: root would overwrite or publish that file
printf 'keep\n' > "$V/keep"
shape desc-hardlink '.ci-out/desc is not a regular file' "$zip; ln '$V/keep' \"\$OUT/desc\""
[ "$(cat "$V/keep")" = keep ] || fail "desc-hardlink: root wrote through the hard link"
shape updesc-hardlink '.ci-out/upstream-desc is not a regular file' "$zip; ln '$V/marker' \"\$OUT/upstream-desc\""
! grep -q outside-marker "$TMP/shape-updesc-hardlink/.ci-out/desc" 2>/dev/null || fail "updesc-hardlink: linked file read into desc"
shape zip-hardlink '.ci-out/module.zip is not a regular file' "ln '$V/zip' \"\$OUT/module.zip\""

# The kill is asynchronous: .ci-out is used only once no process of the build uid (1000) is left but
# zombies. A fake proc root (CI_PROC_ROOT) stands in for /proc; the stub setpriv kills nothing.
# fakeproc <dir> <pid> <state letter> <real uid> [<tid> <state letter>]: a process (its leader is also
# task <pid>) and optionally a second thread
fakestatus() {
  printf 'Name:\tfake\nState:\t%s (fake)\nTgid:\t%s\nUid:\t%s\t%s\t%s\t%s\n' "$2" "$3" "$4" "$4" "$4" "$4" > "$1"
}
fakeproc() {
  mkdir -p "$1/$2/task/$2"
  fakestatus "$1/$2/status" "$3" "$2" "$4"
  fakestatus "$1/$2/task/$2/status" "$3" "$2" "$4"
  if [ $# -ge 6 ]; then
    mkdir -p "$1/$2/task/$5"
    fakestatus "$1/$2/task/$5/status" "$6" "$2" "$4"
  fi
}
updesc="$zip; printf 'up 0123\\n' > \"\$OUT/upstream-desc\""
proc=$TMP/proc-zombie
fakeproc "$proc" 4242 Z 1000 4250 Z
fakeproc "$proc" 4243 S 0
shape proc-zombie-only ok "$updesc"
[ "$(cat "$TMP/shape-proc-zombie-only/.ci-out/desc")" = 'up 0123' ] || fail "proc-zombie-only: desc not written"
proc=$TMP/proc-exits
fakeproc "$proc" 4244 D 1000
# the process exits 1 s after the kill, however long the build before it took
echo "sleep 1; rm -rf '$proc/4244'" > "$TMP/bin/after-kill"
shape proc-exits-during-wait ok "$updesc"
rm "$TMP/bin/after-kill"
[ ! -e "$proc/4244" ] || fail "proc-exits-during-wait: step went on while the build-uid process was alive"
proc=$TMP/proc-live
fakeproc "$proc" 4245 R 1000
shape proc-live 'build user processes did not exit' "$updesc"
[ ! -e "$TMP/shape-proc-live/.ci-out/desc" ] || fail "proc-live: desc written while a build-uid process was alive"
# an exited thread group leader shows Z while another of its threads still runs (a JVM's threads)
proc=$TMP/proc-thread
fakeproc "$proc" 4246 Z 1000 4247 S
shape proc-live-thread 'build user processes did not exit' "$updesc"
[ ! -e "$TMP/shape-proc-live-thread/.ci-out/desc" ] || fail "proc-live-thread: desc written while a build-uid thread was alive"
unset proc

# The runner gives the next step, which has the release token, what its command files hold: while the
# build user's code runs they are closed to him, and a changed one stops the step. cmd_files: the
# files as forgejo-runner 13.3.0 makes them (act/runner/step.go: mode 0666 in one folder, GITHUB_*
# and FORGEJO_* name the same); with_files <shape arguments>: a step that gets them and a job token
ACT=$TMP/act
cmd_files() {
  rm -rf "$ACT"
  mkdir "$ACT" && chmod 755 "$ACT"
  for f in envs.txt pathcmd.txt outputcmd.txt statecmd.txt SUMMARY.md; do : > "$ACT/$f"; chmod 666 "$ACT/$f"; done
}
with_files() {
  shape "$@" GITHUB_ACTIONS=true FORGEJO_ACTIONS=true GITHUB_TOKEN=zz-fixture FORGEJO_TOKEN=zz-fixture \
    GITHUB_ENV="$ACT/envs.txt" FORGEJO_ENV="$ACT/envs.txt" GITHUB_PATH="$ACT/pathcmd.txt" FORGEJO_PATH="$ACT/pathcmd.txt" \
    GITHUB_OUTPUT="$ACT/outputcmd.txt" FORGEJO_OUTPUT="$ACT/outputcmd.txt" GITHUB_STATE="$ACT/statecmd.txt" \
    FORGEJO_STATE="$ACT/statecmd.txt" GITHUB_STEP_SUMMARY="$ACT/SUMMARY.md" FORGEJO_STEP_SUMMARY="$ACT/SUMMARY.md"
}
cmd_files
with_files cmd-files ok "$zip; stat -c %a '$ACT'/* > \"\$OUT/modes\""
[ "$(tr '\n' ' ' < "$TMP/shape-cmd-files/.ci-out/modes")" = '600 600 600 600 600 ' ] ||
  fail "cmd-files: open to the build user: $(tr '\n' ' ' < "$TMP/shape-cmd-files/.ci-out/modes")"
grep -q '^PATH=' "$TMP/shape-cmd-files/setpriv.log.env" && ! grep -q -e zz-fixture -e TOKEN "$TMP/shape-cmd-files/setpriv.log.env" ||
  fail "cmd-files: a job token in the environment of the kill, which the build user can read"
for f in envs.txt pathcmd.txt outputcmd.txt statecmd.txt SUMMARY.md; do
  cmd_files
  with_files "cmd-line-$f" 'command files were changed during the build' "$zip; echo BASH_ENV=/evil >> '$ACT/$f'"
done
cmd_files
with_files cmd-swap 'command files were changed during the build' "$zip; cp -p '$ACT/envs.txt' '$ACT/n'; mv '$ACT/n' '$ACT/envs.txt'"
# a folder others can write to, a link, and a runner that names no files
early=1
cmd_files
chmod 777 "$ACT"
with_files cmd-dir 'others can write in the folder' "$zip"
cmd_files
mv "$ACT/envs.txt" "$ACT/real" && ln -s real "$ACT/envs.txt"
with_files cmd-link 'is not a regular file of this user' "$zip"
shape cmd-none-github 'the runner names no GITHUB_ENV' "$zip" GITHUB_ACTIONS=true GITHUB_ENV= GITHUB_PATH=
shape cmd-none-forgejo 'the runner names no GITHUB_ENV' "$zip" FORGEJO_ACTIONS=true GITHUB_ENV= GITHUB_PATH=
early=
# a kill that failed, or that the build user's code ended first (137): his processes may still run
for f in 1 126 137; do
  echo "$f" > "$TMP/bin/kill.rc"
  shape "kill-rc-$f" "cannot end the processes of the build user (exit $f)" "$zip"
done
rm "$TMP/bin/kill.rc"

# Upstream (UPSTREAM_URL, here a local repo) is never merged by the build: commits upstream has that
# the dispatched commit lacks stop the build before build() runs, with no merge and no zip; an upstream
# tip already in the dispatched commit builds that commit as it is.
for kind in upstream-ahead upstream-merged; do
  up="$TMP/$kind-up"
  w="$TMP/$kind"
  git init -q "$up" && echo base > "$up/file" && git -C "$up" add file &&
    git -C "$up" -c user.name=t -c user.email=t@example.invalid commit -qm base > /dev/null 2>&1 || fail "$kind: upstream fixture"
  git clone -q "$up" "$w" > /dev/null 2>&1 || fail "$kind: fork fixture"
  mkdir -p "$w/.forgejo"
  cp "$ROOT/.forgejo/module-ci.sh" "$w/.forgejo/"
  printf 'UPSTREAM_URL=%s\nUPSTREAM_BRANCH=%s\nbuild() { : > "$HOME/build-ran"; echo zip > "$OUT/module.zip"; }\n' \
    "$up" "$(git -C "$up" symbolic-ref --short HEAD)" > "$w/.forgejo/module-ci.conf"
  (cd "$w" && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -qm fork) > /dev/null 2>&1 ||
    fail "$kind: fork commit"
  if [ "$kind" = upstream-ahead ]; then
    echo new > "$up/file2" && git -C "$up" add file2 &&
      git -C "$up" -c user.name=t -c user.email=t@example.invalid commit -qm unreviewed > /dev/null 2>&1 || fail "$kind: upstream commit"
  fi
  base=$(git -C "$w" rev-parse HEAD)
  : > "$w/setpriv.log"; echo "$w/setpriv.log" > "$TMP/bin/current"
  rc=0
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="$TMP/proc-none" SERVER_URL=https://forge.invalid \
    REPOSITORY=owner/repo BASE_SHA="$base" bash .forgejo/module-ci.sh build "$w") > "$w/out.log" 2>&1 || rc=$?
  if [ "$kind" = upstream-ahead ]; then
    [ "$rc" -ne 0 ] && grep -q 'has commits not on main' "$w/out.log" ||
      fail "$kind: build did not refuse unmerged upstream commits: rc=$rc, $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
    [ "$(git -C "$w" rev-parse HEAD)" = "$base" ] || fail "$kind: upstream was merged into the build tree"
    [ ! -e "$w/.ci-home/build-ran" ] || fail "$kind: build() ran"
    [ ! -e "$w/.ci-out/module.zip" ] || fail "$kind: a module zip was left"
  else
    [ "$rc" -eq 0 ] && [ -f "$w/.ci-out/module.zip" ] || fail "$kind: rc=$rc, $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
    [ "$(head -n 1 "$w/.ci-out/src")" = "$base" ] || fail "$kind: built sha is not the dispatched commit"
  fi
done

echo "PASS: build step kills the build user's processes after a passing and a failing build; build() runs the suite before Gradle, builds with NDK r30 (ndkVersion, libc++ prefab, the three source edits it needs) and stops when a line it rewrites is missing, and a failing JVM unit test stops it; links and non-regular files in .ci-out stop it; .ci-out is used only after every build-uid process but zombies is gone; the runner's command files are closed to the build user and a changed one or a failed kill stops it; upstream commits not on main stop the build"
