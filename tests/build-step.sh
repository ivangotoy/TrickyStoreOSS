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
case " $* " in *" kill "*)
  echo "kill-requested $*" >> "$SETPRIV_LOG"
  # AFTER_KILL: a command run in the background once the kill is requested (a process that exits later)
  [ -z "${AFTER_KILL:-}" ] || sh -c "$AFTER_KILL" > /dev/null 2>&1 &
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
  : > "$w/setpriv.log"
  rc=0
  # the caller's environment also holds a signing-secret name, an unrelated name and a name that
  # is not a shell identifier: the build user (code of the built tree) gets none of them
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="${proc:-$TMP/proc-none}" SETPRIV_LOG="$w/setpriv.log" SERVER_URL=https://forge.invalid \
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
  : > "$w/setpriv.log"
  rc=0
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="${proc:-$TMP/proc-none}" SETPRIV_LOG="$w/setpriv.log" SERVER_URL=https://forge.invalid \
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
# shape <case> <ok | text the step must log> <build() body>
V=$TMP/outside
mkdir -p "$V"
shape() {
  w="$TMP/shape-$1"
  mkdir -p "$w/.forgejo"
  cp "$ROOT/.forgejo/module-ci.sh" "$w/.forgejo/"
  printf 'build() {\n%s\n}\n' "$3" > "$w/.forgejo/module-ci.conf"
  (cd "$w" && git init -q && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -qm t) > /dev/null 2>&1 ||
    fail "$1: fixture repo"
  : > "$w/setpriv.log"
  rc=0
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="${proc:-$TMP/proc-none}" SETPRIV_LOG="$w/setpriv.log" SERVER_URL=https://forge.invalid \
    REPOSITORY=owner/repo BASE_SHA="$(git rev-parse HEAD)" bash .forgejo/module-ci.sh build "$w") > "$w/out.log" 2>&1 || rc=$?
  grep -q 'kill-requested .*--reuid=1000 .*kill -9 -- -1' "$w/setpriv.log" || fail "$1: build user's processes not killed"
  if [ "$2" = ok ]; then
    [ "$rc" -eq 0 ] || fail "$1: rc=$rc, $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
  else
    [ "$rc" -ne 0 ] && grep -qF -- "$2" "$w/out.log" || fail "$1: rc=$rc, expected '$2': $(tail -n 2 "$w/out.log" | tr '\n' ' ')"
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
AFTER_KILL="sleep 1; rm -rf '$proc/4244'"
export AFTER_KILL
shape proc-exits-during-wait ok "$updesc"
unset AFTER_KILL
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
  : > "$w/setpriv.log"
  rc=0
  (cd "$w" && env PATH="$TMP/bin:$PATH" CI_PROC_ROOT="$TMP/proc-none" SETPRIV_LOG="$w/setpriv.log" SERVER_URL=https://forge.invalid \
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

echo "PASS: build step kills the build user's processes after a passing and a failing build; build() runs the suite before Gradle, builds with NDK r30 (ndkVersion, libc++ prefab, the three source edits it needs) and stops when a line it rewrites is missing, and a failing JVM unit test stops it; links and non-regular files in .ci-out stop it; .ci-out is used only after every build-uid process but zombies is gone; upstream commits not on main stop the build"
