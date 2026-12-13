#!/bin/sh
# .forgejo/workflows/tests.yml: starts on a push to main only (no pull_request or other event, so
# no code from outside main runs on the runner), uses no secret, and skips a push that changes
# only .forgejo/update.json (the release's own feed commit).
set -u

ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
if ! command -v python3 >/dev/null 2>&1 || ! python3 -I -c 'import yaml' 2>/dev/null; then
  echo 'SKIP: push workflow trigger (python3 with PyYAML not installed)'
  exit 0
fi

python3 -I - "$ROOT/.forgejo/workflows/tests.yml" <<'PY'
import sys, yaml
text = open(sys.argv[1]).read()
wf = yaml.safe_load(text)
on = wf.get("on", wf.get(True))
if not isinstance(on, dict) or set(on) != {"push"}:
    sys.exit(f"FAIL: push workflow: events must be push only, got {on!r}")
push = on["push"] or {}
if push.get("branches") != ["main"] or any(k in push for k in ("branches-ignore", "tags", "tags-ignore")):
    sys.exit(f"FAIL: push workflow: must start for branch main only, got {push!r}")
if "paths" in push or ".forgejo/update.json" not in (push.get("paths-ignore") or []):
    sys.exit("FAIL: push workflow: a push of only .forgejo/update.json must not start it")
if "secrets." in text or "pull_request" in text:
    sys.exit("FAIL: push workflow: mentions secrets or pull_request")
print("PASS: push workflow: push to main only, no secrets, not started by the update.json commit")
PY
