#!/usr/bin/env bash
# Phase 3: load the compiled rules into a real Wazuh manager and replay every test case.
#   1. export raw-log cases          (python -m sigismund logtest-export)
#   2. start wazuh/wazuh-manager, copy in the rules, `wazuh-analysisd -t`, restart
#   3. replay through the logtest socket (ci/logtest_runner.py, inside the container)
#   4. compare with expectations and the simulator (python -m sigismund logtest-report)
# Needs Docker. Used by .github/workflows/detections.yml (job: wazuh-logtest).
# Author: @alex_mh (TrifoldPathSec)
set -Eeuo pipefail

IMAGE="${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.9}"   # the lab's version
NAME=sigismund-wazuh
OUT=build/logtest
PY="${PYTHON:-python}"
mkdir -p "$OUT"

# GitHub only shows job logs to signed-in users, but annotations are public (also through
# the API), so a failing stage and the report summary are posted as annotations.
annotate() {  # annotate LEVEL TITLE FILE  -> ::LEVEL title=TITLE::<last 60 lines of FILE>
  [ -n "${GITHUB_ACTIONS:-}" ] || return 0
  $PY - "$@" <<'PYEOF'
import sys
level, title, path = sys.argv[1:4]
try:
    text = "".join(open(path, errors="replace").readlines()[-60:])
except OSError:
    text = "(no output captured)"
esc = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
print(f"::{level} title={title}::{esc}")
PYEOF
}

STAGE=setup
LOG="$OUT/stage.log"
on_error() {
  annotate error "wazuh-logtest failed at stage: $STAGE" "$LOG"
  if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
    docker logs --tail 40 "$NAME" > "$OUT/container.log" 2>&1 || true
    annotate warning "wazuh-manager container log (tail)" "$OUT/container.log"
  fi
}
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap on_error ERR
trap cleanup EXIT

stage() { STAGE="$1"; echo "== $1"; : > "$LOG"; }
run() { "$@" 2>&1 | tee -a "$LOG"; return "${PIPESTATUS[0]}"; }

stage "export cases"
run $PY -m sigismund logtest-export "$OUT/cases.json"

stage "start $IMAGE"
run docker run -d --name "$NAME" "$IMAGE"
ready=no
for i in $(seq 1 120); do
  if docker exec "$NAME" test -S /var/ossec/queue/sockets/logtest 2>/dev/null; then ready=yes; break; fi
  sleep 2
done
docker logs --tail 30 "$NAME" >> "$LOG" 2>&1 || true
[ "$ready" = yes ] || { echo "logtest socket never appeared" | tee -a "$LOG"; false; }
run docker exec "$NAME" /var/ossec/bin/wazuh-control info

stage "load rules"
# etc/rules is read in name order: lab_base (100700, 100800) before sigismund, which uses them
for f in ci/wazuh/lab_base_rules.xml ci/wazuh/probe_rules.xml dist/wazuh/sigismund_rules.xml; do
  run docker cp "$f" "$NAME:/var/ossec/etc/rules/$(basename "$f")"
done
run docker exec "$NAME" sh -c 'chown wazuh:wazuh /var/ossec/etc/rules/*.xml && chmod 660 /var/ossec/etc/rules/*.xml'

stage "wazuh-analysisd -t (config and ruleset test)"
run docker exec "$NAME" /var/ossec/bin/wazuh-analysisd -t

stage "restart manager"
run docker exec "$NAME" /var/ossec/bin/wazuh-control restart

stage "replay cases through wazuh-logtest"
run docker cp ci/logtest_runner.py "$NAME:/tmp/logtest_runner.py"
run docker cp "$OUT/cases.json" "$NAME:/tmp/cases.json"
run docker exec "$NAME" /var/ossec/framework/python/bin/python3 /tmp/logtest_runner.py /tmp/cases.json /tmp/results.json
run docker cp "$NAME:/tmp/results.json" "$OUT/results.json"
docker exec "$NAME" sh -c 'grep -iE "error|critical|warn" /var/ossec/logs/ossec.log | tail -40' > "$OUT/ossec-log-errors.txt" || true

stage "compare with expectations and simulator"
set +e
$PY -m sigismund logtest-report "$OUT/cases.json" "$OUT/results.json" > "$LOG" 2>&1
rc=$?
set -e
cat "$LOG"
if [ "$rc" -eq 0 ]; then
  annotate notice "wazuh-logtest report" "$OUT/report.md"
else
  annotate error "wazuh-logtest report: failures" "$OUT/report.md"
  [ -s "$OUT/ossec-log-errors.txt" ] && annotate warning "ossec.log errors" "$OUT/ossec-log-errors.txt"
  trap - ERR
  exit 1
fi
