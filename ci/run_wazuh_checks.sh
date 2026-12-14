#!/usr/bin/env bash
# Phase 3: load the compiled rules into a real Wazuh manager and replay every test case.
#   1. export raw-log cases          (python -m sigismund logtest-export)
#   2. start wazuh/wazuh-manager, copy in the rules, `wazuh-analysisd -t`, restart
#   3. replay through the logtest socket (ci/logtest_runner.py, inside the container)
#   4. compare with expectations and the simulator (python -m sigismund logtest-report)
# Needs Docker. Used by .github/workflows/detections.yml (job: wazuh-logtest).
# Author: @alex_mh (TrifoldPathSec)
set -euo pipefail

IMAGE="${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.9}"   # the lab's version
NAME=sigismund-wazuh
OUT=build/logtest
PY="${PYTHON:-python}"
mkdir -p "$OUT"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

$PY -m sigismund logtest-export "$OUT/cases.json"

echo "== starting $IMAGE"
docker run -d --name "$NAME" "$IMAGE" >/dev/null
for i in $(seq 1 90); do
  docker exec "$NAME" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && break
  sleep 2
done
docker exec "$NAME" /var/ossec/bin/wazuh-control info | head -3 || true

echo "== loading rules"
# etc/rules is read in name order: lab_base (100700, 100800) before sigismund, which uses them
for f in ci/wazuh/lab_base_rules.xml ci/wazuh/probe_rules.xml dist/wazuh/sigismund_rules.xml; do
  docker cp "$f" "$NAME:/var/ossec/etc/rules/$(basename "$f")"
done
docker exec "$NAME" sh -c 'chown wazuh:wazuh /var/ossec/etc/rules/*.xml && chmod 660 /var/ossec/etc/rules/*.xml'

echo "== wazuh-analysisd -t (config and ruleset test)"
if ! docker exec "$NAME" /var/ossec/bin/wazuh-analysisd -t; then
  echo "analysisd rejected the ruleset"; exit 1
fi

docker exec "$NAME" /var/ossec/bin/wazuh-control restart >/dev/null

echo "== replaying cases through wazuh-logtest"
docker cp ci/logtest_runner.py "$NAME:/tmp/logtest_runner.py"
docker cp "$OUT/cases.json" "$NAME:/tmp/cases.json"
docker exec "$NAME" /var/ossec/framework/python/bin/python3 /tmp/logtest_runner.py /tmp/cases.json /tmp/results.json
docker cp "$NAME:/tmp/results.json" "$OUT/results.json"
docker exec "$NAME" sh -c 'grep -iE "error|critical|warn" /var/ossec/logs/ossec.log | tail -40' > "$OUT/ossec-log-errors.txt" || true

$PY -m sigismund logtest-report "$OUT/cases.json" "$OUT/results.json"
