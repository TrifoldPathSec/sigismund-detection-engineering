"""Replay sigismund's test cases through wazuh-logtest. Runs INSIDE the wazuh-manager
container with Wazuh's own Python (standard library only):

    /var/ossec/framework/python/bin/python3 logtest_runner.py cases.json results.json

Talks to analysisd's logtest socket directly: each message is a 4-byte little-endian
length followed by JSON. Every case gets its own session (token), so correlation state
builds up across one case's events and never leaks into the next case.

Author: @alex_mh (TrifoldPathSec)
"""

import json
import socket
import struct
import sys
import time

SOCKET = "/var/ossec/queue/sockets/logtest"


def call(request: dict) -> dict:
    payload = json.dumps(request).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(SOCKET)
        s.sendall(struct.pack("<I", len(payload)) + payload)
        size = struct.unpack("<I", _recv(s, 4))[0]
        return json.loads(_recv(s, size))


def _recv(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("logtest socket closed")
        buf += chunk
    return buf


def process(event: dict, token):
    params = dict(event)
    if token:
        params["token"] = token
    resp = call({
        "version": 1,
        "origin": {"name": "sigismund", "module": "logtest"},
        "command": "log_processing",
        "parameters": params,
    })
    if resp.get("error"):
        raise RuntimeError(f"logtest error {resp.get('error')}: {resp.get('message')}")
    return resp["data"]


def summarize(data: dict) -> dict:
    out = data.get("output") or {}
    rule = out.get("rule") or {}
    decoded = out.get("data") or {}
    return {
        "rule_id": rule.get("id"),
        "level": rule.get("level"),
        "description": rule.get("description"),
        "alert": data.get("alert"),
        "decoder": (out.get("decoder") or {}).get("name"),
        "decoded": decoded.get("audit") or decoded,
        "messages": data.get("messages"),
    }


def wait_ready(timeout: int = 180) -> None:
    """analysisd was just restarted with the new rules: wait until logtest answers."""
    deadline = time.time() + timeout
    while True:
        try:
            call({"version": 1, "origin": {"name": "sigismund", "module": "logtest"},
                  "command": "log_processing",
                  "parameters": {"event": "ping", "log_format": "syslog", "location": "ci"}})
            return
        except Exception as e:
            if time.time() > deadline:
                raise SystemExit(f"logtest not ready after {timeout}s: {e}")
            time.sleep(3)


def main(cases_path: str, results_path: str) -> int:
    wait_ready()
    cases = json.load(open(cases_path))["cases"]
    results = []
    for case in cases:
        token, outputs, error = None, [], None
        try:
            for ev in case["events"]:
                data = process(ev, token)
                token = data.get("token") or token
                outputs.append(summarize(data))
        except Exception as e:  # recorded per case; the report fails on it
            error = f"{type(e).__name__}: {e}"
        if token:
            try:
                call({"version": 1, "origin": {"name": "sigismund", "module": "logtest"},
                      "command": "remove_session", "parameters": {"token": token}})
            except Exception:
                pass
        results.append({"id": case["id"], "outputs": outputs, "error": error})
    json.dump({"results": results}, open(results_path, "w"), indent=1)
    errors = sum(1 for r in results if r["error"])
    print(f"logtest: {len(results)} cases replayed, {errors} errors")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
