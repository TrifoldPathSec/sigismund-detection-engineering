"""Render test events (Sigma field names) as the raw log lines Wazuh receives.

auditd
  The Wazuh agent (<log_format>audit</log_format>) joins all records of one audit event
  into a single line: SYSCALL, CWD, PATH..., PROCTITLE. Wazuh's decoder
  (ruleset/decoders/0040-auditd_decoders.xml) then extracts the audit.* fields. Two of its
  rules shape what is generated here:
    * a PATH record whose mode starts with 04 (a directory) fills audit.directory.name;
      any other PATH record fills audit.file.name. So the mode must be realistic.
    * names are matched as name="(\\S+)", so paths can't contain spaces.
  Fields a test event doesn't set get plausible aarch64 defaults (arch=c00000b7).

JSON sources (netwatch, sharrowkyn)
  The event is the JSON line itself, as those tools write it.
"""

from __future__ import annotations

import json
import posixpath

AUDIT_TS = "1765670400.123"
DEFAULTS = {"syscall": "56", "success": "yes", "uid": "0", "euid": "0", "auid": "1000"}


def _audit_line(ev: dict, serial: int, with_cwd: bool = True) -> str:
    msg = f"msg=audit({AUDIT_TS}:{serial}):"
    v = {**DEFAULTS, **{k: str(val) for k, val in ev.items()}}
    exe = v.get("exe", "/usr/bin/true")
    comm = v.get("comm", posixpath.basename(exe))[:15]
    key = f'key="{v["key"]}"' if "key" in v else "key=(null)"
    exit_code = "3" if v["success"] == "yes" else "-13"

    paths = []
    if "directory" in v:
        paths.append((v["directory"], "040755", "PARENT"))
    if "name" in v:
        paths.append((v["name"], "0100644", "CREATE" if "directory" in v else "NORMAL"))

    rec = [
        f"type=SYSCALL {msg} arch=c00000b7 syscall={v['syscall']} success={v['success']} "
        f"exit={exit_code} a0=ffffff9c a1=ffffd2c4e7a0 a2=241 a3=1b6 items={len(paths)} "
        f"ppid=1873 pid={2000 + serial % 1000} auid={v['auid']} uid={v['uid']} gid=0 "
        f"euid={v['euid']} suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=4 "
        f'comm="{comm}" exe="{exe}" subj=unconfined {key}'
    ]
    if with_cwd:
        rec.append(f'type=CWD {msg} cwd="{v.get("cwd", "/root")}"')
    for i, (name, mode, nametype) in enumerate(paths):
        rec.append(
            f'type=PATH {msg} item={i} name="{name}" inode={4000 + i} dev=fd:00 mode={mode} '
            f"ouid=0 ogid=0 rdev=00:00 nametype={nametype} cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0"
        )
    rec.append(f"type=PROCTITLE {msg} proctitle={comm.encode().hex().upper()}")
    return " ".join(rec)


def as_received(logsource: tuple, event: dict) -> dict:
    """The event as Wazuh will decode it from the rendered line: auditd defaults filled in,
    so the simulator judges exactly what logtest is sent."""
    if (logsource[1], logsource[2]) == ("linux", "auditd"):
        out = {**DEFAULTS, **{k: str(v) for k, v in event.items()}}
        out.setdefault("comm", posixpath.basename(out.get("exe", "/usr/bin/true"))[:15])
        out.setdefault("key", "null")
        return out
    return event


def render(logsource: tuple, event: dict, serial: int = 1, **opts) -> dict:
    """-> {"event": raw line, "log_format": ..., "location": ...} for the logtest API."""
    product, service = logsource[1], logsource[2]
    if (product, service) == ("linux", "auditd"):
        return {
            "event": _audit_line(event, serial, **opts),
            "log_format": "audit",
            "location": "/var/log/audit/audit.log",
        }
    if (product, service) == ("kor-phaeron", "netwatch"):
        return {"event": json.dumps(event), "log_format": "json", "location": "/var/log/netwatch/events.json"}
    if (product, service) == ("sharrowkyn", "email"):
        return {"event": json.dumps(event), "log_format": "json", "location": "/var/log/sharrowkyn/events.json"}
    raise ValueError(f"no raw renderer for logsource {logsource}")
