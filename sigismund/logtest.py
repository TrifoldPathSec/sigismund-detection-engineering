"""Phase 3: check the compiled rules against a real Wazuh manager (wazuh-logtest).

    python -m sigismund logtest-export build/logtest/cases.json
        every test event and correlation sequence, rendered as raw log lines, with what
        the simulator says Wazuh will alert on, plus probe cases for the open questions
    (CI runs ci/logtest_runner.py inside a wazuh/wazuh-manager container -> results.json)
    python -m sigismund logtest-report build/logtest/cases.json build/logtest/results.json
        compares real Wazuh with the expectations AND with the simulator; non-zero exit
        on any difference, and writes the probe answers to build/logtest/report.md

Each case runs in its own logtest session, so correlation state from one case never
leaks into another, and builds up across the events of one sequence.
"""

from __future__ import annotations

import json
from pathlib import Path

from sigismund.loader import LoadedRule, load_rules
from sigismund.raw import as_received, render
from sigismund.wazuh import WazuhSim, build, descendants, referenced

SIGISMUND_IDS = range(101100, 101190)  # 101190-101199: CI-only probe rules
PROBE_IDS = range(101190, 101200)
AUDITD = (None, "linux", "auditd")


def own(alert_id) -> int | None:
    """Normalise a logtest rule id: only sigismund's own rules count as 'the alert'."""
    if alert_id is None:
        return None
    i = int(alert_id)
    return i if i in SIGISMUND_IDS else None


def acceptable(lr: LoadedRule, rules: list[LoadedRule]) -> list[int]:
    return sorted({i for r in [lr] + descendants(lr, rules) for i in r.wazuh_ids})


# ------------------------------------------------------------------ export

def detection_cases(rules, compiled) -> list[dict]:
    out, serial = [], 1000
    for lr in rules:
        if lr.is_correlation:
            continue
        for n, case in enumerate(lr.tests):
            serial += 1
            sim = WazuhSim(compiled).process(as_received(lr.logsource_key, case.event), lr.logsource_key, 0.0)
            out.append({
                "id": f"{lr.stem}#{n}",
                "kind": "detection",
                "rule": lr.stem,
                "description": case.description,
                "expect_match": case.expect_match,
                "acceptable": acceptable(lr, rules),
                "events": [render(lr.logsource_key, case.event, serial)],
                "simulated": [sim.id if sim else None],
            })
    return out


def correlation_cases(rules, compiled) -> list[dict]:
    out, serial = [], 5000
    for lr in rules:
        if not lr.is_correlation:
            continue
        timespan = lr.rule.timespan.seconds
        for n, seq in enumerate(lr.sequences):
            span = max(s.offset for s in seq.steps) - min(s.offset for s in seq.steps)
            sim = WazuhSim(compiled)
            events, simulated = [], []
            for step in seq.steps:
                serial += 1
                ls = step.logsource or referenced(lr, rules)[0].logsource_key
                events.append(render(ls, step.event, serial))
                a = sim.process(as_received(ls, step.event), ls, step.offset)
                simulated.append(a.id if a else None)
            case = {
                "id": f"{lr.stem}#seq{n}",
                "kind": "correlation",
                "rule": lr.stem,
                "description": seq.description,
                "expect_match": seq.expect_match,
                "acceptable": lr.wazuh_ids,
                "events": events,
                "simulated": simulated,
            }
            # logtest stamps events with the time they are processed: a sequence whose
            # outcome depends on the gap between events can't be replayed faithfully
            if span > timespan:
                case["skip"] = f"spans {span:.0f}s > timespan {timespan}s; logtest has no event time"
            out.append(case)
    return out


def _probe(pid, question, events, **extra):
    return {"id": f"probe:{pid}", "kind": "probe", "probe": pid, "question": question,
            "events": events, **extra}


def probe_cases() -> list[dict]:
    """Cases for ci/wazuh/probe_rules.xml (ids 101190-101199, keys sg_probe_*)."""
    a = lambda ev, n, **o: render(AUDITD, ev, n, **o)  # noqa: E731
    return [
        _probe("negate_missing",
               "Does <field negate=\"yes\"> match when the field is absent from the event?",
               [a({"key": "sg_probe_negate", "exe": "/usr/bin/true"}, 9001, with_cwd=False)]),
        _probe("frequency",
               "With frequency=\"3\", on which event does the rule fire?",
               [a({"key": "sg_probe_freq", "exe": "/usr/bin/true"}, 9010 + i) for i in range(5)]),
        _probe("final_alert_memory",
               "Does an event that ends at a child rule count for the parent's if_matched_group?",
               [a({"key": "sg_probe_final", "exe": "/child"}, 9020),
                a({"key": "sg_probe_final", "exe": "/other"}, 9021)]),
        _probe("sibling_order",
               "Two siblings both match: does the first in the file win, or the higher level?",
               [a({"key": "sg_probe_order", "exe": "/usr/bin/true"}, 9030)]),
        _probe("level_zero_first",
               "A level-0 sibling and a level-12 one listed before it both match: which wins?",
               [a({"key": "sg_probe_zero", "exe": "/usr/bin/true"}, 9040)]),
    ]


def export(path: Path) -> int:
    rules = load_rules()
    compiled = build(rules)
    cases = detection_cases(rules, compiled) + correlation_cases(rules, compiled) + probe_cases()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"cases": cases}, indent=1))
    print(f"wrote {len(cases)} cases to {path}")
    return 0


# ------------------------------------------------------------------ report

def _first(ids, wanted):
    return ids.index(wanted) + 1 if wanted in ids else None


PROBE_ANSWERS = {
    "negate_missing": lambda ids: (
        "yes: a negated <field> that is missing from the event MATCHES (same as Sigma's "
        "`not filter`)" if ids[0] == 101190 else
        "no: a negated <field> that is missing from the event does NOT match"),
    "frequency": lambda ids: (
        f"fires on event {_first(ids, 101192)} of 5 with frequency=\"3\""
        if _first(ids, 101192) else "never fired in 5 events with frequency=\"3\""),
    "final_alert_memory": lambda ids: (
        "yes: the event that ended at the child counted toward the parent's group"
        if ids[-1] == 101195 else
        "no: only the final alert's own groups count, so groups must be stamped on children"),
    "sibling_order": lambda ids: (
        "file order: the first matching sibling wins, even at a lower level" if ids[0] == 101196
        else "level: the higher-level sibling wins" if ids[0] == 101197
        else f"unexpected alert {ids[0]}"),
    "level_zero_first": lambda ids: (
        "level 0 first: a level-0 rule is tried before every other sibling, so a built-in "
        "level-0 rule can swallow events meant for ours" if ids[0] == 101198
        else "level order: the level-12 sibling wins; level 0 is not special" if ids[0] == 101199
        else f"unexpected alert {ids[0]}"),
}


def report(cases_path: Path, results_path: Path) -> int:
    cases = {c["id"]: c for c in json.loads(cases_path.read_text())["cases"]}
    results = {r["id"]: r for r in json.loads(results_path.read_text())["results"]}
    failures, skipped, passed, probes = [], [], 0, []

    for cid, c in cases.items():
        r = results.get(cid)
        if r is None:
            failures.append(f"{cid}: no result from logtest")
            continue
        if r.get("error"):
            failures.append(f"{cid}: logtest error: {r['error']}")
            continue
        ids = [int(o["rule_id"]) if o.get("rule_id") else None for o in r["outputs"]]
        if c["kind"] == "probe":
            probes.append((c, PROBE_ANSWERS[c["probe"]](ids), ids, r["outputs"]))
            continue
        if "skip" in c:
            skipped.append(f"{cid}: {c['skip']}")
            continue
        got = [own(i) for i in ids]
        problems = []
        if got != c["simulated"]:
            problems.append(f"Wazuh alerted {got}, simulator said {c['simulated']}")
        if c["kind"] == "detection":
            hit = got[0] in c["acceptable"]
            if hit != c["expect_match"]:
                problems.append(f"expected {'one of ' + str(c['acceptable']) if c['expect_match'] else 'none of ' + str(c['acceptable'])}, got {got[0]}")
        else:
            fired = any(g in c["acceptable"] for g in got)
            if fired != c["expect_match"]:
                problems.append(f"correlation {'did not fire' if c['expect_match'] else 'fired'}; alerts {got}")
        if problems:
            raw = [f"{o.get('rule_id')} (level {o.get('level')}: {o.get('description')})" for o in r["outputs"]]
            decoded = r["outputs"][0].get("decoded") if r["outputs"] else None
            failures.append(f"{cid} ({c['description']}): " + "; ".join(problems)
                            + f"\n      real Wazuh rule per event: {raw}\n      decoded: {decoded}")
        else:
            passed += 1

    lines = ["# wazuh-logtest report", "",
             f"{passed} passed, {len(failures)} failed, {len(skipped)} skipped (time-dependent).", "",
             "## Probe answers", ""]
    for c, answer, ids, outs in probes:
        lines += [f"**{c['question']}**  ", f"{answer} (alerts per event: {ids})", ""]
    if skipped:
        lines += ["## Skipped", ""] + [f"- {s}" for s in skipped] + [""]
    if failures:
        lines += ["## Failures", "", "```"] + failures + ["```"]
    text = "\n".join(lines) + "\n"
    out = results_path.parent / "report.md"
    out.write_text(text)
    print(text)
    return 1 if failures else 0
