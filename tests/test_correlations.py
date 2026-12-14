"""Correlation rules against event sequences, in pySigma's matcher and in the simulated
Wazuh ruleset. A sequence passes when the correlation fires on some event of it (or never
does, for expect_match: false)."""

from datetime import datetime, timedelta, timezone

import pytest
from sigma.matching import Event, EventLogSource, SigmaMatcher

from sigismund.loader import collection, load_rules
from sigismund.wazuh import WazuhSim, build, referenced

RULES = load_rules()
COMPILED = build(RULES)
CORRELATIONS = [lr for lr in RULES if lr.is_correlation]
CASES = [
    pytest.param(lr, seq, id=f"{lr.stem}::{'match' if seq.expect_match else 'no-match'}::{seq.description}")
    for lr in CORRELATIONS
    for seq in lr.sequences
]


def with_dotted_keys(event: dict, prefix: str = "") -> dict:
    """Add flattened `a.b` keys next to nested ones. pySigma's correlation matcher reads
    group-by fields with a plain dict lookup (no nested paths), while its detection matcher
    does resolve them; giving it both keeps the Sigma reference side honest for nested JSON
    sources (see docs/DESIGN.md)."""
    out = dict(event) if not prefix else {}
    for k, v in event.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(with_dotted_keys(v, key + "."))
        elif prefix:
            out[key] = v
    return out


def default_logsource(corr):
    return referenced(corr, RULES)[0].logsource_key


@pytest.mark.parametrize("corr,seq", CASES)
def test_sigma_correlation(corr, seq):
    matcher = SigmaMatcher(collection(RULES))
    t0 = datetime(2026, 12, 13, tzinfo=timezone.utc)
    fired = False
    for step in seq.steps:
        ls = step.logsource or default_logsource(corr)
        ev = Event(t0 + timedelta(seconds=step.offset), EventLogSource(*ls), with_dotted_keys(step.event))
        if any(m.rule is corr.rule for m in matcher.match(ev)):
            fired = True
    assert fired == seq.expect_match, seq.description


@pytest.mark.parametrize("corr,seq", CASES)
def test_wazuh_correlation(corr, seq):
    sim = WazuhSim(COMPILED)
    ids = set(corr.wazuh_ids)
    fired = False
    for step in seq.steps:
        ls = step.logsource or default_logsource(corr)
        alert = sim.process(step.event, ls, step.offset)
        if alert is not None and alert.id in ids:
            fired = True
    assert fired == seq.expect_match, seq.description
