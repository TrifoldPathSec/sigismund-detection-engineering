"""Every rule against its own test events, twice:

1. through pySigma's reference matcher (is the Sigma rule right?)
2. through the compiled Wazuh XML, simulated (did the converter keep the meaning?)

Both must agree with the expected verdict for every event.
"""

from datetime import datetime, timezone

import pytest
from sigma.matching import Event, EventLogSource, SigmaRuleMatcher
from sigma.matching.compiler import MatchCompiler

from sigismund.loader import load_rules
from sigismund.wazuh import convert_rule, simulate

RULES = load_rules()
COMPILER = MatchCompiler()
CASES = [
    pytest.param(lr, case, id=f"{lr.stem}::{'TP' if case.expect_match else 'TN'}::{case.description}")
    for lr in RULES
    for case in lr.tests
]


def to_event(lr, data: dict) -> Event:
    ls = lr.rule.logsource
    return Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(ls.category, ls.product, ls.service),
        data=data,
    )


@pytest.mark.parametrize("lr,case", CASES)
def test_sigma_rule(lr, case):
    matched = SigmaRuleMatcher(lr.rule, COMPILER).matches(to_event(lr, case.event)) is not None
    assert matched == case.expect_match, (
        f"Sigma rule {'missed' if case.expect_match else 'fired on'}: {case.description}"
    )


@pytest.mark.parametrize("lr,case", CASES)
def test_wazuh_conversion_agrees(lr, case):
    fired = simulate(convert_rule(lr), lr, case.event)
    assert fired == case.expect_match, (
        f"compiled Wazuh rule {'missed' if case.expect_match else 'fired on'}: {case.description}"
    )


def test_every_rule_has_tests():
    missing = [lr.path.name for lr in RULES if not lr.tests]
    assert not missing, f"rules without test events: {missing}"
