"""Every detection rule against its own test events, twice:

1. pySigma's reference matcher: is the Sigma rule right?
2. the whole compiled Wazuh ruleset, simulated: for a true positive the alert Wazuh would
   raise must be this rule or one of its more specific children; for a true negative it
   must be neither. This catches converter bugs AND rules that shadow each other.
"""

import pytest

from sigismund.loader import load_rules
from sigismund.validate import sigma_matches
from sigismund.wazuh import WazuhSim, build, descendants

RULES = load_rules()
COMPILED = build(RULES)
DETECTIONS = [lr for lr in RULES if not lr.is_correlation]
CASES = [
    pytest.param(lr, case, id=f"{lr.stem}::{'TP' if case.expect_match else 'TN'}::{case.description}")
    for lr in DETECTIONS
    for case in lr.tests
]


def acceptable_ids(lr) -> set[int]:
    return {i for r in [lr] + descendants(lr, RULES) for i in r.wazuh_ids}


@pytest.mark.parametrize("lr,case", CASES)
def test_sigma_rule(lr, case):
    assert sigma_matches(lr, case.event) == case.expect_match, (
        f"Sigma rule {'missed' if case.expect_match else 'fired on'}: {case.description}"
    )


@pytest.mark.parametrize("lr,case", CASES)
def test_wazuh_alert(lr, case):
    alert = WazuhSim(COMPILED).process(case.event, lr.logsource_key, 0.0)
    got = alert.id if alert else None
    ok = acceptable_ids(lr)
    if case.expect_match:
        assert got in ok, f"Wazuh would raise {got}, expected one of {sorted(ok)}: {case.description}"
    else:
        assert got not in ok, f"Wazuh would raise {got} on a true negative: {case.description}"


def test_every_rule_has_tests():
    missing = [lr.path.name for lr in RULES if not (lr.tests or lr.sequences)]
    assert not missing, f"rules without tests: {missing}"
