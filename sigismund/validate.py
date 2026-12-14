"""Rule linting: pySigma's own validators plus this repo's house rules."""

from __future__ import annotations

import re

from sigma.collection import SigmaCollection
from sigma.validation import SigmaValidator
from sigma.validators.core import validators as CORE_VALIDATORS

from sigismund import WAZUH_RULE_ID_RANGE
from sigismund.loader import LoadedRule
from sigismund.wazuh import ConversionError, attack_ids, convert_rule

# Validators that fight this repo's conventions rather than catch mistakes.
DISABLED = {
    # SigmaHQ-only checks (filename format, reference/author/date house style)
    "sigmahq_filename",
    "sigmahq_filename_prefix",
}


def pysigma_issues(rules: list[LoadedRule]) -> list[str]:
    classes = [cls for name, cls in CORE_VALIDATORS.items() if name not in DISABLED]
    validator = SigmaValidator(classes)
    collection = SigmaCollection([lr.rule for lr in rules])
    by_id = {lr.rule.id: lr for lr in rules}
    out = []
    for issue in validator.validate_rules(collection):
        for r in issue.rules:
            lr = by_id.get(r.id)
            where = lr.path.name if lr else str(r.id)
            out.append(f"{where}: [pysigma:{type(issue).__name__}] {issue.description}")
    return out


def house_issues(rules: list[LoadedRule]) -> list[str]:
    out: list[str] = []
    seen_ids: dict[int, str] = {}
    for lr in rules:
        name = lr.path.name
        r = lr.rule
        if r.id is None:
            out.append(f"{name}: missing id (uuid)")
        if r.status is None:
            out.append(f"{name}: missing status")
        if not r.author or "@alex_mh" not in r.author:
            out.append(f"{name}: author must credit @alex_mh")
        if not attack_ids(lr):
            out.append(f"{name}: needs at least one attack.tNNNN tag")
        if r.falsepositives is None or len(r.falsepositives) == 0:
            out.append(f"{name}: list falsepositives (write 'Unknown' if none are known)")
        if not re.fullmatch(r"[a-z0-9_]+", lr.stem):
            out.append(f"{name}: filename must be lowercase snake_case")
        # tests: every rule ships positive AND negative examples
        if lr.tests_path is None:
            out.append(f"{name}: no tests/events/{lr.stem}.yml")
        else:
            if not any(t.expect_match for t in lr.tests):
                out.append(f"{name}: tests need at least one true_positive")
            if not any(not t.expect_match for t in lr.tests):
                out.append(f"{name}: tests need at least one true_negative")
        # wazuh block + id range + uniqueness
        ids = lr.wazuh.get("ids") or ([lr.wazuh["id"]] if "id" in lr.wazuh else [])
        if not ids:
            out.append(f"{name}: missing wazuh.id")
        for i in ids:
            if int(i) not in WAZUH_RULE_ID_RANGE:
                out.append(f"{name}: wazuh id {i} outside {WAZUH_RULE_ID_RANGE.start}-{WAZUH_RULE_ID_RANGE.stop - 1}")
            if int(i) in seen_ids:
                out.append(f"{name}: wazuh id {i} already used by {seen_ids[int(i)]}")
            seen_ids[int(i)] = name
        try:
            convert_rule(lr)
        except ConversionError as e:
            out.append(f"{name}: does not compile to Wazuh: {e}")
    return out


def validate(rules: list[LoadedRule]) -> list[str]:
    return pysigma_issues(rules) + house_issues(rules)
