"""Rule linting: pySigma's own validators plus this repo's house rules."""

from __future__ import annotations

import itertools
import re
from datetime import datetime, timezone

from sigma.matching import Event, EventLogSource, SigmaRuleMatcher
from sigma.matching.compiler import MatchCompiler
from sigma.validation import SigmaValidator
from sigma.validators.core import validators as CORE_VALIDATORS

from sigismund import WAZUH_RULE_ID_RANGE
from sigismund.loader import LoadedRule, collection
from sigismund.wazuh import ConversionError, _by_stem, ancestors, attack_ids, build

# Validators that fight this repo's conventions rather than catch mistakes.
DISABLED = {
    "sigmahq_filename",
    "sigmahq_filename_prefix",
    # SigmaHQ style wants unquoted numbers and leaves type coercion to backends. auditd
    # values (syscall, uid, success...) are always strings, and pySigma's matcher, which the
    # tests rely on, compares types strictly: 35 != "35". Numbers that come from string
    # fields are quoted on purpose.
    "number_as_string",
}

_COMPILER = MatchCompiler()


def sigma_matches(lr: LoadedRule, event: dict) -> bool:
    ev = Event(datetime.now(timezone.utc), EventLogSource(*lr.logsource_key), event)
    return SigmaRuleMatcher(lr.rule, _COMPILER).matches(ev) is not None


def pysigma_issues(rules: list[LoadedRule]) -> list[str]:
    classes = [cls for name, cls in CORE_VALIDATORS.items() if name not in DISABLED]
    validator = SigmaValidator(classes)
    by_id = {lr.rule.id: lr for lr in rules}
    out = []
    for issue in validator.validate_rules(collection(rules)):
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
        if not r.falsepositives:
            out.append(f"{name}: list falsepositives (write 'Unknown' if none are known)")
        if not re.fullmatch(r"[a-z0-9_]+", lr.stem):
            out.append(f"{name}: filename must be lowercase snake_case")
        if not lr.is_correlation and r.name != lr.stem:
            out.append(f"{name}: set `name: {lr.stem}` so correlations can reference it")
        # tests
        if lr.tests_path is None:
            out.append(f"{name}: no tests/events/{lr.stem}.yml")
        elif lr.is_correlation:
            if not any(s.expect_match for s in lr.sequences):
                out.append(f"{name}: needs a sequence with expect_match: true")
            if not any(not s.expect_match for s in lr.sequences):
                out.append(f"{name}: needs a sequence with expect_match: false")
        else:
            if not any(t.expect_match for t in lr.tests):
                out.append(f"{name}: tests need at least one true_positive")
            if not any(not t.expect_match for t in lr.tests):
                out.append(f"{name}: tests need at least one true_negative")
        # wazuh ids
        if not lr.wazuh_ids:
            out.append(f"{name}: missing wazuh.id")
        for i in lr.wazuh_ids:
            if i not in WAZUH_RULE_ID_RANGE:
                out.append(f"{name}: wazuh id {i} outside {WAZUH_RULE_ID_RANGE.start}-{WAZUH_RULE_ID_RANGE.stop - 1}")
            if i in seen_ids:
                out.append(f"{name}: wazuh id {i} already used by {seen_ids[i]}")
            seen_ids[i] = name
    return out


def hierarchy_issues(rules: list[LoadedRule]) -> list[str]:
    """A child's true positives must also match its parent (it refines the parent), and no
    test event may match two rules unless one is an ancestor of the other: Wazuh would
    raise only one of the two alerts."""
    out: list[str] = []
    by_stem = _by_stem(rules)
    detections = [lr for lr in rules if not lr.is_correlation]
    try:
        anc = {lr.stem: {a.stem for a in ancestors(lr, by_stem)} for lr in detections}
    except ConversionError as e:
        return [f"hierarchy: {e}"]

    for lr in detections:
        for a in ancestors(lr, by_stem)[:1]:
            for case in lr.tests:
                if case.expect_match and not sigma_matches(a, case.event):
                    out.append(
                        f"{lr.path.name}: true positive '{case.description}' does not match "
                        f"wazuh.parent {a.stem}, so Wazuh would never reach this rule"
                    )

    for owner in detections:
        for case in owner.tests:
            hits = [lr for lr in detections
                    if lr.logsource_key == owner.logsource_key and sigma_matches(lr, case.event)]
            for x, y in itertools.combinations(hits, 2):
                if x.stem not in anc[y.stem] and y.stem not in anc[x.stem]:
                    out.append(
                        f"overlap: {x.path.name} and {y.path.name} both match "
                        f"'{case.description}' ({owner.stem}); Wazuh raises one alert per event. "
                        f"Make one the other's wazuh.parent or exclude the case with a filter"
                    )
    return sorted(set(out))


def conversion_issues(rules: list[LoadedRule]) -> list[str]:
    try:
        build(rules)
    except ConversionError as e:
        return [f"wazuh conversion: {e}"]
    return []


def validate(rules: list[LoadedRule]) -> list[str]:
    issues = pysigma_issues(rules) + house_issues(rules)
    issues += conversion_issues(rules)
    if not issues:
        issues += hierarchy_issues(rules)
    return issues
