"""Load Sigma rules (detection and correlation) and their test files from the repo."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

from sigismund import EVENTS_DIR, RULES_DIR


@dataclass
class TestCase:
    """One event and whether the rule must fire on it."""

    description: str
    event: dict
    expect_match: bool


@dataclass
class SequenceStep:
    offset: float  # seconds from the start of the sequence
    event: dict
    logsource: tuple[str | None, str | None, str | None] | None = None


@dataclass
class TestSequence:
    """An ordered list of events for a correlation rule, and whether it must fire."""

    description: str
    steps: list[SequenceStep]
    expect_match: bool


@dataclass
class LoadedRule:
    path: Path
    rule: SigmaRule | SigmaCorrelationRule
    raw: dict
    tests: list[TestCase] = field(default_factory=list)
    sequences: list[TestSequence] = field(default_factory=list)
    tests_path: Path | None = None

    @property
    def stem(self) -> str:
        return self.path.stem

    @property
    def is_correlation(self) -> bool:
        return isinstance(self.rule, SigmaCorrelationRule)

    @property
    def wazuh(self) -> dict:
        """The rule's `wazuh:` block (Sigma custom attribute, ignored by other backends)."""
        return self.raw.get("wazuh") or {}

    @property
    def wazuh_ids(self) -> list[int]:
        w = self.wazuh
        return [int(i) for i in (w.get("ids") or ([w["id"]] if "id" in w else []))]

    @property
    def logsource_key(self) -> tuple[str | None, str | None, str | None]:
        ls = self.rule.logsource
        return (ls.category, ls.product, ls.service)


def rule_paths(rules_dir: Path = RULES_DIR) -> list[Path]:
    return sorted(p for p in rules_dir.rglob("*.yml") if not p.name.startswith("_"))


def _logsource(d: dict | None):
    if not d:
        return None
    return (d.get("category"), d.get("product"), d.get("service"))


def load_tests(stem: str, events_dir: Path = EVENTS_DIR):
    path = events_dir / f"{stem}.yml"
    if not path.exists():
        return [], [], None
    doc = yaml.safe_load(path.read_text()) or {}
    cases = []
    for key, expect in (("true_positives", True), ("true_negatives", False)):
        for item in doc.get(key) or []:
            cases.append(TestCase(item.get("description", ""), item["event"], expect))
    sequences = []
    for item in doc.get("sequences") or []:
        steps = [
            SequenceStep(float(s.get("offset", 0)), s["event"], _logsource(s.get("logsource")))
            for s in item["events"]
        ]
        sequences.append(TestSequence(item.get("description", ""), steps, bool(item["expect_match"])))
    return cases, sequences, path


def load_rules(rules_dir: Path = RULES_DIR, events_dir: Path = EVENTS_DIR) -> list[LoadedRule]:
    loaded = []
    for path in rule_paths(rules_dir):
        text = path.read_text()
        [rule] = SigmaCollection.from_yaml(text, resolve_references=False).rules
        tests, sequences, tests_path = load_tests(path.stem, events_dir)
        loaded.append(LoadedRule(path, rule, yaml.safe_load(text), tests, sequences, tests_path))
    # correlation rules reference other rules by `name:`; resolve across the whole repo
    collection(loaded).resolve_rule_references()
    return loaded


def collection(rules: list[LoadedRule]) -> SigmaCollection:
    return SigmaCollection([lr.rule for lr in rules])
