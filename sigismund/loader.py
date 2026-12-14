"""Load Sigma rules and their test-event files from the repo."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

from sigismund import EVENTS_DIR, RULES_DIR


@dataclass
class TestCase:
    description: str
    event: dict
    expect_match: bool


@dataclass
class LoadedRule:
    path: Path
    rule: SigmaRule
    raw: dict
    tests: list[TestCase] = field(default_factory=list)
    tests_path: Path | None = None

    @property
    def stem(self) -> str:
        return self.path.stem

    @property
    def wazuh(self) -> dict:
        """The rule's `wazuh:` block (Sigma custom attribute, ignored by other backends)."""
        return self.raw.get("wazuh") or {}


def rule_paths(rules_dir: Path = RULES_DIR) -> list[Path]:
    return sorted(p for p in rules_dir.rglob("*.yml") if not p.name.startswith("_"))


def load_tests(stem: str, events_dir: Path = EVENTS_DIR) -> tuple[list[TestCase], Path | None]:
    path = events_dir / f"{stem}.yml"
    if not path.exists():
        return [], None
    doc = yaml.safe_load(path.read_text()) or {}
    cases = []
    for key, expect in (("true_positives", True), ("true_negatives", False)):
        for item in doc.get(key) or []:
            cases.append(TestCase(item.get("description", ""), item["event"], expect))
    return cases, path


def load_rules(rules_dir: Path = RULES_DIR, events_dir: Path = EVENTS_DIR) -> list[LoadedRule]:
    loaded = []
    for path in rule_paths(rules_dir):
        text = path.read_text()
        rule = SigmaRule.from_yaml(text)
        tests, tests_path = load_tests(path.stem, events_dir)
        loaded.append(LoadedRule(path, rule, yaml.safe_load(text), tests, tests_path))
    return loaded
