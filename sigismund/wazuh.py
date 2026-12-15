"""Compile Sigma rules into Wazuh XML rules, and simulate how Wazuh would evaluate them.

There is no maintained pySigma backend for Wazuh, so this is a small purpose-built one.

Detection rules
  pySigma's parsed condition is rewritten as an OR of ANDs (DNF) and each AND-branch
  becomes one Wazuh <rule>:
    * each literal ->  <field name="..." type="pcre2" [negate="yes"]>REGEX</field>
    * values of one field ORed together collapse into a single alternation
    * NOT is pushed down with De Morgan, so `selection and not filter` works
  Sigma strings (full match, case-insensitive, wildcards) render as `(?i:^...$)`; `|re`
  values stay unanchored and case-sensitive, as in Sigma. Every field is type="pcre2" so
  Wazuh's default OS_Regex dialect (where `\\.` means "any character") never applies.

The rule tree
  Wazuh raises ONE alert per event: it walks down the tree of if_sid parents and, at each
  level, takes the first child that matches. Sigma rules are independent, so two rules can
  both match. A rule may name `wazuh.parent: <other rule>`; it then hangs under that rule
  (most specific match wins, like a hand-written Wazuh hierarchy). The validator refuses
  two rules that match the same test event unless one is an ancestor of the other.

Correlation rules (Sigma correlations)
  event_count  -> <rule frequency= timeframe=> + <if_matched_group> + <same_field>
  temporal     -> <rule timeframe=> + <if_sid> (the later rule) + <if_matched_group> (the
                  earlier one), exactly two rules
  Wazuh only remembers the FINAL alert of past events, so a referenced rule's group is
  stamped on it and on all its descendants: an event that ends deeper in the tree still
  counts (measured: Wazuh does not count an event for its parent's group otherwise).

Unsupported on purpose (the build fails instead of emitting a near-miss rule): keyword
detections, null/exists checks, CIDR, field references, Wazuh static fields (srcip, dstport...) in matches, and value-aggregating
correlations.
"""

from __future__ import annotations

import itertools
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.correlations import SigmaCorrelationConditionOperator as Op
from sigma.correlations import SigmaCorrelationType as CType
from sigma.types import SigmaNumber, SigmaRegularExpression, SigmaString

from sigismund.loader import LoadedRule


class ConversionError(Exception):
    pass


# Keys Wazuh's JSON decoder turns into static fields; they can't be matched with <field>.
JSON_STATIC_FIELDS = {
    "srcip", "dstip", "srcport", "dstport", "protocol", "action", "id", "url", "data",
    "extra_data", "status", "system_name", "srcuser", "dstuser",
}

# Per-logsource backend settings, keyed by Sigma (category, product, service).
#   if_sid      the Wazuh rule the custom rules hang off (must already be loaded)
#   intercepts  built-in LEVEL-0 rules under if_sid that would swallow our events: Wazuh
#               tries level-0 children before all others (rules.c stores level 0 as 99),
#               so our rules are also hung off each one. {rule id: (Sigma field, regex)}
#   fields      Sigma field -> Wazuh field; None = same name (JSON decoder)
#   same        group-by fields that map to a dedicated Wazuh element, not <same_field>
LOGSOURCES: dict[tuple, dict] = {
    (None, "linux", "auditd"): {
        # 80700: Wazuh's built-in "auditd messages grouped" rule (ruleset 0365-auditd).
        "if_sid": "80700",
        # 92600 (0850-audit_rules, level 0): any audit.exe containing "python". Measured in
        # CI: without this, a python process editing a shell profile raised nothing.
        "intercepts": {"92600": ("exe", r"python")},
        "fields": {
            "type": "audit.type",
            "key": "audit.key",
            "exe": "audit.exe",
            "comm": "audit.command",
            "name": "audit.file.name",
            "directory": "audit.directory.name",
            "cwd": "audit.cwd",
            "success": "audit.success",
            "syscall": "audit.syscall",
            "uid": "audit.uid",
            "euid": "audit.euid",
            "auid": "audit.auid",
        },
        "same": {},
    },
    (None, "kor-phaeron", "netwatch"): {
        # 100800: kor-phaeron-netwatch base rule (json, integration == netwatch)
        "if_sid": "100800",
        "fields": None,
        "same": {"srcip": "same_srcip"},
    },
    (None, "sharrowkyn", "email"): {
        # 100700: sharrowkyn-phishing-analyzer base rule (json, integration == sharrowkyn)
        "if_sid": "100700",
        "fields": None,
        "same": {},
    },
}

SIGMA_LEVEL_TO_WAZUH = {"informational": 3, "low": 5, "medium": 7, "high": 10, "critical": 12}

# Rules are tagged with current ATT&CK (v20.1, which pySigma validates against). Wazuh
# 4.14's bundled MITRE database predates the T1685 renumbering, and `wazuh-analysisd -t`
# rejects a rule whose <mitre><id> it does not know, so these go out under their old ids.
WAZUH_ATTACK_ALIASES = {
    "T1685": "T1562.001",      # Disable or Modify Tools
    "T1685.004": "T1562.012",  # Disable or Modify Linux Audit System
    "T1685.006": "T1070.002",  # Clear Linux or Mac System Logs
}


# ---------------------------------------------------------------- condition -> DNF

@dataclass(frozen=True)
class Literal:
    field: str  # Sigma field name
    regex: str  # PCRE2 pattern
    negate: bool = False

    def negated(self) -> "Literal":
        return Literal(self.field, self.regex, not self.negate)


Conj = tuple[Literal, ...]
DNF = list[Conj]


def value_to_regex(value) -> str:
    if isinstance(value, SigmaRegularExpression):
        flags = "".join(sorted(f.name[0].lower() for f in value.flags)) if value.flags else ""
        pattern = value.regexp.to_plain() if hasattr(value.regexp, "to_plain") else str(value.regexp)
        return f"(?{flags}:{pattern})" if flags else f"(?:{pattern})"
    if isinstance(value, SigmaString):
        return f"(?i:^{value.to_regex().regexp.to_plain()}$)"
    if isinstance(value, SigmaNumber):
        return f"^{re.escape(str(value.number))}$"
    raise ConversionError(f"unsupported value type {type(value).__name__}")


def merge_alternations(dnf: DNF) -> DNF:
    """OR of single-literal branches on the same field -> one literal with an alternation."""
    singles: dict[str, list[str]] = {}
    rest: DNF = []
    for conj in dnf:
        if len(conj) == 1 and not conj[0].negate:
            singles.setdefault(conj[0].field, []).append(conj[0].regex)
        else:
            rest.append(conj)
    return [(Literal(f, "|".join(rxs)),) for f, rxs in singles.items()] + rest


def to_dnf(node) -> DNF:
    if isinstance(node, ConditionValueExpression):
        raise ConversionError("keyword (field-less) detections are not supported")
    if isinstance(node, ConditionFieldEqualsValueExpression):
        if node.field is None:
            raise ConversionError("keyword (field-less) detections are not supported")
        return [(Literal(node.field, value_to_regex(node.value)),)]
    if isinstance(node, ConditionOR):
        return merge_alternations([c for arg in node.args for c in to_dnf(arg)])
    if isinstance(node, ConditionAND):
        parts = [to_dnf(arg) for arg in node.args]
        return [tuple(lit for conj in combo for lit in conj) for combo in itertools.product(*parts)]
    if isinstance(node, ConditionNOT):
        inner = to_dnf(node.args[0])
        # NOT(c1 or c2 ...) = AND over i of NOT(ci); NOT(l1 and l2) = OR of NOT(lj)
        per_conj = [[(lit.negated(),) for lit in conj] for conj in inner]
        return [tuple(lit for conj in combo for lit in conj) for combo in itertools.product(*per_conj)]
    raise ConversionError(f"unsupported condition node {type(node).__name__}")


def rule_dnf(lr: LoadedRule) -> DNF:
    conditions = lr.rule.detection.parsed_condition
    if len(conditions) != 1:
        raise ConversionError("exactly one condition per rule is supported")
    return [merge_same_field(conj) for conj in to_dnf(conditions[0].parse())]


def merge_same_field(conj: Conj) -> Conj:
    r"""Several literals on one field in an AND-branch -> one PCRE2 pattern of lookaheads,
    anchored at the start of the value:  ^(?=[\s\S]*?(?:A))(?![\s\S]*?(?:B))
    i.e. "A is found somewhere and B is not". The lazy [\s\S]*? lets an unanchored
    pattern search, and can match nothing so a ^-anchored one still sees position 0.
    One <field> per name keeps the rule clear of how Wazuh treats repeated <field> tags."""
    by_field: dict[str, list[Literal]] = {}
    for lit in conj:
        by_field.setdefault(lit.field, []).append(lit)
    out = []
    for f, lits in by_field.items():
        if len(lits) == 1:
            out.append(lits[0])
            continue
        parts = "".join(
            f"(?{'!' if lit.negate else '='}[\\s\\S]*?(?:{lit.regex}))" for lit in lits
        )
        out.append(Literal(f, "^" + parts))
    return tuple(out)


# ---------------------------------------------------------------- metadata helpers

def attack_ids(lr: LoadedRule) -> list[str]:
    return [
        t.name.upper() for t in lr.rule.tags
        if t.namespace == "attack" and re.fullmatch(r"t\d{4}(\.\d{3})?", t.name)
    ]


def wazuh_attack_ids(lr: LoadedRule) -> list[str]:
    return list(dict.fromkeys(WAZUH_ATTACK_ALIASES.get(t, t) for t in attack_ids(lr)))


def attack_tactics(lr: LoadedRule) -> list[str]:
    return [
        t.name.replace("-", "_") for t in lr.rule.tags
        if t.namespace == "attack" and not re.fullmatch(r"(t\d{4}(\.\d{3})?|g\d{4}|s\d{4})", t.name)
    ]


def logsource_config(key: tuple) -> dict:
    if key not in LOGSOURCES:
        raise ConversionError(f"no Wazuh mapping for logsource {key}")
    return LOGSOURCES[key]


def wazuh_field(cfg: dict, sigma_field: str) -> str:
    if cfg["fields"] is None:
        if sigma_field in JSON_STATIC_FIELDS:
            raise ConversionError(f"'{sigma_field}' is a Wazuh static field and can't be matched with <field>")
        return sigma_field
    if sigma_field not in cfg["fields"]:
        raise ConversionError(f"field '{sigma_field}' has no Wazuh mapping for this logsource")
    return cfg["fields"][sigma_field]


def level_of(lr: LoadedRule) -> int:
    return int(lr.wazuh.get("level") or SIGMA_LEVEL_TO_WAZUH[lr.rule.level.name.lower()])


def description_of(lr: LoadedRule) -> str:
    return "sigismund: " + (lr.wazuh.get("description") or lr.rule.title)


# ---------------------------------------------------------------- compiled model

@dataclass
class WazuhRule:
    id: int
    level: int
    source: LoadedRule
    logsource: tuple
    if_sid: list[str]
    fields: list[tuple[str, str, bool]]  # (wazuh field, regex, negate)
    description: str
    mitre: list[str]
    groups: list[str]
    # correlation-only
    frequency: int | None = None
    timeframe: int | None = None
    if_matched_group: str | None = None
    same: list[tuple[str, str | None]] = field(default_factory=list)  # (element, sigma field)

    @property
    def is_correlation(self) -> bool:
        return self.if_matched_group is not None


def _by_stem(rules: list[LoadedRule]) -> dict[str, LoadedRule]:
    return {lr.stem: lr for lr in rules}


def parent_of(lr: LoadedRule, by_stem: dict[str, LoadedRule]) -> LoadedRule | None:
    p = lr.wazuh.get("parent")
    if p is None:
        return None
    if p not in by_stem:
        raise ConversionError(f"wazuh.parent '{p}' is not a rule in this repo")
    return by_stem[p]


def ancestors(lr: LoadedRule, by_stem: dict[str, LoadedRule]) -> list[LoadedRule]:
    out, cur, seen = [], parent_of(lr, by_stem), {lr.stem}
    while cur is not None:
        if cur.stem in seen:
            raise ConversionError(f"wazuh.parent cycle through {cur.stem}")
        seen.add(cur.stem)
        out.append(cur)
        cur = parent_of(cur, by_stem)
    return out


def descendants(lr: LoadedRule, rules: list[LoadedRule]) -> list[LoadedRule]:
    by_stem = _by_stem(rules)
    return [r for r in rules if not r.is_correlation and lr in ancestors(r, by_stem)]


def referenced(corr: LoadedRule, rules: list[LoadedRule]) -> list[LoadedRule]:
    by_rule = {id(lr.rule): lr for lr in rules}
    return [by_rule[id(ref.rule)] for ref in corr.rule.rules]


def corr_group(corr: LoadedRule, i: int = 0) -> str:
    return f"sg_{corr.wazuh_ids[0]}_{i}"


def compile_detection(lr: LoadedRule, by_stem: dict[str, LoadedRule]) -> list[WazuhRule]:
    cfg = logsource_config(lr.logsource_key)
    dnf = rule_dnf(lr)
    ids = lr.wazuh_ids
    if len(ids) != len(dnf):
        raise ConversionError(
            f"condition compiles to {len(dnf)} Wazuh rule(s) but wazuh.id/ids gives {len(ids)}"
        )
    parent = parent_of(lr, by_stem)
    if parent is not None:
        if parent.is_correlation:
            raise ConversionError("wazuh.parent can't be a correlation rule")
        if parent.logsource_key != lr.logsource_key:
            raise ConversionError("wazuh.parent must have the same logsource")
        if_sid = [str(i) for i in parent.wazuh_ids]
    else:
        if_sid = [cfg["if_sid"], *cfg.get("intercepts", {})]
    out = []
    for rule_id, conj in zip(ids, dnf):
        fields = [
            (wazuh_field(cfg, lit.field), lit.regex, lit.negate)
            for lit in sorted(conj, key=lambda l: l.negate)  # matches first, exclusions after
        ]
        out.append(WazuhRule(
            id=rule_id, level=level_of(lr), source=lr, logsource=lr.logsource_key, if_sid=if_sid,
            fields=fields, description=description_of(lr), mitre=wazuh_attack_ids(lr),
            groups=["sigma"] + attack_tactics(lr),
        ))
    return out


def compile_correlation(corr: LoadedRule, rules: list[LoadedRule], compiled: dict[str, list[WazuhRule]]) -> WazuhRule:
    r = corr.rule
    if len(corr.wazuh_ids) != 1:
        raise ConversionError("a correlation rule needs exactly one wazuh.id")
    refs = referenced(corr, rules)
    if any(x.is_correlation for x in refs):
        raise ConversionError("correlations of correlations are not supported")
    logsources = {x.logsource_key for x in refs}
    if len(logsources) != 1:
        raise ConversionError("all referenced rules must share one logsource")
    lskey = logsources.pop()
    cfg = logsource_config(lskey)
    same = []
    for g in r.group_by or []:
        if g in cfg["same"]:
            same.append((cfg["same"][g], g))
        else:
            same.append(("same_field", g))
            wazuh_field(cfg, g)  # raises if unmappable

    def ids_with_descendants(x: LoadedRule) -> list[int]:
        return [w.id for d in [x] + descendants(x, rules) for w in compiled[d.stem]]

    timeframe = r.timespan.seconds
    base = dict(
        id=corr.wazuh_ids[0], level=level_of(corr), source=corr, logsource=lskey,
        fields=[], description=description_of(corr), mitre=wazuh_attack_ids(corr),
        groups=["sigma", "correlation"] + attack_tactics(corr), timeframe=timeframe, same=same,
    )
    if r.type == CType.EVENT_COUNT:
        cond = r.condition
        if getattr(cond, "fieldref", None):
            raise ConversionError("value-aggregating correlations are not supported")
        if cond.op == Op.GTE:
            freq = int(cond.count)
        elif cond.op == Op.GT:
            freq = int(cond.count) + 1
        else:
            raise ConversionError("event_count supports only gte/gt (Wazuh frequency is a lower bound)")
        if freq < 2:
            raise ConversionError("Wazuh frequency must be at least 2")
        # attached as a child of every rule in the group (see simulate)
        if_sid = [str(i) for x in refs for i in ids_with_descendants(x)]
        return WazuhRule(**base, if_sid=if_sid, frequency=freq, if_matched_group=corr_group(corr))
    if r.type in (CType.TEMPORAL_ORDERED, CType.TEMPORAL):
        if len(refs) != 2:
            raise ConversionError("temporal correlations must reference exactly two rules")
        first, second = refs
        # Wazuh has no unordered "both within T"; both types compile to "second after first"
        if_sid = [str(i) for i in ids_with_descendants(second)]
        return WazuhRule(**base, if_sid=if_sid, if_matched_group=corr_group(corr))
    raise ConversionError(f"correlation type {r.type} is not supported")


def build(rules: list[LoadedRule]) -> list[WazuhRule]:
    """Compile every rule, in an order Wazuh accepts (a parent before its children,
    correlations last), and stamp correlation groups onto the rules they count."""
    by_stem = _by_stem(rules)
    detections = [lr for lr in rules if not lr.is_correlation]
    correlations = [lr for lr in rules if lr.is_correlation]
    compiled: dict[str, list[WazuhRule]] = {}
    for lr in detections:
        try:
            compiled[lr.stem] = compile_detection(lr, by_stem)
        except ConversionError as e:
            raise ConversionError(f"{lr.path.name}: {e}") from e

    out: list[WazuhRule] = []
    for lr in sorted(detections, key=lambda x: (len(ancestors(x, by_stem)), x.wazuh_ids[0])):
        out.extend(compiled[lr.stem])

    correlations.sort(key=lambda x: x.wazuh_ids[0] if x.wazuh_ids else 0)
    corr_rules = []
    for c in correlations:
        try:
            corr_rules.append(compile_correlation(c, rules, compiled))
        except ConversionError as e:
            raise ConversionError(f"{c.path.name}: {e}") from e
    for corr, wr in zip(correlations, corr_rules):
        refs = referenced(corr, rules)
        counted = refs if corr.rule.type == CType.EVENT_COUNT else refs[:1]
        for x in counted:
            for d in [x] + descendants(x, rules):
                for w in compiled[d.stem]:
                    if wr.if_matched_group not in w.groups:
                        w.groups.append(wr.if_matched_group)
    return out + corr_rules


# ---------------------------------------------------------------- XML

HEADER = """
  sigismund-detection-engineering: GENERATED FILE, do not edit by hand.
  Source of truth: rules/**/*.yml (Sigma). Rebuild with:  python -m sigismund build
  Author: @alex_mh (TrifoldPathSec)
  Rule ids 101100-101199 are reserved for sigismund.
  Depends on parent rules already on the manager: 80700 (Wazuh auditd),
  100700 (sharrowkyn-phishing-analyzer), 100800 (kor-phaeron-netwatch). auditd rules also
  hang off 92600 (Wazuh, level 0, python), which Wazuh tries before any of ours.
"""


def to_element(w: WazuhRule) -> ET.Element:
    attrs = {"id": str(w.id), "level": str(w.level)}
    if w.frequency:
        attrs["frequency"] = str(w.frequency)
    if w.timeframe:
        attrs["timeframe"] = str(w.timeframe)
    el = ET.Element("rule", attrs)
    if w.if_sid and not (w.frequency and w.if_matched_group):
        ET.SubElement(el, "if_sid").text = ", ".join(w.if_sid)
    if w.if_matched_group:
        ET.SubElement(el, "if_matched_group").text = w.if_matched_group
    for name, rx, neg in w.fields:
        a = {"name": name, "type": "pcre2"}
        if neg:
            a["negate"] = "yes"
        ET.SubElement(el, "field", a).text = rx
    cfg = LOGSOURCES[w.logsource]
    for elem, sigma_field in w.same:
        if elem == "same_field":
            ET.SubElement(el, "same_field").text = wazuh_field(cfg, sigma_field)
        else:
            ET.SubElement(el, elem)
    ET.SubElement(el, "description").text = w.description
    if w.mitre:
        mitre = ET.SubElement(el, "mitre")
        for tid in w.mitre:
            ET.SubElement(mitre, "id").text = tid
    ET.SubElement(el, "group").text = ",".join(w.groups) + ","
    el.append(ET.Comment(f" sigma id {w.source.rule.id} | {w.source.path.name} "))
    return el


def convert_all(rules: list[LoadedRule]) -> str:
    root = ET.Element("group", name="sigismund,sigma,")
    for w in build(rules):
        root.append(to_element(w))
    ET.indent(root, space="  ")
    return f"<!--{HEADER}-->\n{ET.tostring(root, encoding='unicode')}\n"


def convert_rule(lr: LoadedRule, rules: list[LoadedRule] | None = None) -> list[WazuhRule]:
    """Compile one rule (with the rest of the repo as context for parents/correlations)."""
    rules = rules if rules is not None else [lr]
    return [w for w in build(rules) if w.source is lr]


# ---------------------------------------------------------------- simulation

def get_path(event: dict, dotted: str):
    if dotted in event:
        return event[dotted]
    cur = event
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


class WazuhSim:
    """Evaluate compiled rules the way analysisd walks its rule tree.

    * an event whose logsource matches a rule's base parent enters at that parent
    * at each step the children of the current rule, correlations attached to it
      included, are tried LEVEL 0 FIRST, then highest level first (load order breaks
      ties: rules.c stores level 0 as 99 and sorts children by level); the first whose
      fields (and, for a correlation, whose history condition) match is taken
    * a correlation has no children: taking one ends the walk
    * a <field>, negated or not, never matches when the event lacks that field
    * the alert is the final rule; only final alerts (and their own groups) are
      remembered for if_matched_group, and frequency="N" fires on the Nth event

    Every one of these was measured against wazuh-manager 4.14.9 with the probe rules in
    ci/wazuh/probe_rules.xml (see docs/DESIGN.md, "What real Wazuh does").
    """

    def __init__(self, compiled: list[WazuhRule]):
        self.rules = compiled
        self.by_id = {w.id: w for w in compiled}
        self.children: dict[str, list[WazuhRule]] = {}
        self.attached: dict[int, list[WazuhRule]] = {}
        for w in compiled:
            if w.is_correlation:
                for sid in w.if_sid:
                    self.attached.setdefault(int(sid), []).append(w)
            else:
                for sid in w.if_sid:
                    self.children.setdefault(sid, []).append(w)
        self.history: list[tuple[float, WazuhRule, dict]] = []

    @staticmethod
    def _value(w: WazuhRule, wazuh_name: str, event: dict):
        cfg = LOGSOURCES[w.logsource]
        if cfg["fields"] is None:
            return get_path(event, wazuh_name)
        reverse = {v: k for k, v in cfg["fields"].items()}
        return get_path(event, reverse[wazuh_name])

    def _fields_match(self, w: WazuhRule, event: dict) -> bool:
        for name, rx, neg in w.fields:
            v = self._value(w, name, event)
            if v is None:
                return False  # missing field never matches, negated or not (assumption)
            values = v if isinstance(v, list) else [v]
            hit = any(re.search(rx, str(x)) is not None for x in values)
            if hit == neg:
                return False
        return True

    def _same(self, w: WazuhRule, a: dict, b: dict) -> bool:
        return all(get_path(a, f) == get_path(b, f) for _, f in w.same)

    def _correlation_fires(self, w: WazuhRule, t: float, event: dict) -> bool:
        window = [
            (ht, hw, he) for ht, hw, he in self.history
            if t - ht <= w.timeframe and w.if_matched_group in hw.groups and self._same(w, he, event)
        ]
        if w.frequency:
            return len(window) + 1 >= w.frequency  # +1: the current event
        return len(window) >= 1

    def _candidates(self, parent_ids: list[str]) -> list[WazuhRule]:
        found = [w for sid in parent_ids for w in self.children.get(sid, [])]
        found += [w for sid in parent_ids for w in self.attached.get(int(sid), [])]
        seen, unique = set(), []
        for w in found:  # dedupe, keeping file order for ties
            if w.id not in seen:
                seen.add(w.id)
                unique.append(w)
        return sorted(unique, key=lambda w: -(99 if w.level == 0 else w.level))  # stable

    def _matches(self, w: WazuhRule, event: dict, t: float) -> bool:
        if not self._fields_match(w, event):
            return False
        return not w.is_correlation or self._correlation_fires(w, t, event)

    def process(self, event: dict, logsource: tuple, t: float) -> WazuhRule | None:
        cfg = LOGSOURCES[logsource]
        roots = [cfg["if_sid"]]
        for sid, (field, rx) in cfg.get("intercepts", {}).items():
            v = get_path(event, field)  # a built-in level-0 rule takes the event first
            if v is not None and re.search(rx, str(v)):
                roots = [sid]
        current: WazuhRule | None = None
        candidates = self._candidates(roots)
        while candidates:
            nxt = next((w for w in candidates if self._matches(w, event, t)), None)
            if nxt is None:
                break
            current = nxt
            if current.is_correlation:
                break
            candidates = self._candidates([str(current.id)])
        if current is not None:
            self.history.append((t, current, event))
        return current
