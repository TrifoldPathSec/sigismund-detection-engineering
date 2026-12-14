"""Compile Sigma rules into Wazuh XML rules.

There is no maintained pySigma backend for Wazuh, so this is a small purpose-built one.
It walks pySigma's parsed condition tree, rewrites it into disjunctive normal form
(an OR of ANDs), and emits one Wazuh <rule> per AND-branch:

  * each literal becomes  <field name="..." type="pcre2" [negate="yes"]>REGEX</field>
  * several values of one field ORed together collapse into a single alternation
  * NOT is pushed down with De Morgan, so `selection and not filter` works

Sigma string semantics (full match, case-insensitive, `*`/`?` wildcards) are rendered
as `(?i:^...$)`. `|re` values are emitted unanchored and case-sensitive, as in Sigma.
Every field uses type="pcre2" so Wazuh's default OS_Regex dialect (where `\\.` means
"any character") never changes what a pattern means.

Unsupported on purpose (the build fails loudly instead of emitting a wrong rule):
keyword (field-less) detections, null/exists checks, CIDR, field references, and
two literals on the same field inside one AND-branch.
"""

from __future__ import annotations

import itertools
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.types import SigmaNumber, SigmaRegularExpression, SigmaString

from sigismund.loader import LoadedRule


class ConversionError(Exception):
    pass


# Per-logsource backend settings: the Wazuh parent rule the custom rule hangs off and
# how Sigma's field names map onto what Wazuh's decoder produces.
LOGSOURCES: dict[tuple[str, str], dict] = {
    ("linux", "auditd"): {
        # 80700 is Wazuh's built-in "auditd messages grouped" rule (ruleset 0365-auditd).
        "if_sid": "80700",
        "fields": {
            "type": "audit.type",
            "key": "audit.key",
            "exe": "audit.exe",
            "comm": "audit.command",
            "name": "audit.file.name",
            "cwd": "audit.cwd",
            "success": "audit.success",
            "syscall": "audit.syscall",
            "uid": "audit.uid",
            "euid": "audit.euid",
            "auid": "audit.auid",
            "directory": "audit.directory.name",
        },
    },
}

SIGMA_LEVEL_TO_WAZUH = {"informational": 3, "low": 5, "medium": 7, "high": 10, "critical": 12}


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
    singles: dict[tuple[str, bool], list[str]] = {}
    rest: DNF = []
    for conj in dnf:
        if len(conj) == 1 and not conj[0].negate:
            singles.setdefault((conj[0].field, False), []).append(conj[0].regex)
        else:
            rest.append(conj)
    merged = [(Literal(f, "|".join(rxs), neg),) for (f, neg), rxs in singles.items()]
    return merged + rest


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
    dnf = to_dnf(conditions[0].parse())
    for conj in dnf:
        fields = [lit.field for lit in conj]
        dupes = {f for f in fields if fields.count(f) > 1}
        if dupes:
            raise ConversionError(f"same field used twice in one branch: {sorted(dupes)}")
    return dnf


# Rules are tagged with current ATT&CK (v20.1, which pySigma validates against). Wazuh
# 4.14's bundled MITRE database predates the T1685 renumbering, and `wazuh-analysisd -t`
# rejects a rule whose <mitre><id> it does not know, so these go out under their old ids.
WAZUH_ATTACK_ALIASES = {
    "T1685": "T1562.001",      # Disable or Modify Tools
    "T1685.004": "T1562.012",  # Disable or Modify Linux Audit System
    "T1685.006": "T1070.002",  # Clear Linux or Mac System Logs
}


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


def logsource_config(lr: LoadedRule) -> dict:
    ls = lr.rule.logsource
    key = (ls.product, ls.service)
    if key not in LOGSOURCES:
        raise ConversionError(f"no Wazuh mapping for logsource product={ls.product} service={ls.service}")
    return LOGSOURCES[key]


def wazuh_ids(lr: LoadedRule, branches: int) -> list[int]:
    w = lr.wazuh
    ids = w.get("ids") or ([w["id"]] if "id" in w else [])
    if len(ids) != branches:
        raise ConversionError(
            f"condition compiles to {branches} Wazuh rule(s) but wazuh.id/ids gives {len(ids)}"
        )
    return [int(i) for i in ids]


def convert_rule(lr: LoadedRule) -> list[ET.Element]:
    cfg = logsource_config(lr)
    dnf = rule_dnf(lr)
    ids = wazuh_ids(lr, len(dnf))
    level = lr.wazuh.get("level") or SIGMA_LEVEL_TO_WAZUH[lr.rule.level.name.lower()]
    out = []
    for rule_id, conj in zip(ids, dnf):
        el = ET.Element("rule", id=str(rule_id), level=str(level))
        ET.SubElement(el, "if_sid").text = cfg["if_sid"]
        # positive matches first, exclusions after: easier to read in the XML
        for lit in sorted(conj, key=lambda l: l.negate):
            if lit.field not in cfg["fields"]:
                raise ConversionError(f"field '{lit.field}' has no Wazuh mapping for this logsource")
            attrs = {"name": cfg["fields"][lit.field], "type": "pcre2"}
            if lit.negate:
                attrs["negate"] = "yes"
            ET.SubElement(el, "field", attrs).text = lit.regex
        desc = lr.wazuh.get("description") or lr.rule.title
        ET.SubElement(el, "description").text = f"sigismund: {desc}"
        ids_ = wazuh_attack_ids(lr)
        if ids_:
            mitre = ET.SubElement(el, "mitre")
            for tid in ids_:
                ET.SubElement(mitre, "id").text = tid
        groups = ["sigma"] + attack_tactics(lr)
        ET.SubElement(el, "group").text = ",".join(groups) + ","
        el.append(ET.Comment(f" sigma id {lr.rule.id} | {lr.path.name} "))
        out.append(el)
    return out


HEADER = """
  sigismund-detection-engineering: GENERATED FILE, do not edit by hand.
  Source of truth: rules/**/*.yml (Sigma). Rebuild with:  python -m sigismund build
  Author: @alex_mh (TrifoldPathSec)
  Rule ids 101100-101199 are reserved for sigismund.
"""


def convert_all(rules: list[LoadedRule]) -> str:
    root = ET.Element("group", name="sigismund,sigma,")
    for lr in sorted(rules, key=lambda r: (r.wazuh.get("id") or r.wazuh.get("ids", [0])[0])):
        for el in convert_rule(lr):
            root.append(el)
    ET.indent(root, space="  ")
    body = ET.tostring(root, encoding="unicode")
    return f"<!--{HEADER}-->\n{body}\n"


def simulate(elements: list[ET.Element], lr: LoadedRule, event: dict) -> bool:
    """Evaluate compiled Wazuh rules against a Sigma-named event, the way analysisd would:
    a rule fires when every <field> matches (negate inverts); any rule firing counts.

    A field missing from the event never matches, with or without negate="yes" (an
    explicit choice; confirm against wazuh-logtest, see docs/DESIGN.md)."""
    cfg = logsource_config(lr)
    reverse = {v: k for k, v in cfg["fields"].items()}
    for el in elements:
        ok = True
        for f in el.findall("field"):
            sigma_field = reverse[f.get("name")]
            negate = f.get("negate") == "yes"
            if sigma_field not in event:
                ok = False
                break
            hit = re.search(f.text, str(event[sigma_field])) is not None
            if hit == negate:
                ok = False
                break
        if ok:
            return True
    return False
