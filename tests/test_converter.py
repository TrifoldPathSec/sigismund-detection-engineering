"""Unit tests for the Sigma -> Wazuh converter on small hand-made rules."""

import textwrap
from pathlib import Path

import pytest
import yaml
from sigma.rule import SigmaRule

from sigismund.loader import LoadedRule
from sigismund.wazuh import ConversionError, WazuhSim, convert_rule, rule_dnf

AUDITD = (None, "linux", "auditd")


def simulate(els, lr, event):
    return WazuhSim(els).process(event, AUDITD, 0.0) is not None


def make(detection: str, wazuh: str = "wazuh: {id: 101199}") -> LoadedRule:
    head = textwrap.dedent("""\
        title: t
        name: t
        id: 5d0f9c1e-0000-4000-8000-000000000001
        status: test
        author: "@alex_mh"
        logsource: {product: linux, service: auditd}
        level: high
        tags: [attack.t1003.008]
        """)
    text = head + wazuh + "\ndetection:\n" + textwrap.indent(textwrap.dedent(detection), "  ")
    return LoadedRule(Path("t.yml"), SigmaRule.from_yaml(text), yaml.safe_load(text))


def fields(el):
    return [(n, "yes" if neg else None, rx) for n, rx, neg in el.fields]


def test_list_values_become_one_alternation():
    lr = make("""\
        sel:
          key: k
          exe|endswith: [/cat, /cp]
        condition: sel""")
    [el] = convert_rule(lr)
    names = [n for n, _, _ in fields(el)]
    assert names == ["audit.key", "audit.exe"]
    assert simulate([el], lr, {"key": "k", "exe": "/usr/bin/cp"})
    assert not simulate([el], lr, {"key": "k", "exe": "/usr/bin/cpx"})


def test_not_filter_becomes_negate():
    lr = make("""\
        sel: {key: k}
        filt: {exe|re: 'rsyslogd$'}
        condition: sel and not filt""")
    [el] = convert_rule(lr)
    assert ("audit.exe", "yes", "(?:rsyslogd$)") in fields(el)


def test_de_morgan_not_of_and_needs_two_rules():
    # not (a and b) == (not a) or (not b): two Wazuh rules
    lr = make("""\
        sel: {key: k}
        filt: {exe: /x, comm: y}
        condition: sel and not filt""", wazuh="wazuh: {ids: [101198, 101199]}")
    assert len(rule_dnf(lr)) == 2
    els = convert_rule(lr)
    assert simulate(els, lr, {"key": "k", "exe": "/x", "comm": "z"})
    assert not simulate(els, lr, {"key": "k", "exe": "/x", "comm": "y"})


def test_branch_count_must_match_ids():
    lr = make("""\
        a: {key: k1}
        b: {exe: /x}
        condition: a or b""")
    with pytest.raises(ConversionError, match="2 Wazuh rule"):
        convert_rule(lr)


def test_keyword_detection_rejected():
    lr = make("""\
        keywords: [evil]
        condition: keywords""")
    with pytest.raises(ConversionError, match="keyword"):
        convert_rule(lr)


def test_unmapped_field_rejected():
    lr = make("""\
        sel: {not_a_field: x}
        condition: sel""")
    with pytest.raises(ConversionError, match="no Wazuh mapping"):
        convert_rule(lr)


def test_string_match_is_case_insensitive_and_anchored():
    lr = make("""\
        sel: {exe: /usr/bin/cat}
        condition: sel""")
    [el] = convert_rule(lr)
    assert simulate([el], lr, {"exe": "/USR/BIN/CAT"})
    assert not simulate([el], lr, {"exe": "/usr/bin/cat2"})
    assert not simulate([el], lr, {"exe": "x/usr/bin/cat"})


def test_regex_special_chars_in_plain_values_are_escaped():
    lr = make("""\
        sel: {name|endswith: .service}
        condition: sel""")
    [el] = convert_rule(lr)
    assert simulate([el], lr, {"name": "/etc/systemd/system/a.service"})
    assert not simulate([el], lr, {"name": "/etc/systemd/system/aXservice"})


def test_same_field_twice_becomes_lookaheads():
    lr = make("""\
        sel:
          name|endswith: .service
        filt:
          name|contains: helper
        condition: sel and not filt""")
    [el] = convert_rule(lr)
    assert len(el.fields) == 1 and el.fields[0][1].startswith("^(?=")
    assert simulate([el], lr, {"name": "/etc/systemd/system/nginx.service"})
    assert not simulate([el], lr, {"name": "/etc/systemd/system/my-helper.service"})
    assert not simulate([el], lr, {"name": "/etc/cron.d/job"})


def test_auditd_base_rules_also_hang_off_builtin_level0_python_rule():
    # Wazuh tries level-0 children first, and built-in 92600 (level 0) takes every event
    # whose exe contains "python"; a rule under 80700 alone never saw those (CI, run 4).
    [el] = convert_rule(make("""\
        sel: {key: k}
        condition: sel
        """))
    assert el.if_sid == ["80700", "92600"]
    assert simulate([el], make("sel: {key: k}\ncondition: sel\n"), {"key": "k", "exe": "/usr/bin/python3.12"})


def test_simulator_tries_level_zero_sibling_first():
    hi, zero = convert_rule(make("sel: {key: k}\ncondition: sel\n", "wazuh: {id: 101198}"))[0], \
        convert_rule(make("sel: {key: k}\ncondition: sel\n", "wazuh: {id: 101199}"))[0]
    hi.level, zero.level = 12, 0
    got = WazuhSim([hi, zero]).process({"key": "k", "exe": "/usr/bin/true"}, AUDITD, 0.0)
    assert got.id == 101199  # the level-0 rule, although it comes second
