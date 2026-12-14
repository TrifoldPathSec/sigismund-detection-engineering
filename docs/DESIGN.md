# Design notes

Author: @alex_mh (TrifoldPathSec)

## Rule format

Standard Sigma, plus one custom top-level attribute that other Sigma backends ignore:

```yaml
wazuh:
  id: 101100            # or ids: [...] when the condition compiles to several rules
  level: 8              # optional; default from Sigma level (low 5, medium 7, high 10, critical 12)
  description: ...      # optional; may use Wazuh $(field) placeholders
```

Wazuh-specific details live in the rule so it is self-contained. The Sigma detection
logic doesn't depend on them, so the same file could feed a Splunk or Elastic backend.

## Condition → Wazuh

A Wazuh `<rule>` is an AND of `<field>` matches, each optionally negated, and nothing
else. The converter therefore:

1. parses the condition with pySigma (handles `1 of selection_*`, modifiers, lists)
2. rewrites the tree as an OR of ANDs (DNF); NOT is pushed to the leaves with De Morgan
3. merges ORed values of a single field into one alternation (`a|b|c`)
4. emits one `<rule>` per remaining AND-branch, so a rule that needs 2 branches must
   declare 2 ids

Value rendering:

| Sigma | PCRE2 emitted | Why |
|---|---|---|
| `exe: /usr/bin/cat` | `(?i:^/usr/bin/cat$)` | Sigma equality is whole-value and case-insensitive |
| `exe\|endswith: /cat` | `(?i:^.*/cat$)` | wildcards come from pySigma's `to_regex()`, which escapes the rest |
| `exe\|re: 'x$'` | `(?:x$)` | Sigma regex is unanchored and case-sensitive |

## Open questions (to settle in phase 3 with wazuh-logtest)

- **`negate="yes"` on a field the event doesn't have.** In Sigma, `not filter` is true
  when the field is missing. The simulator assumes Wazuh does *not* match a field that
  isn't there, even when negated. Every current test event includes the negated field, so
  this doesn't affect today's results, but it needs checking against the real engine.
- **`type="pcre2"` on `<field>`.** Wazuh has supported it since 4.3. The lab runs 4.14,
  but the generated file hasn't been loaded with `wazuh-analysisd -t` yet.
- **Python `re` vs PCRE2.** The simulator uses Python's `re`. For the syntax used here
  (anchors, groups, alternation, `.*`, `(?i:)`) the two behave the same. A rule with a
  hand-written `|re` that uses PCRE2-only syntax would need the logtest job.

## Rule id ranges in the lab

| Range | Project |
|---|---|
| 100500–100519 | blackout-honeypot-lab |
| 100700–100719 | sharrowkyn-phishing-analyzer |
| 100800–100819 | kor-phaeron-netwatch |
| 100900–100919 | white-scars-malware-analysis |
| 101000–101019 | iron-warriors-adversary-emulation |
| **101100–101199** | **sigismund (this repo)** |

The new range lets the compiled rules run next to the originals during the phase 4
check.
