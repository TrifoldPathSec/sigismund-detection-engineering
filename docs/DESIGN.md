# Design notes

Author: @alex_mh (TrifoldPathSec)

## Rule format

Standard Sigma, plus one custom top-level attribute that other Sigma backends ignore:

```yaml
name: auditd_rc_local_modified   # = file name; correlations reference rules by it
wazuh:
  id: 101121            # or ids: [...] when the condition compiles to several rules
  level: 10             # optional; default from Sigma level (informational 3, low 5,
                        # medium 7, high 10, critical 12)
  parent: auditd_autostart_location_write   # optional; see "One alert per event"
  description: ...      # optional; may use Wazuh $(field) placeholders
```

The Sigma detection logic doesn't depend on the `wazuh:` block, so the same files could
feed a Splunk or Elastic backend.

## Log sources

| Sigma logsource | Wazuh parent | Fields |
|---|---|---|
| `linux` / `auditd` | 80700 (Wazuh's auditd ruleset) | mapped: `key`→`audit.key`, `exe`→`audit.exe`, `comm`→`audit.command`, `name`→`audit.file.name`, `directory`→`audit.directory.name`, ... |
| `kor-phaeron` / `netwatch` | 100800 (kor-phaeron base rule) | JSON decoder, names as in the event (`dns.rcode`) |
| `sharrowkyn` / `email` | 100700 (sharrowkyn base rule) | JSON decoder (`sharrowkyn.verdict`) |

Wazuh's JSON decoder turns some keys into static fields (`srcip`, `dstport`, `protocol`...),
and `<field>` can't match those. The converter refuses them in detections. In correlation
`group-by`, `srcip` maps to `<same_srcip/>`.

## Condition → Wazuh

A Wazuh `<rule>` is an AND of `<field>` matches, each optionally negated. The converter:

1. parses the condition with pySigma (handles `1 of selection_*`, modifiers, lists)
2. rewrites the tree as an OR of ANDs (DNF); NOT is pushed to the leaves with De Morgan
3. merges ORed values of a single field into one alternation (`a|b|c`)
4. merges several conditions on one field in a branch into one lookahead pattern:
   `^(?=[\s\S]*?(?:A))(?![\s\S]*?(?:B))`, meaning "A is found and B is not"
5. emits one `<rule>` per remaining AND-branch, so a rule that needs 2 branches must
   declare 2 ids

| Sigma | PCRE2 emitted | Why |
|---|---|---|
| `exe: /usr/bin/cat` | `(?i:^/usr/bin/cat$)` | Sigma equality is whole-value and case-insensitive |
| `exe\|endswith: /cat` | `(?i:^.*/cat$)` | wildcards come from pySigma's `to_regex()`, which escapes the rest |
| `exe\|re: 'x$'` | `(?:x$)` | Sigma regex is unanchored and case-sensitive |

## One alert per event

Wazuh evaluates an event by walking down from the parent rule. At each level it takes the
first child that matches, and it raises only the rule it ends on. Sigma rules are
independent, so two rules can match the same event and both alert. Compiled naively, two
overlapping rules become siblings, and one of them silently never fires.

So:

- `wazuh.parent` hangs a rule under a broader one (`if_sid` = the parent's ids). The
  validator checks that every true positive of the child also matches the parent;
  otherwise Wazuh could never reach it.
- the validator runs every test event in the repo through every rule. If two rules match
  one event and neither is the other's ancestor, the build fails, and the fix is a
  `parent` or a filter. Examples: `auditd_bot_helper_executed` excludes writable-directory
  binaries, and `sharrowkyn_risky_attachment` excludes intel hits.
- `tests/test_rules.py` simulates the whole compiled ruleset. For a true positive, the
  alert Wazuh would raise must be the rule or one of its children.

This is also why the hand-written originals can't run next to these rules (README,
phase 4).

## Correlations

| Sigma | Wazuh |
|---|---|
| `event_count`, `gte: N` (or `gt`) | `frequency="N" timeframe="T"` + `<if_matched_group>` + `<same_field>`/`<same_srcip/>` |
| `temporal_ordered` [A, B] | `timeframe="T"` + `<if_sid>` B and its children + `<if_matched_group>` A |

- Wazuh only remembers the final alert of each past event, so the group named in
  `if_matched_group` is stamped on the counted rule **and its children**. An email that
  ends at "threat intel confirmed" (a child) still counts toward the campaign.
- Correlations are emitted after every detection rule, so at each level the specific
  children are checked before the correlation.
- Value aggregations (`value_count`, `value_sum`...), correlations of correlations, and
  `lt`/`lte`/`eq` conditions are rejected: Wazuh `frequency` is a lower bound.
- Unordered `temporal` compiles the same as `temporal_ordered` ("B after A"); Wazuh has no
  "both within T" construct.

## Testing

| Test | Checks |
|---|---|
| `test_rules.py::test_sigma_rule` | the Sigma rule against its events, in pySigma's matcher |
| `test_rules.py::test_wazuh_alert` | the whole compiled ruleset, simulated: which alert Wazuh would raise |
| `test_correlations.py` | each sequence through pySigma's `SigmaMatcher` (full collection, correlations included) and through the simulated ruleset |
| `test_converter.py` | converter unit tests on small hand-made rules |
| `sigismund validate` | pySigma validators, house rules, conversion, parent and overlap checks |

Tested to make sure the checks catch mistakes: removing a `parent`, pointing at the wrong
parent, and breaking the group stamping each make the suite fail.

**pySigma quirks handled in the tests:**

- its correlation matcher reads `group-by` fields with a plain dict lookup, so nested
  JSON (`sharrowkyn.from_domain`) groups everything together. Detection matching does
  resolve dotted paths. The correlation tests add flattened `a.b` keys next to the nested
  ones for the pySigma side only.
- it compares types strictly (`35 != "35"`), and auditd values are strings, so numbers
  from string fields are quoted in rules and the `number_as_string` validator is off.

## What real Wazuh does (measured in CI)

Phase 3 runs every test event through a real `wazuh/wazuh-manager:4.14.9` with
`wazuh-logtest`, plus probe rules (`ci/wazuh/probe_rules.xml`, ids 101190–101199) that
answer the questions the simulator used to assume. The answers are printed in each CI
run's report.

1. **`negate="yes"` on a missing field does not match.** Sigma's `not filter` is true
   when the field is missing, so the two disagree there. Test events always carry the
   negated field.
2. **`frequency="N"` fires on the Nth matching event** in the window: no off-by-one.
3. **`if_matched_group` without `if_sid`** attaches a frequency rule to every rule in the
   group, as the sharrowkyn original (100715) relies on.
4. **Only the final alert counts** for `if_matched_group`. An event that ends at a child
   rule is not counted for the parent's group, so groups are stamped on descendants.
5. **`type="pcre2"` with lookaheads loads and matches** on 4.14.
6. **Sibling order is not file order.** `rules.c` stores level 0 as 99 and sorts children
   by level when it loads them, so the order is: **level-0 rules first**, then the highest
   level, and load order only breaks ties. The simulator now does the same.

Item 6 caused the one real miss. Wazuh's built-in **92600** (`0850-audit_rules.xml`,
level 0) matches any `audit.exe` containing "python" and sits under 80700 next to our
rules. Being level 0, it is tried first and takes the event, so a python process writing
a shell profile raised **no alert**, on CI and on the live lab alike. Every base auditd
rule is now also a child of 92600 (`<if_sid>80700, 92600</if_sid>`), which makes the
event reach it either way. 92600 is the only built-in level-0 rule under 80700 in 4.14.9.
Its own child 92601 (level 6, a `.py` run from `/tmp`) still comes before our rules of
level 6 and below. Our test events can't trigger that, but a live event could.

## Rule id ranges in the lab

| Range | Project |
|---|---|
| 100500–100519 | blackout-honeypot-lab |
| 100700–100719 | sharrowkyn-phishing-analyzer |
| 100800–100819 | kor-phaeron-netwatch |
| 100900–100919 | white-scars-malware-analysis |
| 101000–101019 | iron-warriors-adversary-emulation |
| **101100–101199** | **sigismund (this repo)** |
