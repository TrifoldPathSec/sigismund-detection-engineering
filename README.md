# sigismund-detection-engineering

By @alex_mh · TrifoldPathSec purple team portfolio, project 13

Detection-as-code for my Wazuh lab. Detections are written once as
[Sigma](https://sigmahq.io) rules, tested against true-positive and true-negative events,
compiled to Wazuh XML by a small purpose-built backend, and checked in CI on every
change. The rules come from earlier projects
([iron-warriors](https://github.com/TrifoldPathSec/iron-warriors-adversary-emulation),
[white-scars](https://github.com/TrifoldPathSec/white-scars-malware-analysis),
[kor-phaeron](https://github.com/TrifoldPathSec/kor-phaeron-netwatch),
[sharrowkyn](https://github.com/TrifoldPathSec/sharrowkyn-phishing-analyzer)), where they were hand-written Wazuh XML
with no tests.

> **Status (2026-12-13): phase 2 done.** 36 rules (32 detection + 4 correlation),
> 29 ATT&CK techniques, 268 tests passing. Every hand-written rule from iron-warriors,
> white-scars, kor-phaeron and sharrowkyn now exists as Sigma. Not yet loaded on the live
> Wazuh manager; see [Roadmap](#roadmap).
> Coverage table: [docs/COVERAGE.md](docs/COVERAGE.md) · Navigator layer:
> [dist/navigator/sigismund_layer.json](dist/navigator/sigismund_layer.json)

## How it works

```
 rules/**/*.yml (Sigma)          tests/events/<rule>.yml
        │                           true_positives / true_negatives
        ▼                                   │
 python -m sigismund validate               │
   pySigma validators (incl. ATT&CK tags    │
   against live ATT&CK data) + house rules  │
        │                                   ▼
        ├──────────────▶ pytest ── pySigma matcher ─────────┐  both must agree
        │                       └─ compiled Wazuh, simulated ┘  with the expectation
        ▼
 python -m sigismund build
   ├─ dist/wazuh/sigismund_rules.xml        → /var/ossec/etc/rules/ on the manager
   ├─ dist/navigator/sigismund_layer.json   → ATT&CK Navigator
   └─ docs/COVERAGE.md
```

CI ([.github/workflows/detections.yml](.github/workflows/detections.yml)) runs lint, the
tests, and `sigismund check`, which fails if `dist/` wasn't regenerated after a rule changed.

## Why a custom Wazuh backend

pySigma has no maintained Wazuh backend. [sigismund/wazuh.py](sigismund/wazuh.py) takes
pySigma's parsed condition tree, rewrites it as an OR of ANDs, and emits one Wazuh
`<rule>` per AND-branch:

- several values of one field become a single regex alternation
- `not filter` is pushed down with De Morgan into `negate="yes"` fields
- every `<field>` is `type="pcre2"`, because Wazuh's default OS_Regex reads `\.` as "any
  character"
- Sigma's matching rules (whole-value, case-insensitive) are emitted as `(?i:^…$)`
- rules are tagged with current ATT&CK (v20.1); the T1685.\* ids go out under their old
  T1562/T1070 ids, because Wazuh 4.14's MITRE database predates the renumbering
- two conditions on one field (`.service` but not the Akuma unit) merge into a single
  PCRE2 lookahead pattern, so each Wazuh rule has one `<field>` per name
- anything it can't express exactly (keyword searches, null checks, Wazuh static fields
  like `srcip`) fails the build instead of producing a near-miss rule

**One alert per event.** Wazuh walks a tree of `if_sid` parents and raises only the
deepest rule that matches, but Sigma rules are independent, so two rules can match the
same event. A rule can name `wazuh.parent` to hang under a broader one, which is how the
original white-scars and sharrowkyn rules were built. The validator fails the build if
a test event matches two rules where neither is the other's ancestor. Without that check,
one of the two would silently never fire.

**Correlations.** Sigma `event_count` rules compile to Wazuh `frequency`/`timeframe`
rules, and `temporal_ordered` rules compile to `if_sid` plus `if_matched_group`. Wazuh only
remembers the final alert of past events, so the counted rule's group is also stamped on
its children. That way an email that escalates to "threat intel confirmed" still counts
toward the campaign.

Each test event runs through pySigma's reference matcher and through a simulation of the
compiled Wazuh rule, so a converter bug shows up as disagreement. Details and open
questions: [docs/DESIGN.md](docs/DESIGN.md).

## Rules

The full list with ATT&CK ids, levels and test counts: [docs/COVERAGE.md](docs/COVERAGE.md).

| Ids | Source | What |
|---|---|---|
| 101100–101107, 101110–101117 | iron-warriors 101000–101015 | all 16 auditd detections: credential access, log/audit/history tampering, persistence, discovery, decode, chmod, archiving |
| 101108–101109, 101118–101126 | white-scars 100900–100913 | Akuma/Mirai: temp-dir execution, autostart writes (one parent with five children), denied creates, self-copy, bot helpers, kill telemetry |
| 101127–101128 | white-scars 100910, 100911 | correlations: kill burst (20/60 s per exe), temp execution followed by autostart write within 5 min |
| 101129–101131 | kor-phaeron 100802, 100804, 100811 | NXDOMAIN telemetry, NXDOMAIN burst correlation (DGA), sensor capture failed |
| 101132–101135 | sharrowkyn 100702–100715 | flagged email, threat intel confirmed, risky attachment, campaign correlation |

The auditd rules use the audit keys the lab already ships (`iw_*`, `mal_*`); those auditd
rules are in [telemetry/auditd/](telemetry/auditd/). The netwatch and sharrowkyn rules hang
off those projects' base rules (100800, 100700), which must already be loaded.

What changed from the originals, and why, is written in each rule's `description`.
Highlights: the sharrowkyn verdict rules merged into one parent, and the temporal
correlation follows any autostart write rather than three specific ones.

## Usage

```bash
make setup      # venv + pySigma
make validate   # lint
make test       # pytest
make build      # regenerate dist/ and docs/COVERAGE.md
```

### Adding a rule

1. `rules/<source>/<name>.yml`: a Sigma rule with `name: <name>`, `author: "@alex_mh …"`,
   an `attack.tNNNN` tag, `falsepositives`, and a `wazuh:` block (`id` from 101100–101199,
   optional `level`, `parent`, and `description` with `$(field)` placeholders).
2. `tests/events/<name>.yml` with at least one `true_positives` and one
   `true_negatives` entry. A good negative is a realistic look-alike, such as sudo reading
   /etc/shadow. Correlation rules (in `rules/correlations/`) take `sequences:` instead:
   timed events with `expect_match: true/false`.
3. If `make validate` reports an overlap, either hang the narrower rule under the broader
   one (`wazuh.parent`) or add a filter so they stop matching the same event.
4. `make all`, then commit the rule, the tests, and the regenerated `dist/` together.

## Roadmap

- [x] **Phase 1:** pipeline, converter, validator, CI, first 10 rules ported with tests
- [x] **Phase 2:** every remaining rule ported: rule tree (`wazuh.parent`) with an overlap
      check, JSON log sources (netwatch, sharrowkyn), Sigma correlations to Wazuh
      frequency/temporal rules
- [ ] **Phase 3:** CI job that loads `dist/wazuh/` into a `wazuh/wazuh-manager` container,
      runs `wazuh-analysisd -t`, and replays raw events through `wazuh-logtest` to settle
      the open questions in [docs/DESIGN.md](docs/DESIGN.md)
- [ ] **Phase 4:** **swap** the hand-written rules for these on the live manager and re-run
      the iron-warriors atomics, comparing against the iron-warriors "after" run. Running
      both sets side by side doesn't work: they hang off the same parents (80700, 100700,
      100800), and Wazuh raises one alert per event, so they would shadow each other.
- [ ] **Phase 5:** write-up with a before/after Navigator layer
