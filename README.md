# sigismund-detection-engineering

By @alex_mh · TrifoldPathSec purple team portfolio, project 13

Detection-as-code for my Wazuh lab. Detections are written once as
[Sigma](https://sigmahq.io) rules, tested against true-positive and true-negative events,
compiled to Wazuh XML by a small purpose-built backend, and checked in CI on every
change. The rules come from earlier projects ([iron-warriors](../iron-warriors-adversary-emulation),
[white-scars](../white-scars-malware-analysis)), where they were hand-written Wazuh XML
with no tests.

> **Status (2026-12-13): phase 1 done.** 10 rules, 12 ATT&CK techniques, 99 tests passing.
> Not yet loaded on the live Wazuh manager; see [Roadmap](#roadmap).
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
- anything it can't express exactly (keyword searches, null checks, the same field twice
  in one branch) fails the build instead of producing a near-miss rule

Each test event runs through pySigma's reference matcher and through a simulation of the
compiled Wazuh rule, so a converter bug shows up as disagreement. Details and open
questions: [docs/DESIGN.md](docs/DESIGN.md).

## Rules

| Wazuh id | Rule | ATT&CK | From |
|---|---|---|---|
| 101100 | Shadow file read by a file-reading tool | T1003.008 | iron-warriors 101010 |
| 101101 | SSH private key read | T1552.004 | iron-warriors 101011 |
| 101102 | System log cleared by a non-logging process | T1685.006 | iron-warriors 101009 |
| 101103 | Linux audit subsystem tampering | T1685.004, T1685 | iron-warriors 101008 |
| 101104 | Shell history cleared | T1070.003 | iron-warriors 101013 |
| 101105 | SSH authorized_keys modified | T1098.004 | iron-warriors 101014 |
| 101106 | Shell profile / login script modified | T1546.004 | iron-warriors 101015 (+ package-manager filter) |
| 101107 | Local account discovery | T1087.001 | iron-warriors 101000 |
| 101108 | Binary executed from a writable/user dir | T1204.002, T1036.005 | white-scars 100906 |
| 101109 | Systemd unit written by a temp-dir binary | T1543.002 | white-scars 100904 |

The rules use the audit keys the lab already ships (`iw_*`, `mal_*`); the matching auditd
rules are in [telemetry/auditd/](telemetry/auditd/).

## Usage

```bash
make setup      # venv + pySigma
make validate   # lint
make test       # pytest
make build      # regenerate dist/ and docs/COVERAGE.md
```

### Adding a rule

1. `rules/<product>/<service>/<name>.yml`: a Sigma rule with `author: "@alex_mh …"`, an
   `attack.tNNNN` tag, `falsepositives`, and a `wazuh:` block (`id` from 101100–101199,
   optional `level` and `description` with `$(field)` placeholders).
2. `tests/events/<name>.yml` with at least one `true_positives` and one
   `true_negatives` entry. A good negative is a realistic look-alike, such as sudo reading
   /etc/shadow.
3. `make all`, then commit the rule, the tests, and the regenerated `dist/` together.

## Roadmap

- [x] **Phase 1:** pipeline, converter, validator, CI, first 10 rules ported with tests
- [ ] **Phase 2:** port the remaining iron-warriors and white-scars rules, kor-phaeron's
      NXDOMAIN burst and white-scars' kill burst as Sigma correlation rules, and
      sharrowkyn as a custom JSON log source
- [ ] **Phase 3:** CI job that loads `dist/wazuh/` into a `wazuh/wazuh-manager` container,
      runs `wazuh-analysisd -t`, and replays raw audit lines through `wazuh-logtest`
- [ ] **Phase 4:** deploy to the live manager next to the originals, re-run the
      iron-warriors atomics, confirm the alerts match, then retire the hand-written rules
- [ ] **Phase 5:** write-up with a before/after Navigator layer
