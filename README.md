# Detection Engineering Lab: Detection-as-Code

[![ci](https://github.com/Saivignesh-1177/detection-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/detection-engineering-lab/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/Saivignesh-1177/detection-engineering-lab)](https://github.com/Saivignesh-1177/detection-engineering-lab/releases) [![license](https://img.shields.io/github/license/Saivignesh-1177/detection-engineering-lab)](LICENSE) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Detection rules written and tested like software: 9 ATT&CK-mapped rules for Windows, Linux and AWS CloudTrail,
a small Sigma-inspired engine to run them, and a CI gate that fails if any rule misses its true positive or
fires on its true negative.

<img src="docs/demo/attack-coverage.svg" width="620" alt="ATT&CK coverage: 13 techniques in 7 of 12 tactics, 58 of 58 test cases pass">

The figure is generated from the rules and test results by [`tools/render_heatmap.py`](tools/render_heatmap.py);
CI regenerates it and fails if it is out of date. Empty rows are tactics I have no rule for yet.

## Quickstart (under a minute)

Python 3.10 or newer. Standard library only, so there is nothing to install and no network access.

```bash
git clone https://github.com/Saivignesh-1177/detection-engineering-lab
cd detection-engineering-lab
python -m unittest                                            # 15 tests, every rule against its fixtures
python -m detlab hunt data/intrusion-day.jsonl --format text  # 10 alerts; exits 1 because 3 are critical
python tools/results.py --format text                         # per-rule TP / TN / evasion table
```

![Terminal recording: the test suite passes, the simulated intrusion produces 10 alerts, and the per-rule table shows 58 of 58 cases behaving as expected](docs/demo/demo.svg)

That recording is a real run of the three commands, captured by [`tools/render_demo.py`](tools/render_demo.py)
from [`docs/demo/demo.json`](docs/demo/demo.json); nothing in it is typed by hand.

Use `python3` if that is what your system calls it. Following these lines verbatim from a fresh clone on my
Windows laptop (Python 3.13) took 5.9 seconds, clone included. I also ran the CI steps on Python 3.10 in the
`python:3.10-slim` container: same results, and the generated files came out byte-identical. `hunt` without `--format text`
prints one JSON object per alert, with ATT&CK IDs and the first event time, which is what you would pipe
into something else.

## Results

Measured with `python tools/results.py`, which runs every fixture and every recorded evasion through the
engine (the unit tests check the same cases, this just prints them):

| Rule | Level | TP fixture (events) | TN fixture (events) | Evasions caught | Near-misses quiet |
|---|---|---|---|---|---|
| DET-001 | high | fires (1) | quiet (2) | 8/8 | 3/3 |
| DET-002 | critical | fires (1) | quiet (2) | 3/3 | 2/2 |
| DET-003 | high | fires (1) | quiet (1) | 0/0 | 0/0 |
| DET-004 | medium | fires (6) | quiet (7) | 3/3 | 1/1 |
| DET-005 | medium | fires (1) | quiet (2) | 0/0 | 0/0 |
| DET-006 | critical | fires (1) | quiet (1) | 5/5 | 2/2 |
| DET-007 | high | fires (2) | quiet (1) | 1/1 | 1/1 |
| DET-008 | high | fires (1) | quiet (2) | 9/9 | 0/0 |
| DET-009 | critical | fires (1) | quiet (2) | 2/2 | 0/0 |

58 of 58 cases behave as expected. "Evasions caught" are variants that used to slip past a rule before I
fixed it (for example `-ec` instead of `-EncodedCommand`, or a slow spray of five accounts over ten minutes).
"Near-misses" are look-alike events that must stay quiet. DET-003 and DET-005 have no evasion cases yet,
which is an open [good first issue](https://github.com/Saivignesh-1177/detection-engineering-lab/issues).

Replaying the simulated intrusion day (45 events, attack steps mixed with benign noise) gives 10 alerts:
one per rule, plus a second DET-007 for the System log being cleared after the Security log. Every rule fires
and nothing else does; the test suite asserts that.

Throughput, `python tools/results.py --bench`: the 45-event day replayed 2,000 times one day apart (90,000
events) through all 9 rules, before threshold re-arming, took 8.6 to 10.8 seconds over three runs on my Windows laptop with Python 3.13,
about 8,000 to 10,000 events per second, single-threaded, everything in memory. That is plenty for a lab and
for replaying a test dataset, and far too slow to sit in front of a production log pipeline.
With DET-004 re-arming, the same replay produces 20,000 alerts (10 per simulated day),
including each day's password spray.

## Why this exists

Most detection content I have seen is written in a SIEM console, tested once by eye against whatever data
happened to be there, and then never looked at again until it pages someone at 3am or misses an intrusion.
I wanted the opposite habit: a rule is not finished until it ships with an event that must trigger it and an
event that must not, every bypass I find becomes a permanent test case, and CI refuses a rule that breaks
either. Writing the engine myself was the point. It forced me to decide what "matches" means for
case, regex, numbers, lists and thresholds instead of trusting a backend to do it.

## What is in it

| Rule | Detects | ATT&CK | Level |
|---|---|---|---|
| DET-001 | Encoded PowerShell | T1059.001, T1027 | high |
| DET-002 | LSASS memory access (credential dumping) | T1003.001 | critical |
| DET-003 | Office app spawning a shell (malicious macro) | T1566.001, T1204.002 | high |
| DET-004 | Brute force / password spray (**threshold rule**: 5 failures / 60 s, or 5 distinct accounts / 10 min, per source IP; NTLM 4625 and Kerberos 4771) | T1110.001, T1110.003 | medium |
| DET-005 | Scheduled-task persistence | T1053.005 | medium |
| DET-006 | Shadow-copy / backup deletion, boot recovery disabled (ransomware precursor) | T1490 | critical |
| DET-007 | Security or System event log cleared | T1070.001 | high |
| DET-008 | `curl \| sh` remote script execution (Linux) | T1105, T1059.004 | high |
| DET-009 | CloudTrail stopped/deleted (AWS) | T1562.008 | critical |

The full tactic-by-technique matrix is in [`docs/coverage.md`](docs/coverage.md). It is generated, never
hand-edited, and so is the heatmap above. How the pieces fit together is in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```
tools/build_content.py ──► rules/*.json ──► detlab engine ──► alerts (JSON lines or text)
                       └─► tests/fixtures (TP + TN per rule) ──┘        ▲
tests/evasions.json (bypasses I fixed, near-misses) ─────────────────────┘ CI gate
```

### Engineering practices shown

- **Every rule has to ship with fixtures.** CI fails if a rule is missing a true-positive or true-negative event.
- **Tuned filters.** Known-good parents such as SCCM, Defender, and msiexec are filtered, and each filter has a
  true negative proving it works.
- **Stateful detections.** Sliding-window thresholds grouped by a field (optionally counting distinct values),
  alerting once per group by default, with optional suppression intervals to re-arm.
- **Required metadata.** Severity, ATT&CK mapping, and documented false positives on every rule.
- **Fail-safe parsing.** Unknown match modifiers raise an error at load time instead of silently never matching.
- **Generated files are checked.** CI regenerates the rules, fixtures, coverage table and heatmap and fails on
  any diff.

## How it compares

This is a from-scratch engine with its own JSON rule format. It is inspired by Sigma (field modifiers like
`|endswith`, a list of selection blocks meaning "any of") but it is **not Sigma-compatible**: there is no
YAML, no named selections with a `condition:` expression, no `|all` modifier, and thresholds are a field of
the rule rather than a separate correlation rule. You cannot drop a SigmaHQ rule into `rules/` and run it.

| | This lab | [Sigma](https://github.com/SigmaHQ/sigma) + [pySigma / sigma-cli](https://github.com/SigmaHQ/sigma-cli) | [Elastic detection-rules](https://github.com/elastic/detection-rules) | [Splunk security_content](https://github.com/splunk/security_content) |
|---|---|---|---|---|
| Rule format | JSON, this repo only | Sigma YAML, vendor-neutral | TOML wrapping EQL / KQL / ES\|QL queries | YAML wrapping SPL searches |
| Where rules run | Locally, over a JSON-lines file | Converted to a SIEM's query language by pySigma backends; tools such as Chainsaw or Zircolite run Sigma rules on local logs | Elastic Security | Splunk Enterprise Security |
| Testing | Mandatory TP + TN fixture per rule, plus evasion cases, in CI | Rule validation in CI; test data is not part of the rule | Unit tests and query validation in the repo | Attack datasets used to test detections |
| Rule count | 9 | Thousands, community-maintained | Large, vendor-maintained | Large, vendor-maintained |
| Dependencies | None (stdlib) | Python packages per backend | Python tooling plus an Elastic stack | Splunk |

Use those projects for real detection coverage. Use this repo to read how a rule, its tests and its engine
fit together in under 500 lines of Python, or as a starting point for teaching detection-as-code.

## When not to use it

- **As production detection.** Nine rules, tested on synthetic data, are not coverage. Use Sigma rules
  converted for your SIEM, or your vendor's maintained content.
- **On large or streaming logs.** `load_events` reads the whole file into memory and `run` sorts it.
  At roughly 10,000 events per second single-threaded, a busy day of Sysmon from one estate would take hours.
- **If you need Sigma.** If your team already writes Sigma, stay with Sigma and pySigma. Nothing here
  converts to or from it yet.

## Rule format

```json
{
  "id": "DET-004", "title": "Password spraying / brute force from one source", "level": "medium",
  "attack": ["T1110.001", "T1110.003"],
  "logsource": {"product": "windows", "EventID": [4625, 4771]},
  "selection": [{"EventID": 4625, "LogonType": [3, 8, 10]}, {"EventID": 4771}],
  "threshold": [{"count": 5, "window_s": 60, "group_by": "IpAddress", "suppress_s": 3600},
                {"count": 5, "window_s": 600, "group_by": "IpAddress", "distinct": "TargetUserName", "suppress_s": 3600}],
  "falsepositives": ["Service account with a stale password"]
}
```

Match modifiers: `equals` (default), `contains`, `startswith`, `endswith`, `re`. All of them are case-insensitive
(patterns are lowercased too, so write `[^\s]` rather than `\S` in a regex). A list means "any of": a logsource value,
the selection (a list of blocks, as in Sigma), or the threshold. A rule alerts once per group by default. A threshold with `suppress_s` may alert again once that many
seconds have passed since the group's last alert (across all thresholds in the rule).

The JSON in `rules/` and `tests/fixtures/` is generated from [`tools/build_content.py`](tools/build_content.py),
where the regexes are easier to review. Edit that file, then run `python tools/build_content.py`.
[CONTRIBUTING.md](CONTRIBUTING.md) walks through adding a rule.

## All commands

```bash
python tools/build_content.py                    # regenerate rules, fixtures, and the simulated day
python -m unittest -v                            # detection-as-code test suite
python -m detlab hunt data/intrusion-day.jsonl   # replay a simulated intrusion (JSON lines, exit 1 on critical)
python -m detlab coverage                        # rebuild docs/coverage.md
python tools/results.py [--format text] [--bench]  # per-rule results table, optional throughput run
python tools/render_heatmap.py                   # rebuild docs/demo/attack-coverage.svg
python tools/render_demo.py docs/demo/demo.json  # re-record docs/demo/demo.svg from a real run
```

`data/intrusion-day.jsonl` is **synthetic**. It contains handcrafted events that follow real Sysmon /
Security / CloudTrail field names, mixed with benign noise. Before production use, validate the rules against
real telemetry, for example from an Atomic Red Team run in an isolated lab.

## Limits

- All test data is synthetic. No rule here has been validated against real telemetry yet.
- Threshold rules without `suppress_s` alert once per group for the whole run. DET-004 re-arms after
  3600 seconds; a continuing spray can therefore alert again each hour. Suppression state lasts only
  for the current run, and the engine still loads the whole log rather than streaming it.
- The whole log is loaded into memory and sorted before matching (see "When not to use it").
- The coverage table and heatmap assign each technique one primary tactic. ATT&CK lists some techniques
  under several (T1053.005 is Execution, Persistence and Privilege Escalation).
- Rules are not Sigma and do not convert to KQL or SPL.

## Next steps

- [ ] Export rules to Sigma YAML, then to KQL / SPL via pySigma
- [ ] Validate against Atomic Red Team logs from a lab VM
- [ ] Add parent/child process correlation rules

## Contributing and security

Issues and pull requests are welcome; start with [CONTRIBUTING.md](CONTRIBUTING.md). This project follows the
[Contributor Covenant](CODE_OF_CONDUCT.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md). MIT licensed.
