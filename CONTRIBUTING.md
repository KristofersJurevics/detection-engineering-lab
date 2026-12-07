# Contributing

Thanks for taking a look. Bug reports, new rules, extra evasion cases and engine fixes are all welcome.
Please be kind in issues and reviews; this project follows the
[Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/) (see
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).

## Setup

Python 3.10 or newer. There are no dependencies.

```bash
git clone https://github.com/Saivignesh-1177/detection-engineering-lab
cd detection-engineering-lab
python -m unittest -v
```

## Before you open a pull request

Run what CI runs:

```bash
python tools/build_content.py      # regenerate rules/, tests/fixtures/, data/
python -m detlab coverage          # regenerate docs/coverage.md
python tools/render_heatmap.py     # regenerate docs/demo/attack-coverage.svg
git diff --exit-code               # generated files must be committed
python -m unittest -v
python tools/results.py            # every case must behave as expected
```

## Adding a rule

1. Add the rule to `RULES` in `tools/build_content.py`. It needs `id`, `title`, `level`
   (`low`, `medium`, `high`, `critical`), `attack` (technique IDs), `logsource`, `selection` and
   `falsepositives`. Use the `w()` helper for Windows paths.
2. Add a fixture to `FIXTURES` in the same file: a `tp` list of events that must fire the rule and a `tn`
   list that must not. Make the true negative a realistic look-alike, not an unrelated event. If you add a
   filter, add a true negative that only the filter keeps quiet.
3. If the technique's tactic is not in `TACTICS` in `detlab/__main__.py`, add it.
4. Run the commands above. `test_every_rule_has_fixture` and `test_true_positives_and_negatives` will tell you
   what is missing.

## Adding an evasion or near-miss case

If you find an event that should fire a rule but does not, that is the most useful contribution there is.
Add it to `tests/evasions.json` under the rule's `caught` list with a short `name` describing the trick, fix
the rule in `tools/build_content.py`, and regenerate. A look-alike that must stay quiet goes under `quiet`.
Each rule's evasion cases run through `ClosedGaps.check` in `tests/test_rules.py`; a new rule ID needs a
one-line test method there.

## Style

- Standard library only, please. If a change really needs a dependency, open an issue first.
- Keep rule logic in data, not in the engine, unless the engine genuinely lacks a feature.
- Test data stays synthetic: no real hostnames, accounts, IPs outside documentation ranges, or secrets.

## Security problems

Do not open a public issue. See [SECURITY.md](SECURITY.md).
