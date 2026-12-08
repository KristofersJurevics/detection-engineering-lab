# Architecture

The lab is four small pieces: a generator that writes rules and fixtures, a matching engine, a CLI, and a
test suite that CI runs on every push. Everything is standard-library Python.

```mermaid
flowchart LR
  gen["tools/build_content.py<br/>rules drafted in Python"] -->|writes| rules[("rules/*.json")]
  gen -->|writes| fx[("tests/fixtures/*.json<br/>TP + TN per rule")]
  gen -->|writes| day[("data/intrusion-day.jsonl<br/>synthetic, 45 events")]
  ev[("tests/evasions.json<br/>fixed bypasses + near-misses")]

  rules --> eng["detlab/engine.py<br/>load_rules, Rule.matches, run"]
  day --> cli["detlab/__main__.py<br/>hunt, coverage"]
  eng --> cli
  cli -->|alerts| out["JSON lines or text<br/>exit 1 on critical"]
  cli -->|coverage| cov["docs/coverage.md"]

  fx --> tests["tests/test_rules.py"]
  ev --> tests
  eng --> tests
  fx --> res["tools/results.py<br/>per-rule table, --bench"]
  ev --> res
  res --> heat["tools/render_heatmap.py<br/>docs/demo/attack-coverage.svg"]

  tests --> ci{{"CI: regenerate + git diff,<br/>unit tests, results, replay"}}
  heat --> ci
  cov --> ci
```

## Matching, step by step

For each rule, `run()` sorts the events by `UtcTime`, then for every event:

1. **Logsource.** Every key in `logsource` must equal the event's value (a list means any of). This is an
   exact, case-sensitive comparison, so `"product": "Windows"` does not match `"windows"`; there is a test
   for that.
2. **Selection.** At least one selection block must match. Inside a block every field must match (AND);
   the values listed for one field are OR'd. Field names may carry a modifier: `equals` (default),
   `contains`, `startswith`, `endswith`, `re`. Values and patterns are both lowercased, except that an
   `equals` on a number compares numbers.
3. **Filter.** If the filter block matches, the event is dropped. Filters are how known-good parents are
   tuned out.
4. **Threshold (optional).** Without one, each matching event is an alert. With one, matching events go
   into a sliding window per `group_by` value; the rule alerts when the window holds `count` events, or
   `count` distinct values of the `distinct` field. A list of thresholds means whichever trips first.
   Each group alerts once per run by default. A threshold may set `suppress_s`: it can then alert again
   once that many seconds have elapsed since the group's last alert from any threshold. Windows continue
   accumulating during suppression. DET-004 uses 3600 seconds for both thresholds.

Unknown modifiers raise `ValueError` when the rule loads, so a typo cannot turn into a rule that silently
never matches.

## Why rules are generated

The JSON in `rules/` is what the engine and CI consume. I draft rules in `tools/build_content.py` because
regexes such as the `-EncodedCommand` prefix matcher are easier to review in one Python file, with
comments, than as escaped strings in JSON. CI reruns the generator and fails on any diff, so the JSON and
the Python can't drift.

## Design choices and their cost

| Choice | Why | Cost |
|---|---|---|
| Own JSON format, not Sigma YAML | No YAML dependency, and the engine stays small enough to read in one sitting | Not compatible with SigmaHQ rules or pySigma |
| Load the whole log, sort by time | Threshold windows are simple and deterministic | Memory grows with the file; no streaming |
| One alert per threshold group per run by default; optional `suppress_s` re-arms | Bounds repeated alerts while allowing later sprays to fire | Continuing activity can alert once per suppression interval; state is not persisted between runs |
| Case-insensitive matching everywhere | Windows paths and command lines vary in case | Regex classes like `\S` break, because patterns are lowercased; write `[^\s]` |
| Fixtures are mandatory | A rule without a TP and TN fixture is untested | Adding a rule takes a few more minutes |
