"""Measure the rule pack by running it, and print the results table used in the README.

    python tools/results.py            # per-rule table (markdown)
    python tools/results.py --format text   # same table, aligned for a terminal
    python tools/results.py --bench    # also time the engine on a replayed log

Every number comes from running detlab.engine.run() on the fixtures in tests/, so the table can't
drift from what the tests check. Standard library only.
"""
import argparse
import json
import platform
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detlab.engine import load_events, load_rules, run  # noqa: E402


def measure() -> list[dict]:
    """One row per rule: fixture and evasion cases, and how many of them behaved as expected."""
    evasions = json.loads((ROOT / "tests" / "evasions.json").read_text(encoding="utf-8"))
    rows = []
    for rule in load_rules(ROOT / "rules"):
        fx = json.loads((ROOT / "tests" / "fixtures" / f"{rule.id}.json").read_text(encoding="utf-8"))
        ev = evasions.get(rule.id, {"caught": [], "quiet": []})
        tp_ok = bool(run([rule], fx["tp"]))
        tn_ok = run([rule], fx["tn"]) == []
        caught_ok = sum(1 for c in ev["caught"] if run([rule], c["events"]))
        quiet_ok = sum(1 for c in ev["quiet"] if not run([rule], c["events"]))
        rows.append({
            "rule": rule.id, "title": rule.spec["title"], "level": rule.spec["level"],
            "attack": rule.spec["attack"],
            "tp_events": len(fx["tp"]), "tn_events": len(fx["tn"]),
            "tp_ok": tp_ok, "tn_ok": tn_ok,
            "evasions": len(ev["caught"]), "evasions_ok": caught_ok,
            "near_misses": len(ev["quiet"]), "near_misses_ok": quiet_ok,
            "cases": 2 + len(ev["caught"]) + len(ev["quiet"]),
            "cases_ok": int(tp_ok) + int(tn_ok) + caught_ok + quiet_ok,
        })
    return rows


def bench(copies: int = 2000) -> dict:
    """Replay data/intrusion-day.jsonl `copies` times, one simulated day apart, through all rules."""
    day = load_events(ROOT / "data" / "intrusion-day.jsonl")
    events = []
    for i in range(copies):
        for e in day:
            t = datetime.fromisoformat(e["UtcTime"].replace("Z", "+00:00")) + timedelta(days=i)
            events.append({**e, "UtcTime": t.strftime("%Y-%m-%dT%H:%M:%SZ")})
    rules = load_rules(ROOT / "rules")
    t0 = time.perf_counter()
    alerts = run(rules, events)
    dt = time.perf_counter() - t0
    return {"events": len(events), "rules": len(rules), "alerts": len(alerts), "seconds": round(dt, 2),
            "events_per_s": int(len(events) / dt), "python": platform.python_version(), "os": platform.system()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--format", choices=["markdown", "text"], default="markdown")
    args = ap.parse_args()
    rows = measure()
    head = ["Rule", "Level", "TP fixture (events)", "TN fixture (events)", "Evasions caught", "Near-misses quiet"]
    table = [[r["rule"], r["level"], f"{'fires' if r['tp_ok'] else 'MISSED'} ({r['tp_events']})",
              f"{'quiet' if r['tn_ok'] else 'FIRED'} ({r['tn_events']})",
              f"{r['evasions_ok']}/{r['evasions']}", f"{r['near_misses_ok']}/{r['near_misses']}"] for r in rows]
    if args.format == "text":
        short = ["Rule", "Level", "TP", "TN", "Evasions", "Near-misses"]
        widths = [max(len(str(x)) for x in col) for col in zip(short, *table)]
        for line in [short] + table:
            print("  ".join(str(x).ljust(w) for x, w in zip(line, widths)).rstrip())
    else:
        print("| " + " | ".join(head) + " |")
        print("|" + "---|" * len(head))
        for line in table:
            print("| " + " | ".join(line) + " |")
    ok, total = sum(r["cases_ok"] for r in rows), sum(r["cases"] for r in rows)
    print(f"\n{ok}/{total} cases behave as expected across {len(rows)} rules")
    if args.bench:
        print(json.dumps(bench()))
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
