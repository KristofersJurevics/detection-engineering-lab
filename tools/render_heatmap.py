"""Render docs/demo/attack-coverage.svg: one row per ATT&CK tactic, one cell per covered technique.

    python tools/render_heatmap.py

A filled cell is a technique that at least one rule maps to. Each cell names the technique, the rules,
and how many of that technique's test cases pass when this script runs them (TP fixture, TN fixture, and
the evasion and near-miss cases in tests/evasions.json), via tools/results.py. An empty row is a tactic
with no rule yet. The tactic for each technique is the same primary tactic used in docs/coverage.md
(detlab/__main__.py TACTICS). Standard library only; the output is deterministic, so CI can diff it.
"""
import sys
from collections import defaultdict
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from detlab.__main__ import TACTICS  # noqa: E402
from results import measure  # noqa: E402

# ATT&CK Enterprise tactics in matrix order. Reconnaissance and Resource Development happen before
# compromise and are not visible in host or cloud control-plane logs, so they are left off.
ORDER = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
         "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
         "Exfiltration", "Impact"]
# short technique names that fit a cell
NAMES = {
    "T1566.001": "Phishing attachment", "T1059.001": "PowerShell", "T1059.004": "Unix shell",
    "T1204.002": "Malicious file", "T1053.005": "Scheduled task", "T1027": "Obfuscated files",
    "T1070.001": "Clear Windows logs", "T1562.008": "Disable cloud logs",
    "T1003.001": "LSASS memory", "T1110.001": "Password guessing", "T1110.003": "Password spraying",
    "T1105": "Ingress tool transfer", "T1490": "Inhibit recovery",
}
ACCENT, INK, MUTED, RULE = "#c92a2a", "#000000", "#555555", "#000000"
FONT = '"Arial Narrow","Roboto Condensed","Helvetica Neue",Arial,sans-serif'


def main() -> int:
    rows = measure()
    cells = defaultdict(lambda: {"rules": [], "cases": 0, "ok": 0})
    for r in rows:
        for t in r["attack"]:
            c = cells[t]
            c["rules"].append(r["rule"])
            c["cases"] += r["cases"]
            c["ok"] += r["cases_ok"]
    by_tactic = defaultdict(list)
    for t in sorted(cells):
        by_tactic[TACTICS.get(t.split(".")[0], "Other")].append(t)

    label_w, cell_w, cell_h, gap, pad, top = 150, 142, 56, 4, 16, 86
    per_row = max(len(v) for v in by_tactic.values())
    width = pad * 2 + label_w + per_row * (cell_w + gap)
    row_h = cell_h + 2 * gap
    height = top + len(ORDER) * row_h + 70
    ok, total = sum(r["cases_ok"] for r in rows), sum(r["cases"] for r in rows)
    covered = sum(1 for t in ORDER if by_tactic.get(t))

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="ATT&amp;CK coverage: {len(cells)} techniques in {covered} of {len(ORDER)} tactics, '
        f'{ok} of {total} test cases pass">',
        "<title>ATT&amp;CK coverage of the detection-engineering-lab rule pack</title>",
        f"<style>text{{font-family:{FONT};font-stretch:condensed}}</style>",
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" fill="#ffffff" stroke="{RULE}"/>',
        f'<text x="{pad}" y="30" font-size="18" font-weight="700" fill="{INK}">ATT&amp;CK coverage of the rule pack</text>',
        f'<text x="{pad}" y="52" font-size="14" fill="{INK}">{len(cells)} techniques · {len(rows)} rules · '
        f'{covered} of {len(ORDER)} tactics · {ok}/{total} test cases pass</text>',
        f'<text x="{pad}" y="72" font-size="12" fill="{MUTED}">Cell: technique, rules, passing cases '
        f'(TP + TN fixture + evasions + near-misses)</text>',
    ]
    y = top
    for tactic in ORDER:
        out.append(f'<line x1="{pad}" y1="{y + 0.5}" x2="{width - pad}" y2="{y + 0.5}" stroke="{RULE}" '
                   f'stroke-width="1"/>')
        techs = by_tactic.get(tactic, [])
        out.append(f'<text x="{pad}" y="{y + row_h / 2 + 5}" font-size="13" font-weight="700" '
                   f'fill="{INK if techs else MUTED}">{escape(tactic)}</text>')
        if not techs:
            out.append(f'<text x="{pad + label_w}" y="{y + row_h / 2 + 5}" font-size="13" fill="{MUTED}">'
                       f'no rule yet</text>')
        for j, t in enumerate(techs):
            x = pad + label_w + j * (cell_w + gap)
            c = cells[t]
            tip = f"{t} {NAMES.get(t, '')}: {', '.join(c['rules'])}, {c['ok']}/{c['cases']} cases pass"
            out.append(f'<g><title>{escape(tip)}</title>'
                       f'<rect x="{x}" y="{y + gap}" width="{cell_w}" height="{cell_h}" fill="{ACCENT}"/>'
                       f'<text x="{x + 7}" y="{y + gap + 19}" font-size="16" font-weight="700" fill="#ffffff">{t}</text>'
                       f'<text x="{x + 7}" y="{y + gap + 35}" font-size="13" fill="#ffffff">{escape(NAMES.get(t, ""))}</text>'
                       f'<text x="{x + 7}" y="{y + gap + 51}" font-size="13" fill="#ffffff">'
                       f'{escape(", ".join(c["rules"]))}  {c["ok"]}/{c["cases"]}</text></g>')
        y += row_h
    out.append(f'<line x1="{pad}" y1="{y + 0.5}" x2="{width - pad}" y2="{y + 0.5}" stroke="{RULE}" stroke-width="1"/>')
    out.append(f'<text x="{pad}" y="{y + 24}" font-size="12" fill="{MUTED}">Generated by tools/render_heatmap.py '
               f'from rules/*.json and the test cases.</text>')
    out.append(f'<text x="{pad}" y="{y + 40}" font-size="12" fill="{MUTED}">One primary tactic per technique, as in '
               f'docs/coverage.md. All test events are synthetic.</text>')
    out.append("</svg>")
    dest = ROOT / "docs" / "demo" / "attack-coverage.svg"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {dest.relative_to(ROOT).as_posix()} ({len(cells)} techniques, {ok}/{total} cases pass)")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
