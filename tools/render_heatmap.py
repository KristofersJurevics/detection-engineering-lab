"""Render docs/demo/attack-coverage.svg: ATT&CK tactics as columns, covered techniques as cells.

    python tools/render_heatmap.py

Cell shade = number of test cases for that technique that pass when this script runs them
(TP fixture + TN fixture + evasion and near-miss cases from tests/evasions.json), via tools/results.py.
Empty columns are tactics with no rule yet. The tactic for each technique is the same primary tactic
used in docs/coverage.md (detlab/__main__.py TACTICS). Standard library only.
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

# ATT&CK Enterprise tactics in matrix order (Reconnaissance and Resource Development are pre-compromise
# and out of scope for host and cloud-control-plane logs, so they are left off).
ORDER = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
         "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
         "Exfiltration", "Impact"]
NAMES = {
    "T1566.001": "Phishing attachment", "T1059.001": "PowerShell", "T1059.004": "Unix shell",
    "T1204.002": "Malicious file", "T1053.005": "Scheduled task", "T1027": "Obfuscated files",
    "T1070.001": "Clear Windows logs", "T1562.008": "Disable cloud logs",
    "T1003.001": "LSASS memory", "T1110.001": "Password guessing", "T1110.003": "Password spraying",
    "T1105": "Ingress tool transfer", "T1490": "Inhibit recovery",
}
# one-hue sequential ramp, light to dark; the lightest step still clears 2:1 on white
RAMP = [(3, "#84b9f3", "#0b1f3a"), (6, "#338ced", "#0b1f3a"), (10, "#1b64be", "#ffffff"), (999, "#0e3d7e", "#ffffff")]
INK, MUTED, GRID = "#1f2328", "#59636e", "#d1d9e0"


def shade(n: int) -> tuple[str, str]:
    for top, fill, text in RAMP:
        if n <= top:
            return fill, text
    return RAMP[-1][1:]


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

    col_w, cell_h, gap, left, top = 124, 64, 6, 16, 92
    depth = max(len(v) for v in by_tactic.values())
    width = left * 2 + len(ORDER) * (col_w + gap) - gap
    height = top + depth * (cell_h + gap) + 92
    ok, total = sum(r["cases_ok"] for r in rows), sum(r["cases"] for r in rows)
    covered = sum(1 for t in ORDER if by_tactic.get(t))

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="ATT&amp;CK coverage of the detection-engineering-lab rule pack">',
        "<title>ATT&amp;CK coverage: techniques per tactic, shaded by passing test cases</title>",
        '<style>text{font-family:-apple-system,"Segoe UI",Helvetica,Arial,sans-serif}</style>',
        f'<rect width="{width}" height="{height}" rx="8" fill="#ffffff" stroke="{GRID}"/>',
        f'<text x="{left}" y="30" font-size="17" font-weight="600" fill="{INK}">ATT&amp;CK coverage of the rule pack</text>',
        f'<text x="{left}" y="52" font-size="12.5" fill="{MUTED}">{len(cells)} techniques, {len(rows)} rules, '
        f'{covered} of {len(ORDER)} tactics. {ok}/{total} test cases pass. Each cell: technique, rules, passing cases.</text>',
    ]
    for i, tactic in enumerate(ORDER):
        x = left + i * (col_w + gap)
        out.append(f'<text x="{x + col_w / 2}" y="{top - 12}" font-size="11" font-weight="600" fill="{INK}" '
                   f'text-anchor="middle">{escape(tactic)}</text>')
        techs = by_tactic.get(tactic, [])
        if not techs:
            out.append(f'<rect x="{x + 0.5}" y="{top + 0.5}" width="{col_w - 1}" height="{cell_h - 1}" rx="4" '
                       f'fill="none" stroke="{GRID}" stroke-dasharray="4 3"/>')
            out.append(f'<text x="{x + col_w / 2}" y="{top + cell_h / 2 + 4}" font-size="11" fill="{MUTED}" '
                       f'text-anchor="middle">no rule yet</text>')
        for j, t in enumerate(techs):
            y = top + j * (cell_h + gap)
            c = cells[t]
            fill, ink = shade(c["ok"])
            tip = f"{t} {NAMES.get(t, '')}: {', '.join(c['rules'])}, {c['ok']}/{c['cases']} cases pass"
            out.append(f'<g><title>{escape(tip)}</title>'
                       f'<rect x="{x}" y="{y}" width="{col_w}" height="{cell_h}" rx="4" fill="{fill}"/>'
                       f'<text x="{x + 8}" y="{y + 18}" font-size="12" font-weight="600" fill="{ink}">{t}</text>'
                       f'<text x="{x + 8}" y="{y + 34}" font-size="10.5" fill="{ink}">{escape(NAMES.get(t, ""))}</text>'
                       f'<text x="{x + 8}" y="{y + 52}" font-size="10.5" fill="{ink}">'
                       f'{escape(", ".join(c["rules"]))} · {c["ok"]}/{c["cases"]}</text></g>')
    ly = height - 58
    out.append(f'<text x="{left}" y="{ly}" font-size="11.5" fill="{INK}">Passing test cases per technique</text>')
    lo = 0
    for k, (hi, fill, ink) in enumerate(RAMP):
        lx = left + 200 + k * 92
        label = f"{lo + 1}-{hi}" if hi < 999 else f"{lo + 1}+"
        out.append(f'<rect x="{lx}" y="{ly - 12}" width="26" height="16" rx="3" fill="{fill}"/>'
                   f'<text x="{lx + 32}" y="{ly + 1}" font-size="11.5" fill="{INK}">{label}</text>')
        lo = hi
    out.append(f'<text x="{left}" y="{height - 22}" font-size="11" fill="{MUTED}">Generated by tools/render_heatmap.py '
               f'from rules/*.json, tests/fixtures and tests/evasions.json. One primary tactic per technique, as in '
               f'docs/coverage.md. Synthetic test data.</text>')
    out.append("</svg>")
    dest = ROOT / "docs" / "demo" / "attack-coverage.svg"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {dest.relative_to(ROOT).as_posix()} ({len(cells)} techniques, {ok}/{total} cases pass)")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
