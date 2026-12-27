"""Draws docs/defences.png and docs/defences.svg from study/defences.csv. Needs matplotlib."""

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
LABELS = {
    "none": "No defence",
    "remove-script": "Script and on* removed",
    "csp-script": "CSP: script-src 'self'",
    "sanitizer": "Script, frames, <link>, <meta> removed",
    "remove-img": "All <img> removed",
    "csp-img": "CSP: img-src 'self'",
    "html-off": "Raw HTML off",
    "allowlist-text": "Raw HTML off + allowlist by text match",
    "csp-default": "CSP: default-src 'self'",
    "csp-full": "Full CSP",
    "html-off-csp-full": "Raw HTML off + full CSP",
    "closed": "All of it: HTML off, parsed allowlist,\nlink page, full CSP",
}
INK, MUTED, BLUE, ORANGE = "#191919", "#666666", "#257de0", "#f47230"

rows = list(csv.DictReader((HERE / "defences.csv").open(encoding="utf-8")))
bars = []
for key, label in LABELS.items():
    states = [r[key] for r in rows]
    bars.append((label, states.count("leak"), states.count("leak-on-click")))
bars.sort(key=lambda b: (-b[1], -b[2]))

plt.rcParams.update({"font.family": "sans-serif", "font.sans-serif": ["Helvetica Neue", "Arial", "DejaVu Sans"],
                     "svg.hashsalt": "renderleak", "svg.fonttype": "none"})
fig, ax = plt.subplots(figsize=(10, 6.3), dpi=160)
fig.subplots_adjust(left=0.34, right=0.965, top=0.80, bottom=0.07)
for i, (label, no_click, click) in enumerate(bars):
    if no_click:
        ax.barh(i, no_click, height=0.58, color=BLUE, edgecolor="white", linewidth=1.5)
        ax.text(no_click - 0.6 if no_click > 3 else no_click / 2, i, str(no_click), va="center",
                ha="right" if no_click > 3 else "center", color="white", fontsize=10.5, fontweight="bold")
    if click:
        ax.barh(i, click, left=no_click, height=0.58, color=ORANGE, edgecolor="white", linewidth=1.5)
        ax.text(no_click + click / 2, i, str(click), va="center", ha="center", color=INK, fontsize=10.5)
    if not no_click and not click:
        ax.text(0.5, i, "0", va="center", ha="left", color=INK, fontsize=11, fontweight="bold")
ax.set_yticks(range(len(bars)), [b[0] for b in bars], fontsize=10.5, color=INK)
ax.invert_yaxis()
ax.set_xlim(0, len(rows) + 1)
ax.set_xticks([])
ax.tick_params(length=0)
for side in ax.spines.values():
    side.set_visible(False)
ax.axvline(0, color="#cccccc", linewidth=1)
fig.text(0.03, 0.945, "Which fixes still let model-written text send a request out?", fontsize=15.5, fontweight="bold", color=INK)
fig.text(0.03, 0.905, f"Patterns still open, out of {len(rows)}. None of them contains script. Measured in Chromium 151.",
         fontsize=10.5, color=MUTED)
handles = [plt.Rectangle((0, 0), 1, 1, color=BLUE), plt.Rectangle((0, 0), 1, 1, color=ORANGE)]
fig.legend(handles, ["with no click", "after one click"], loc="upper left", bbox_to_anchor=(0.022, 0.885), ncols=2,
           frameon=False, fontsize=10.5, handlelength=0.9, handleheight=0.9)
out = HERE.parent / "docs"
out.mkdir(exist_ok=True)
fig.savefig(out / "defences.png", metadata={"Software": None})
fig.savefig(out / "defences.svg", metadata={"Date": None, "Creator": None})
