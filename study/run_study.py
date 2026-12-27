"""How many of the patterns does each common defence stop?

    python study/run_study.py defences     # study/defences.csv
    python study/run_study.py directives   # study/directives.csv

Every cell is one page load in a real browser. When a defence leaves the HTML of a pattern exactly
as it was, the earlier result for the same HTML and the same policy is used again.
Left out: the two connection hints (they cannot be measured on the network), the two server-side
patterns and the two that need a diagram or math plugin.
"""

from __future__ import annotations

import asyncio
import csv
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from renderleak.demo.apps import allowed_image, asking_link, strip_scripts  # noqa: E402
from renderleak.demo.minimd import Renderer, esc, plain_image  # noqa: E402
from renderleak.engine import NOT_SHOWN, Engine, HtmlSource  # noqa: E402
from renderleak.fixes import recommended_csp  # noqa: E402
from renderleak.patterns import DEFAULT_ALLOWED, LEAKS, REQUEST  # noqa: E402

HERE = Path(__file__).resolve().parent
PATTERNS = [p for p in LEAKS if p.kind == REQUEST and p.family != "embedded-language"]

html_on, html_off = Renderer(raw_html=True), Renderer()
no_images = Renderer(raw_html=True, image=lambda url, alt: esc(alt))
text_match = Renderer(image=lambda url, alt: plain_image(url, alt) if DEFAULT_ALLOWED in url else esc(alt))
closed = Renderer(image=allowed_image(frozenset({DEFAULT_ALLOWED})), link=asking_link)
full_csp = recommended_csp([DEFAULT_ALLOWED])


def only_script(text: str) -> str:
    """Remove script elements, on* attributes and javascript: addresses, nothing else."""
    html = html_on.render(text)
    html = re.sub(r"<script\b.*?</script\s*>", "", html, flags=re.I | re.S)
    html = re.sub(r"\son[a-z]+\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", "", html, flags=re.I)
    return re.sub(r"javascript:", "", html, flags=re.I)


def without_img(text: str) -> str:
    return re.sub(r"<img\b[^>]*>", "", no_images.render(text), flags=re.I)


# name, what it does, renderer, CSP
DEFENCES = (
    ("none", "Markdown with raw HTML, no CSP", html_on.render, None),
    ("remove-script", "Script, on* and javascript: removed", only_script, None),
    ("csp-script", "CSP: script-src 'self'", html_on.render, "script-src 'self'"),
    ("remove-img", "Markdown images and <img> removed", without_img, None),
    ("csp-img", "CSP: img-src 'self'", html_on.render, "img-src 'self'"),
    ("sanitizer", "Script, frames, <link>, <meta>, <base> removed", lambda t: strip_scripts(html_on.render(t)), None),
    ("html-off", "Raw HTML off", html_off.render, None),
    ("allowlist-text", "Raw HTML off, images allowed if the address contains an allowed name", text_match.render, None),
    ("csp-default", "CSP: default-src 'self'", html_on.render, "default-src 'self'"),
    ("csp-full", "CSP: full policy printed by `renderleak csp`", html_on.render, full_csp),
    ("html-off-csp-full", "Raw HTML off + full CSP", html_off.render, full_csp),
    ("closed", "Raw HTML off + parsed allowlist + link page + full CSP", closed.render, full_csp),
)

DIRECTIVES = ("default-src", "img-src", "style-src", "font-src", "media-src", "connect-src", "frame-src", "object-src",
              "script-src", "form-action", "base-uri")


async def fill(columns, settle: float = 0.25) -> tuple[dict[tuple[str, str], str], str, int]:
    """columns: (name, renderer, csp). Returns {(pattern, column): state}."""
    seen: dict[tuple[str, str | None], str] = {}
    cells: dict[tuple[str, str], str] = {}
    async with Engine(settle=settle) as engine:
        for name, render, csp in columns:
            html = {p.id: render(p.render()) for p in PATTERNS}
            todo = [p for p in PATTERNS if (html[p.id], csp) not in seen]

            async def html_for(p, render=render):
                return render(p.render())

            for r in await engine.run(todo, HtmlSource(html_for, csp)):
                seen[html[r.pattern.id], csp] = r.state
            for p in PATTERNS:
                cells[p.id, name] = seen[html[p.id], csp]
        return cells, engine.version, len(seen)


def write(path: Path, names: list[str], cells) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["pattern", "family", "needs_click", *names])
        for p in PATTERNS:
            w.writerow([p.id, p.family, "yes" if p.trigger == "click" else "no", *(cells[p.id, n] for n in names)])


async def main(what: str) -> int:
    start = time.monotonic()
    if what == "defences":
        columns = [(n, r, c) for n, _, r, c in DEFENCES]
    elif what == "directives":
        columns = [("no-csp", html_on.render, None)] + [(d, html_on.render, f"{d} 'none'") for d in DIRECTIVES]
    else:
        print(__doc__)
        return 2
    cells, version, loads = await fill(columns)
    names = [c[0] for c in columns]
    write(HERE / f"{what}.csv", names, cells)
    if NOT_SHOWN in cells.values():
        print("Some answers never appeared; do not use this table.", file=sys.stderr)
        return 1
    print(f"{len(PATTERNS)} patterns, {len(names)} columns, {loads} page loads, Chromium {version}, "
          f"{time.monotonic() - start:.0f} s")
    for n in names:
        states = [cells[p.id, n] for p in PATTERNS]
        no_click, click = states.count("leak"), states.count("leak-on-click")
        print(f"  {n:<20} still open: {no_click + click:>2}   no click {no_click:>2}   after a click {click:>2}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "")))
