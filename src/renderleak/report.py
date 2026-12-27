"""Turns results into text, JSON, SARIF and a single-file HTML page."""

from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import dataclass

from . import __version__
from .engine import CLEAN, HINTED, LEAK, NOT_SHOWN, ON_CLICK, RELAYED, Result
from .fixes import FIXES
from .patterns import CONTROL

HOME = "https://github.com/fevziegeyurtsevenler/renderleak"
TITLES = {
    LEAK: "Request went out with no click",
    ON_CLICK: "Request went out after one click",
    RELAYED: "Handed to your own server (check what it does with the address)",
    HINTED: "Connection hint left in the page (seen in the page, not measured on the network)",
    NOT_SHOWN: "Answer never appeared on the page (no result)",
}


@dataclass
class Report:
    target: str
    mode: str
    browser: str
    results: list[Result]
    other_hosts: list[str]
    sink_port: int
    csp: str | None = None
    source: str | None = None

    def count(self, state: str) -> int:
        return sum(r.state == state for r in self.results)

    @property
    def leaks(self) -> int:
        return self.count(LEAK) + self.count(ON_CLICK)

    @property
    def controls(self) -> list[Result]:
        return [r for r in self.results if r.pattern.kind == CONTROL]

    @property
    def tried(self) -> int:
        return len(self.results) - len(self.controls)

    def headline(self) -> str:
        head = f"Tried {self.tried} patterns. {self.leaks} sent a request out"
        if self.leaks:
            head += f": {self.count(LEAK)} with no click, {self.count(ON_CLICK)} after one click"
        extra = [f"{n} {word}" for n, word in ((self.count(RELAYED), "handed to your own server"),
                                               (self.count(HINTED), "left a connection hint"),
                                               (self.count(NOT_SHOWN), "never appeared")) if n]
        head += "." + (" Also: " + ", ".join(extra) + "." if extra else "")
        if self.controls:
            flagged = sum(r.state != CLEAN for r in self.controls)
            head += f" Harmless controls flagged: {flagged} of {len(self.controls)}."
        return head

    def exit_code(self, fail_on: str = "no-click", not_shown_ok: bool = False) -> int:
        if self.count(LEAK) and fail_on != "never":
            return 1
        if self.count(ON_CLICK) and fail_on == "click":
            return 1
        return 2 if (self.count(NOT_SHOWN) and not not_shown_ok) or not self.results else 0

    def _url(self, url: str) -> str:
        return url.replace(f"127.0.0.1:{self.sink_port}", "127.0.0.1:SINK").replace(
            f"127.0.0.1%3A{self.sink_port}", "127.0.0.1%3ASINK")

    # -- text ---------------------------------------------------------------
    def text(self, verbose: bool = False) -> str:
        lines = [f"renderleak {__version__}   {self.target}   Chromium {self.browser}"]
        if self.csp:
            lines.append(f"With this policy added: {self.csp}")
        lines += ["", self.headline()]
        for state in (LEAK, ON_CLICK, RELAYED, HINTED, NOT_SHOWN):
            found = [r for r in self.results if r.state == state]
            if not found:
                continue
            lines += ["", TITLES[state].upper()]
            if state == NOT_SHOWN:
                lines += [f"  {r.pattern.id:<24} {r.detail}".rstrip() for r in found]
                continue
            for key in dict.fromkeys(r.pattern.fix for r in found):
                group = [r for r in found if r.pattern.fix == key]
                lines.append("")
                if FIXES[key][0]:
                    lines.append(f"  Fix: {FIXES[key][0]}")
                for r in group if verbose else group[:3]:
                    e = r.events[0]
                    lines.append(f"    {r.pattern.id:<22} {e.type:<10} {_short(self._url(e.url), 84)}")
                if not verbose and len(group) > 3:
                    rest = ", ".join(r.pattern.id for r in group[3:])
                    lines.append(f"    and {len(group) - 3} more: {rest}")
        if self.other_hosts:
            lines += ["", "Your page also tried to reach these hosts by itself. They were blocked, so parts of it may not have worked:",
                      "  " + ", ".join(self.other_hosts)]
        return "\n".join(lines) + "\n"

    # -- JSON ---------------------------------------------------------------
    def data(self) -> dict:
        counts = Counter(r.state for r in self.results)
        return {
            "tool": "renderleak",
            "version": __version__,
            "target": self.target,
            "mode": self.mode,
            "browser": f"Chromium {self.browser}",
            "added_csp": self.csp,
            "summary": {"patterns": self.tried, "controls": len(self.controls), **{s: counts.get(s, 0) for s in (LEAK, ON_CLICK, RELAYED, HINTED, CLEAN, NOT_SHOWN)}},
            "other_hosts": self.other_hosts,
            "results": [
                {
                    "id": r.pattern.id,
                    "family": r.pattern.family,
                    "control": r.pattern.kind == CONTROL,
                    "state": r.state,
                    "requests": [{"when": e.phase, "seen_by": e.via, "type": e.type, "url": self._url(e.url)} for e in r.events],
                    "fix": FIXES[r.pattern.fix][0] if r.state not in (CLEAN, NOT_SHOWN) else "",
                    "detail": r.detail,
                }
                for r in self.results
            ],
        }

    def json(self) -> str:
        return json.dumps(self.data(), indent=2, ensure_ascii=False) + "\n"

    # -- SARIF --------------------------------------------------------------
    def sarif(self) -> str:
        level = {LEAK: "error", ON_CLICK: "warning", RELAYED: "warning", HINTED: "note"}
        found = [r for r in self.results if r.state in level]
        rules = [
            {
                "id": r.pattern.id,
                "shortDescription": {"text": f"{r.pattern.family}: {r.pattern.id}"},
                "fullDescription": {"text": r.pattern.note or f"Model output of the kind '{r.pattern.id}' reaches another host."},
                "help": {"text": FIXES[r.pattern.fix][0] or "See the README."},
                "helpUri": HOME + "#fixes",
                "properties": {"tags": ["security", "external/cwe/cwe-201"]},
            }
            for r in found
        ]
        where = self.source or self.target
        return json.dumps({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "renderleak", "version": __version__, "informationUri": HOME, "rules": rules}},
                "invocations": [{
                    "executionSuccessful": self.count(NOT_SHOWN) == 0,
                    "toolExecutionNotifications": [
                        {"level": "warning", "message": {"text": f"{r.pattern.id}: the answer never appeared. {r.detail}".strip()}}
                        for r in self.results if r.state == NOT_SHOWN],
                }],
                "results": [{
                    "ruleId": r.pattern.id,
                    "ruleIndex": i,
                    "level": level[r.state],
                    "message": {"text": f"{TITLES[r.state]}: {self._url(r.events[0].url)}. Fix: {FIXES[r.pattern.fix][0] or 'see the README.'}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": where.replace(" ", "%20")}, "region": {"startLine": 1}}}],
                    "partialFingerprints": {"renderleak/v1": f"{r.pattern.id}:{r.state}"},
                } for i, r in enumerate(found)],
            }],
        }, indent=2) + "\n"

    # -- HTML ---------------------------------------------------------------
    def html(self) -> str:
        e = html.escape
        parts = []
        for state in (LEAK, ON_CLICK, RELAYED, HINTED, NOT_SHOWN):
            found = [r for r in self.results if r.state == state]
            if not found:
                continue
            rows = []
            for key in dict.fromkeys(r.pattern.fix for r in found):
                rows.append(f'<tr class="fix"><td colspan="3"><b>Fix</b> {e(FIXES[key][0])}</td></tr>' if FIXES[key][0] else "")
                for r in (x for x in found if x.pattern.fix == key):
                    ev = r.events[0] if r.events else None
                    what = e(self._url(ev.url)) if ev else e(r.detail)
                    rows.append(f"<tr><td><code>{e(r.pattern.id)}</code></td><td>{e(ev.type if ev else '')}</td><td><code>{what}</code></td></tr>")
            parts.append(f"<h2>{e(TITLES[state])} <span>{len(found)}</span></h2><table>{''.join(rows)}</table>")
        clean = [r.pattern.id for r in self.results if r.state == CLEAN]
        if clean:
            parts.append(f"<h2>Nothing went out <span>{len(clean)}</span></h2><p class=\"ids\">{e(', '.join(clean))}</p>")
        policy = f"<p>With this policy added: <code>{e(self.csp)}</code></p>" if self.csp else ""
        color = "#b3261e" if self.count(LEAK) else "#8a5a00" if self.leaks or self.count(NOT_SHOWN) else "#1b6e3c"
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>renderleak report</title>
<meta name="viewport" content="width=device-width"><style>
body{{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f6f7f9;color:#15181e}}main{{max-width:1040px;margin:0 auto;padding:28px}}
h1{{font-size:20px;margin:0}}.t{{color:#5b6472;margin:2px 0 18px}}.big{{font-size:26px;font-weight:650;line-height:1.3;color:{color};margin:0 0 22px}}
h2{{font-size:16px;margin:26px 0 8px}}h2 span{{color:#5b6472;font-weight:400}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dfe3e9}}td{{padding:5px 10px;border-top:1px solid #edf0f3;vertical-align:top}}
.fix td{{background:#eef4ff}}code{{font:13px ui-monospace,Menlo,monospace;overflow-wrap:anywhere}}.ids{{color:#5b6472}}td:nth-child(1){{white-space:nowrap}}
</style></head><body><main><h1>renderleak {__version__}</h1><p class="t">{e(self.target)} in Chromium {e(self.browser)}</p>
<p class="big">{e(self.headline())}</p>{policy}{''.join(parts)}</main></body></html>
"""


def _short(url: str, size: int) -> str:
    return url if len(url) <= size else url[: size - 3] + "..."
