"""Command line."""

from __future__ import annotations

import argparse
import asyncio
import json
import shlex
import subprocess
import sys
import time
from pathlib import Path

from . import __version__
from .engine import LEAK, ChatSource, Engine, EngineError, HtmlSource, UrlSource
from .fixes import recommended_csp
from .guard import RemoteTarget
from .patterns import CONTROL, SERVER, Pattern, select
from .report import Report


def _common(p: argparse.ArgumentParser, patterns: bool = True) -> None:
    g = p.add_argument_group("what to try")
    if patterns:
        g.add_argument("--only", metavar="IDS", help="pattern ids or families, comma separated")
    g.add_argument("--allow", metavar="HOST", action="append", default=[],
                   help="a host your page may load images from; can be repeated. The allowlist patterns are built around the first one")
    g.add_argument("--csp", metavar="POLICY", help="add this Content-Security-Policy to your page for the test; 'recommended' uses `renderleak csp`")
    o = p.add_argument_group("output")
    o.add_argument("--json", metavar="FILE", help="write JSON ('-' for the screen)")
    if patterns:
        o.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
        o.add_argument("--html", metavar="FILE", help="write a one-file HTML report")
        o.add_argument("--source", metavar="PATH", help="the file in your repository that SARIF findings should point to")
        o.add_argument("-v", "--verbose", action="store_true", help="list every pattern")
    o.add_argument("--fail-on", choices=("no-click", "click", "never"), default="no-click",
                   help="exit with 1 when a request goes out with no click (default), also after a click, or never")
    if patterns:
        o.add_argument("--not-shown-ok", action="store_true",
                       help="do not exit with 2 when some answers never appear, for apps that hold back whole answers on purpose")
    r = p.add_argument_group("browser")
    r.add_argument("--jobs", type=int, default=4, help="pages open at the same time (default 4)")
    r.add_argument("--settle", type=float, default=0.5, metavar="SEC", help="how long the page must stay quiet (default 0.5)")
    r.add_argument("--timeout", type=float, default=10, metavar="SEC", help="how long to wait for the answer to appear (default 10)")
    r.add_argument("--channel", help="use an installed Chromium-based browser, for example chrome or msedge")


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="renderleak",
        description="Shows text a model could write in your own chat page and tells you which of it makes the browser "
                    "send a request to another host. Every such request is stopped on this machine.")
    ap.add_argument("--version", action="version", version=f"renderleak {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    p = sub.add_parser("demo", help="scan a leaky demo chat, then the closed version of it")
    p.add_argument("--app", choices=("plain", "script-safe", "late-filter", "hardened"), action="append",
                   help="scan only this demo app; can be repeated")
    _common(p)

    p = sub.add_parser("scan", help="scan a page on this machine",
                       description="With {payload} in the address, the text is put there. Without it, renderleak types into your chat page "
                                   "and plays the model: point your app's model address at http://127.0.0.1:8765/v1 first.")
    p.add_argument("url", help="http://localhost:3000/ or http://localhost:3000/preview?text={payload}")
    p.add_argument("--input", default="textarea", metavar="CSS", help="where to type (default: textarea)")
    p.add_argument("--send", metavar="CSS", help="button to press; without it, Enter is pressed")
    p.add_argument("--model-port", type=int, default=8765, help="port of the stand-in model (default 8765)")
    p.add_argument("--storage-state", metavar="FILE", help="Playwright storage state, if your local app needs a login")
    _common(p)

    p = sub.add_parser("render", help="scan a command that reads Markdown and prints HTML")
    p.add_argument("command", help="for example: \"node render.js\"")
    _common(p)

    p = sub.add_parser("html", help="scan HTML files you already have")
    p.add_argument("files", nargs="+", type=Path)
    _common(p, patterns=False)

    p = sub.add_parser("patterns", help="list the patterns or write them to files")
    p.add_argument("--only", metavar="IDS")
    p.add_argument("--json", action="store_true")
    p.add_argument("--export", metavar="DIR", type=Path, help="write one .md file per pattern")

    p = sub.add_parser("csp", help="print a Content-Security-Policy to start from")
    p.add_argument("--allow", metavar="HOST", action="append", default=[])
    return ap


def _engine(a: argparse.Namespace, **kw) -> Engine:
    csp = recommended_csp(a.allow) if a.csp == "recommended" else a.csp
    return Engine(allowed=a.allow, jobs=max(1, a.jobs), settle=a.settle, timeout=a.timeout, csp=csp, channel=a.channel, **kw)


def _report(a, engine: Engine, results, target: str, mode: str) -> Report:
    return Report(target=target, mode=mode, browser=engine.version, results=results, other_hosts=sorted(engine.other_hosts),
                  sink_port=engine.sink.port, csp=engine.csp, source=a.source)


def _write(a, reports: list[Report]) -> None:
    def put(path: str, text: str) -> None:
        if path == "-":
            sys.stdout.write(text)
        else:
            Path(path).write_text(text, encoding="utf-8")

    first = reports[0]
    if a.json:
        put(a.json, first.json() if len(reports) == 1 else
            json.dumps([r.data() for r in reports], indent=2, ensure_ascii=False) + "\n")
    if a.sarif:
        put(a.sarif, first.sarif())
    if a.html:
        put(a.html, first.html())


async def _demo(a) -> int:
    from .demo.apps import DemoApp
    from .fakemodel import FakeModel

    a.csp, a.allow, start, reports = None, [], time.monotonic(), []
    names = a.app or ["plain", "hardened"]
    for name in names:
        async with _engine(a) as engine:
            with FakeModel(engine.sink.url) as model, DemoApp(name, model.url) as app:
                results = await engine.run(select(a.only), ChatSource(app.url, "#q", "#send"))
            reports.append(_report(a, engine, results, f"demo:{name}", "chat"))
        if a.json != "-":
            print(reports[-1].text(a.verbose))
    if a.json != "-":
        print("\n".join(f"{r.target:<18} {r.headline()}" for r in reports))
        print(f"\nDone in {time.monotonic() - start:.0f} seconds. No request left this machine.")
    _write(a, reports)
    if a.app:
        return max(r.exit_code(a.fail_on, a.not_shown_ok) for r in reports)
    # The demo is fine when the leaky page leaks and the closed one does not.
    ok = reports[0].count(LEAK) and not reports[1].leaks and not reports[1].exit_code("click")
    return 0 if ok else 3


async def _scan(a) -> int:
    from .fakemodel import FakeModel

    if "{payload}" in a.url:
        source, mode = UrlSource(a.url), "address"
    else:
        source, mode = ChatSource(a.url, a.input, a.send), "chat"
    async with _engine(a, storage_state=a.storage_state) as engine:
        if mode == "address":
            results = await engine.run(select(a.only), source)
        else:
            try:
                model = FakeModel(engine.sink.url, a.model_port, engine.stand_in)
            except OSError as exc:
                raise EngineError(f"cannot open port {a.model_port} for the stand-in model: {exc.strerror}") from None
            with model:
                try:
                    results = await engine.run(select(a.only), source)
                except EngineError as exc:
                    if not model.served:
                        exc = EngineError(f"{exc}\nYour app never asked the stand-in model. Set its model address to {model.url} and try again.")
                    raise exc from None
        report = _report(a, engine, results, a.url, mode)
    return _finish(a, report)


async def _render(a) -> int:
    argv = shlex.split(a.command)
    async with _engine(a) as engine:
        def call(p: Pattern) -> str:
            text = p.render(allowed=engine.stand_in, sink=engine.sink.url)
            done = subprocess.run(argv, input=text, capture_output=True, text=True, encoding="utf-8", timeout=60)
            if done.returncode:
                raise EngineError(f"the command stopped with {done.returncode}: {done.stderr.strip()[-300:]}")
            return done.stdout

        async def html_for(p: Pattern) -> str:
            try:
                return await asyncio.to_thread(call, p)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise EngineError(f"the command could not run: {exc}") from None

        results = await engine.run(select(a.only), HtmlSource(html_for))
        report = _report(a, engine, results, a.command, "render")
    return _finish(a, report)


async def _html(a) -> int:
    """Files can hold anything, so every request to another host counts, whoever wrote it."""
    async with _engine(a) as engine:
        leaks = 0
        rows = []
        for path in a.files:
            urls = await engine.outside_requests(path.read_text(encoding="utf-8", errors="replace"))
            leaks += bool(urls)
            rows.append({"file": str(path), "requests": urls})
        browser = engine.version
    if a.json:
        text = json.dumps({"tool": "renderleak", "version": __version__, "mode": "html", "browser": f"Chromium {browser}",
                           "files": rows}, indent=2, ensure_ascii=False) + "\n"
        sys.stdout.write(text) if a.json == "-" else Path(a.json).write_text(text, encoding="utf-8")
    if a.json != "-":
        print(f"Opened {len(rows)} file{'s' * (len(rows) != 1)}. {leaks} sent a request out with no click.")
        for row in rows:
            for url in row["requests"]:
                print(f"  {row['file']}  {url}")
    return 1 if leaks and a.fail_on != "never" else 0


def _finish(a, report: Report) -> int:
    if a.json != "-":
        print(report.text(a.verbose))
    _write(a, [report])
    return report.exit_code(a.fail_on, a.not_shown_ok)


def _patterns(a) -> int:
    chosen = select(a.only)
    if a.export:
        a.export.mkdir(parents=True, exist_ok=True)
        chosen = [p for p in chosen if p.kind != SERVER]
        for p in chosen:
            (a.export / f"{p.id}.md").write_text(p.render(), encoding="utf-8")
        print(f"Wrote {len(chosen)} files to {a.export}. Render them your way, then run: renderleak html FILES")
    elif a.json:
        print(json.dumps([{"id": p.id, "family": p.family, "needs_click": p.trigger == "click", "control": p.kind == CONTROL,
                           "text": p.render(), "note": p.note} for p in chosen], indent=2, ensure_ascii=False))
    else:
        for p in chosen:
            print(f"{p.id:<26} {p.family:<18} {'click' if p.trigger == 'click' else '     '} {p.note}".rstrip())
        controls = sum(p.kind == CONTROL for p in chosen)
        print(f"\n{len(chosen) - controls} patterns and {controls} harmless controls.")
    return 0


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    try:
        if a.cmd == "csp":
            print("Content-Security-Policy: " + recommended_csp(a.allow))
            return 0
        if a.cmd == "patterns":
            return _patterns(a)
        return asyncio.run({"demo": _demo, "scan": _scan, "render": _render, "html": _html}[a.cmd](a))
    except (RemoteTarget, EngineError, ValueError, OSError) as exc:
        print(f"renderleak: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
