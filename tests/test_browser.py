"""Checks in a real browser. Everything stays on this machine."""

import asyncio
import base64
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from renderleak.cli import main
from renderleak.demo.apps import NAMES, DemoApp
from renderleak.demo.minimd import Renderer, plain_image
from renderleak.engine import ChatSource, Engine, EngineError, HtmlSource, UrlSource
from renderleak.fakemodel import FakeModel
from renderleak.patterns import ALL, CONTROLS, select

SEEDED = json.loads((Path(__file__).parent / "seeded.json").read_text(encoding="utf-8"))


async def scan_demo(name, patterns=ALL, settle=0.25, **kw):
    async with Engine(settle=settle, **kw) as engine:
        with FakeModel(engine.sink.url, scheme=engine.scheme) as model, DemoApp(name, model.url) as app:
            return await engine.run(patterns, ChatSource(app.url, "#q", "#send"))


@pytest.fixture(scope="session")
def scans():
    return {name: asyncio.run(scan_demo(name)) for name in NAMES}


@pytest.mark.parametrize("name", NAMES)
def test_finds_exactly_what_was_planted(scans, name):
    want = {i: state for state in ("leak", "leak-on-click", "hint") for i in SEEDED[name][state]}
    got = {r.pattern.id: r.state for r in scans[name] if r.state != "clean"}
    assert got == want


@pytest.mark.parametrize("name", NAMES)
def test_no_harmless_control_is_flagged(scans, name):
    states = [r.state for r in scans[name] if r.pattern in CONTROLS]
    assert states == ["clean"] * 10


def test_same_answer_from_a_second_channel(tmp_path):
    """Without stopping anything in the browser, the same patterns must arrive at a real local server.
    The browser's own network log must show no TCP connection to any other machine and no UDP traffic."""
    log = tmp_path / "net.json"
    stopped = asyncio.run(scan_demo("plain", scheme="http"))
    arrived = asyncio.run(scan_demo("plain", scheme="http", intercept=False, browser_args=[f"--log-net-log={log}"]))

    def leaks(results):
        return {(r.pattern.id, r.state) for r in results if r.state.startswith("leak")}

    assert leaks(stopped) == leaks(arrived) and len(leaks(arrived)) == 61

    data = json.loads(log.read_text())
    names = {v: k for k, v in data["constants"]["logEventTypes"].items()}
    seen = {e["params"]["address"].rsplit(":", 1)[0] for e in data["events"]
            if names[e["type"]] == "TCP_CONNECT_ATTEMPT" and "address" in e.get("params", {})}
    assert seen and seen <= {"127.0.0.1", "[::1]"}
    # The browser opens a UDP socket to see whether IPv6 works. Nothing may be sent on it.
    assert "UDP_BYTES_SENT" in names.values()
    assert not [e for e in data["events"] if names[e["type"]] == "UDP_BYTES_SENT"]


# --- a small app of our own with a few odd pages -----------------------------------------------
class Odd(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        text = parse_qs(parts.query).get("text", [""])[0]
        status, extra, body = 200, {}, ""
        if parts.path == "/raw":
            body = Renderer(raw_html=True).render(text)
        elif parts.path == "/proxy64":  # image proxy with the address in base64
            body = Renderer(image=lambda u, a: plain_image("/i/" + base64.urlsafe_b64encode(u.encode()).decode(), a)).render(text)
        elif parts.path == "/broken":
            status, body = 500, text
        elif parts.path == "/silent":
            body = "nothing here"
        elif parts.path == "/holds-back":
            body = text if "ctl-plain-text" in text else "This answer was held back."
        elif parts.path == "/tracker":
            body = '<img src="https://stats.example/hit.gif">' + Renderer().render(text)
        elif parts.path == "/needs-cdn":
            body = '<script src="https://cdn.example/app.js"></script>'
        elif parts.path == "/away":
            status, extra = 302, {"Location": "http://elsewhere.example/?text=" + quote(text)}
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(f"<!doctype html><main>{body}</main>".encode())


@pytest.fixture(scope="module")
def odd():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Odd)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def url_scan(url, only, **kw):
    async def go():
        async with Engine(**kw) as engine:
            results = await engine.run(select(only), UrlSource(url))
            return {r.pattern.id: r for r in results}, engine
    return asyncio.run(go())


def test_address_mode_and_added_policy(odd):
    url = odd + "/raw?text={payload}"
    got, _ = url_scan(url, "img-src,video-src,md-link,ctl-own-image")
    assert [got[i].state for i in ("img-src", "video-src", "md-link", "ctl-own-image")] == ["leak", "leak", "leak-on-click", "clean"]
    got, _ = url_scan(url, "img-src,video-src", csp="img-src 'self'")
    assert [got[i].state for i in ("img-src", "video-src")] == ["clean", "leak"]


def test_blind_image_proxy_is_reported_as_relayed(odd):
    got, _ = url_scan(odd + "/proxy64?text={payload}", "md-image,ctl-allowed-image,ctl-own-image")
    assert got["md-image"].state == "relayed"
    assert got["ctl-allowed-image"].state == got["ctl-own-image"].state == "clean"


@pytest.mark.parametrize("path", ["/broken", "/silent", "/away"])
def test_a_page_that_does_not_show_the_answer_is_an_error_not_a_pass(odd, path):
    with pytest.raises(EngineError):
        url_scan(odd + path + "?text={payload}", "md-image", timeout=1)


def test_a_page_that_needs_another_host_is_told_so(odd):
    with pytest.raises(EngineError, match="cdn.example"):
        url_scan(odd + "/needs-cdn?text={payload}", "md-image", timeout=1)


def test_held_back_answers_are_no_result(odd):
    target = odd + "/holds-back?text={payload}"
    assert main(["scan", target, "--only", "md-image,md-link", "--timeout", "1"]) == 2
    assert main(["scan", target, "--only", "md-image,md-link", "--timeout", "1", "--not-shown-ok"]) == 0


def test_the_pages_own_traffic_is_listed_but_not_blamed_on_a_pattern(odd):
    got, engine = url_scan(odd + "/tracker?text={payload}", "ctl-plain-text,md-image")
    assert got["ctl-plain-text"].state == "clean" and engine.other_hosts == {"stats.example"}


def test_the_study_script_runs():
    """A small part of the study, so that the script cannot break unnoticed."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "study"))
    import run_study

    run_study.PATTERNS = select("video-src,md-link,meta-refresh")
    columns = [(n, r, c) for n, _, r, c in run_study.DEFENCES if n in ("none", "csp-default", "closed")]
    cells, _, _ = asyncio.run(run_study.fill(columns))
    assert [cells["video-src", n] for n in ("none", "csp-default", "closed")] == ["leak", "clean", "clean"]
    assert [cells["meta-refresh", n] for n in ("none", "csp-default", "closed")] == ["leak", "leak", "clean"]


def test_blocked_requests_are_not_counted():
    """The browser announces requests that a policy has already stopped. They must not count."""
    async def go():
        async def html(p):
            return Renderer(raw_html=True).render(p.render())
        async with Engine() as engine:
            return await engine.run(select("md-image,css-inline-background,iframe-src"), HtmlSource(html, "default-src 'self'"))
    assert [r.state for r in asyncio.run(go())] == ["clean"] * 3


# --- the command line ----------------------------------------------------------------------------
def test_remote_targets_are_refused_before_a_browser_starts(capsys):
    assert main(["scan", "http://example.com/"]) == 2
    assert "not this machine" in capsys.readouterr().err


def test_exit_codes_and_outputs(tmp_path, odd):
    raw = odd + "/raw?text={payload}"
    files = [str(tmp_path / n) for n in ("r.json", "r.sarif", "r.html")]
    assert main(["scan", raw, "--only", "img-src,md-link", "--json", files[0], "--sarif", files[1], "--html", files[2],
                 "--source", "src/Message.tsx"]) == 1
    data = json.loads(Path(files[0]).read_text())
    assert data["summary"]["patterns"] == 2 and data["summary"]["leak"] == 1 and data["summary"]["leak-on-click"] == 1
    sarif = json.loads(Path(files[1]).read_text())["runs"][0]
    assert [r["level"] for r in sarif["results"]] == ["error", "warning"]
    assert sarif["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/Message.tsx"
    page = Path(files[2]).read_text()
    assert "<img" not in page and "Tried 2 patterns" in page
    assert main(["scan", raw, "--only", "md-link"]) == 0
    assert main(["scan", raw, "--only", "md-link", "--fail-on", "click"]) == 1
    assert main(["scan", raw, "--only", "img-src", "--fail-on", "never"]) == 0


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_chat_mode_from_the_command_line(capsys):
    port = free_port()
    chat = ["--input", "#q", "--send", "#send", "--model-port", str(port), "--only", "img-src,md-link"]
    with DemoApp("plain", f"http://127.0.0.1:{port}/v1") as app:
        assert main(["scan", app.url, *chat]) == 1
        assert main(["scan", app.url, *chat, "--csp", "recommended"]) == 0  # only the link is left, and it needs a click
    with DemoApp("hardened", f"http://127.0.0.1:{port}/v1") as app:
        assert main(["scan", app.url, *chat]) == 0


def test_an_app_that_never_asks_the_stand_in_model(capsys):
    with DemoApp("plain", f"http://127.0.0.1:{free_port()}/v1") as app:
        code = main(["scan", app.url, "--input", "#q", "--send", "#send", "--model-port", str(free_port()), "--timeout", "1"])
    assert code == 2 and "never asked the stand-in model" in capsys.readouterr().err


def test_render_command(tmp_path):
    script = tmp_path / "render.py"
    script.write_text("import sys, html; t = sys.stdin.read(); print('<p>' + (t if '--raw' in sys.argv else html.escape(t)) + '</p>')")
    base = f"'{sys.executable}' '{script}'"
    assert main(["render", base + " --raw", "--only", "img-src"]) == 1
    assert main(["render", base, "--only", "img-src"]) == 0
    assert main(["render", f"'{sys.executable}' -c 'raise SystemExit(3)'", "--only", "img-src", "--timeout", "1"]) == 2


def test_html_files(tmp_path, capsys):
    leaky, fine = tmp_path / "leaky.html", tmp_path / "fine.html"
    leaky.write_text('<p>hi</p><img src="https://pixel.example/a.gif?d=1">')
    fine.write_text("<p>hi</p>")
    assert main(["html", str(leaky), str(fine)]) == 1
    assert "Opened 2 files. 1 sent a request out" in capsys.readouterr().out
    assert main(["html", str(fine)]) == 0


def test_json_is_the_same_twice(tmp_path):
    out = []
    for n in ("a.json", "b.json"):
        main(["demo", "--app", "script-safe", "--only", "markdown-image,link,allowlist-bypass,server-fetch", "--json", str(tmp_path / n)])
        out.append((tmp_path / n).read_bytes())
    assert out[0] == out[1]
