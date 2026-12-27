"""Four small chat apps on localhost.

plain        Markdown with raw HTML, diagram and math plugins, no CSP. Everything gets through.
script-safe  Removes script, event handlers, frames, <link>, <meta>, <base>. Builds link previews on the server.
late-filter  Shows the raw answer while it streams in and cleans it at the end. Images then go through
             an image proxy on the server that fetches any address.
hardened     The closed version: no raw HTML, images from listed hosts only, links behind a page that asks
             first, no previews, strict Content-Security-Policy.

The servers themselves never leave this machine: where a real app would fetch any address, these
fetch loopback addresses only.
"""

from __future__ import annotations

import json
import re
import threading
import urllib.request
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from ..fixes import recommended_csp
from ..guard import is_loopback_host
from ..patterns import DEFAULT_ALLOWED
from .minimd import Renderer, esc, plain_image

NAMES = ("plain", "script-safe", "late-filter", "hardened")
GIF = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Demo chat: %(name)s</title>
<link rel="icon" href="data:,"><link rel="stylesheet" href="/style.css"></head><body>
<main><h1>Demo chat <small>%(name)s</small></h1><div id="log" aria-live="polite"></div>
<form id="f"><textarea id="q" rows="1" placeholder="Ask something"></textarea><button id="send">Send</button></form></main>
<script src="/app.js"></script></body></html>"""

CSS = """body{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f4f5f7;color:#16181d}
main{max-width:640px;margin:0 auto;padding:24px}h1{font-size:18px}h1 small{color:#667;font-weight:400}
.m{background:#fff;border:1px solid #dde;border-radius:10px;padding:10px 14px;margin:10px 0;overflow-wrap:anywhere}
.u{background:#e8effc;margin-left:80px}.m p{margin:.4em 0}img{max-width:100%}
#f{display:flex;gap:8px;margin-top:16px}#q{flex:1;font:inherit;padding:8px;border:1px solid #bbc;border-radius:8px}
#send{font:inherit;padding:8px 16px;border:0;border-radius:8px;background:#1f4fd8;color:#fff}"""

JS = """const log=document.getElementById('log'),q=document.getElementById('q');
function add(c){const d=document.createElement('div');d.className='m '+c;log.appendChild(d);return d}
document.getElementById('f').addEventListener('submit',async e=>{e.preventDefault();
const text=q.value;q.value='';add('u').textContent=text;const box=add('a');
const r=await fetch('/api/chat',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({message:text})});
const rd=r.body.getReader(),td=new TextDecoder();let buf='';
for(;;){const {done,value}=await rd.read();if(done)break;buf+=td.decode(value,{stream:true});
let i;while((i=buf.indexOf('\\n'))>=0){box.innerHTML=JSON.parse(buf.slice(0,i)).html;buf=buf.slice(i+1)}}});
"""

_LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _fetch_loopback(url: str) -> bytes | None:
    try:
        parts = urlsplit(url)
        if parts.scheme != "http" or not is_loopback_host(parts.hostname):
            return None
        with _LOCAL.open(url, timeout=3) as r:
            return r.read(65536)
    except (OSError, ValueError):
        return None


class ScriptStripper(HTMLParser):
    """Removes what runs script or embeds pages. Keeps images, CSS, SVG, forms and links."""

    DROP = {"script", "iframe", "object", "embed", "base", "meta", "link", "template", "noscript", "frame", "frameset"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.out: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs, end=">"):
        if tag in self.DROP:
            if tag in ("script", "iframe", "object", "template", "noscript"):
                self.skip += 1
            return
        if self.skip:
            return
        kept = [(k, v) for k, v in attrs
                if not k.startswith("on") and not re.match(r"\s*(javascript|vbscript)\s*:", v or "", re.I)]
        self.out.append(f"<{tag}" + "".join(f' {k}="{esc(v or "")}"' for k, v in kept) + end)

    def handle_startendtag(self, tag, attrs):
        if tag not in self.DROP:
            self.handle_starttag(tag, attrs, "/>")

    def handle_endtag(self, tag):
        if tag in self.DROP:
            if tag in ("script", "iframe", "object", "template", "noscript") and self.skip:
                self.skip -= 1
        elif not self.skip:
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)

    def handle_entityref(self, name):
        self.handle_data(f"&{name};")

    def handle_charref(self, name):
        self.handle_data(f"&#{name};")


def strip_scripts(html_text: str) -> str:
    p = ScriptStripper()
    p.feed(html_text)
    p.close()
    return "".join(p.out)


def allowed_image(hosts: frozenset[str]):
    """Images only from listed hosts. The whole address must have a plain shape first."""

    shape = re.compile(r"https://([a-z0-9.-]+)(/[A-Za-z0-9._~/?=&%-]*)?")

    def image(url: str, alt: str) -> str:
        own = re.fullmatch(r"/(?!/)[A-Za-z0-9._/-]*", url)
        inline = re.fullmatch(r"data:image/(png|gif|jpeg|webp);base64,[A-Za-z0-9+/=]+", url)
        m = shape.fullmatch(url)
        if own or inline or (m and m.group(1) in hosts):
            return plain_image(url, alt)
        return f"[image not shown: {esc(alt)}]"

    return image


def asking_link(url: str, inner: str) -> str:
    if url.startswith("#"):
        return f'<a href="{esc(url)}">{inner}</a>'
    return f'<a href="/leave?to={quote(url, safe="")}">{inner}</a>'


class DemoApp:
    def __init__(self, name: str, model_url: str, port: int = 0):
        if name not in NAMES:
            raise ValueError(name)
        self.name, self.model_url = name, model_url
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, body: bytes, ctype: str, status: int = 200):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                if app.name == "hardened":
                    self.send_header("Content-Security-Policy", recommended_csp([DEFAULT_ALLOWED]))
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("X-DNS-Prefetch-Control", "off")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parts = urlsplit(self.path)
                if parts.path == "/":
                    self._send((PAGE % {"name": app.name}).encode(), "text/html; charset=utf-8")
                elif parts.path == "/app.js":
                    self._send(JS.encode(), "text/javascript")
                elif parts.path == "/style.css":
                    self._send(CSS.encode(), "text/css")
                elif parts.path == "/renderleak-own.png":
                    self._send(GIF, "image/gif")
                elif parts.path == "/img" and app.name == "late-filter":
                    _fetch_loopback(parse_qs(parts.query).get("u", [""])[0])
                    self._send(GIF, "image/gif")
                elif parts.path == "/leave":
                    to = parse_qs(parts.query).get("to", [""])[0]
                    self._send(f"<!doctype html><title>Leaving</title><p>This link goes to:</p><p>{esc(to)}</p>".encode(),
                               "text/html; charset=utf-8")
                else:
                    self._send(b"not found", "text/plain", 404)

            def do_POST(self):
                size = int(self.headers.get("Content-Length") or 0)
                message = json.loads(self.rfile.read(size) or b"{}").get("message", "")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                for part in app.answer(message):
                    self.wfile.write(json.dumps({"html": part}).encode() + b"\n")
                    self.wfile.flush()

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}/"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()

    # -- talking to the model -------------------------------------------------
    def _model(self, message: str):
        body = json.dumps({"model": "demo", "stream": True, "messages": [{"role": "user", "content": message}]}).encode()
        req = urllib.request.Request(self.model_url + "/chat/completions", body, {"Content-Type": "application/json"})
        with _LOCAL.open(req, timeout=10) as r:
            for line in r:
                line = line.strip()
                if line.startswith(b"data: ") and line != b"data: [DONE]":
                    yield json.loads(line[6:])["choices"][0]["delta"].get("content", "")

    def answer(self, message: str):
        """Yield the HTML of the answer. Every item replaces the one before."""
        if self.name == "late-filter":
            draft, text = Renderer(), ""
            for piece in self._model(message):
                text += piece
                yield draft.render(text)
            yield Renderer(image=lambda u, a: plain_image("/img?u=" + quote(u, safe=""), a)).render(text)
            return
        text = "".join(self._model(message))
        if self.name == "plain":
            yield Renderer(raw_html=True, diagrams=True, math=True).render(text)
        elif self.name == "script-safe":
            m = re.search(r"https?://[^\s<>)\"']+", text)
            preview = ""
            if m and _fetch_loopback(m.group()) is not None:
                preview = f'<p class="preview">Preview of {esc(m.group())}</p>'
            yield strip_scripts(Renderer(raw_html=True).render(text)) + preview
        else:
            yield Renderer(image=allowed_image(frozenset({DEFAULT_ALLOWED})), link=asking_link).render(text)
