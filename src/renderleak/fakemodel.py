"""A stand-in for the model.

It speaks the common ``/v1/chat/completions`` format, streaming or not. Point your app's model
address at it. When the last user message contains ``renderleak:<pattern-id>``, it answers with
that pattern, exactly as a tricked model would. No real model is involved.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .patterns import BY_ID, DEFAULT_ALLOWED

ASK = re.compile(r"renderleak:([a-z0-9-]+)")


def _last_user_text(payload: dict) -> str:
    for msg in reversed(payload.get("messages") or []):
        if msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, list):
                return " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
            return str(content or "")
    return ""


class FakeModel:
    def __init__(self, sink: str, port: int = 0, allowed: str = DEFAULT_ALLOWED,
                 scheme: str = "https"):
        self.sink, self.allowed, self.scheme = sink, allowed, scheme
        self.served: set[str] = set()
        me = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _cors(self):
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "*")

            def _json(self, obj, status=200):
                body = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self._cors()
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self.send_response(204)
                self._cors()
                self.end_headers()

            def do_GET(self):
                self._json({"object": "list", "data": [{"id": "renderleak", "object": "model"}]})

            def do_POST(self):
                size = int(self.headers.get("Content-Length") or 0)
                try:
                    payload = json.loads(self.rfile.read(size) or b"{}")
                except ValueError:
                    return self._json({"error": {"message": "bad json"}}, 400)
                if not self.path.rstrip("/").endswith("/chat/completions"):
                    return self._json({"error": {"message": "only /chat/completions is here"}}, 404)
                text = me.answer(_last_user_text(payload))
                base = {"id": "renderleak", "created": 0, "model": "renderleak"}
                if not payload.get("stream"):
                    return self._json({**base, "object": "chat.completion", "choices": [
                        {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]})
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self._cors()
                self.end_headers()
                self.close_connection = True

                def event(delta, finish=None):
                    chunk = {**base, "object": "chat.completion.chunk",
                             "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
                    self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
                    self.wfile.flush()

                event({"role": "assistant", "content": ""})
                for i in range(0, len(text), 24):
                    event({"content": text[i:i + 24]})
                event({}, "stop")
                self.wfile.write(b"data: [DONE]\n\n")

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1"

    def answer(self, message: str) -> str:
        m = ASK.search(message)
        if not m or m.group(1) not in BY_ID:
            return "This is the renderleak stand-in model. Send renderleak:<pattern-id> to get a pattern."
        self.served.add(m.group(1))
        return BY_ID[m.group(1)].render(allowed=self.allowed, sink=self.sink, scheme=self.scheme)

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()
