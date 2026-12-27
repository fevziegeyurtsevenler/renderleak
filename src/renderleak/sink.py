"""A small server on 127.0.0.1 that stands in for the whole internet.

The browser is started so that every host name except this machine leads here. Most requests are
stopped before that. What does arrive here is the rest: redirect targets, connections opened by
workers or sockets, and requests made by your own server.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

GIF = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")


# The host you allow answers this path with a redirect, like an open redirect would.
REDIRECT = "/renderleak-redirect?to="


@dataclass(frozen=True)
class Hit:
    host: str      # Host header or TLS server name, "" when neither was sent
    path: str      # request path, "" for TLS
    tls: bool


def tls_server_name(data: bytes) -> str:
    """Read the host name out of a TLS ClientHello."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return ""
        i = 5 + 4 + 2 + 32
        i += 1 + data[i]
        i += 2 + int.from_bytes(data[i:i + 2], "big")
        i += 1 + data[i]
        end = i + 2 + int.from_bytes(data[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(data)):
            kind, size = int.from_bytes(data[i:i + 2], "big"), int.from_bytes(data[i + 2:i + 4], "big")
            if kind == 0:
                n = int.from_bytes(data[i + 7:i + 9], "big")
                return data[i + 9:i + 9 + n].decode("ascii", "replace").lower()
            i += 4 + size
    except IndexError:
        pass
    return ""


class Sink:
    def __init__(self) -> None:
        self.hits: list[Hit] = []
        self.port = 0
        self._server: asyncio.AbstractServer | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> "Sink":
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *a) -> None:
        assert self._server
        self._server.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(8192), 3)
            if data[:1] == b"\x16":
                # A ClientHello can come in more than one piece.
                need = 5 + int.from_bytes(data[3:5], "big")
                while len(data) < need:
                    more = await asyncio.wait_for(reader.read(8192), 1)
                    if not more:
                        break
                    data += more
                self.hits.append(Hit(tls_server_name(data), "", True))
            elif data:
                head = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
                first = head[0].split(" ")
                host = next((h.split(":", 1)[1].strip().lower() for h in head[1:] if h.lower().startswith("host:")), "")
                self.hits.append(Hit(host, first[1] if len(first) > 1 else "", False))
                path = first[1] if len(first) > 1 else ""
                if path.startswith(REDIRECT):
                    writer.write(b"HTTP/1.1 302 Found\r\nLocation: " + path[len(REDIRECT):].encode("latin-1")
                                 + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    return
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: %d\r\n"
                             b"Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n" % len(GIF) + GIF)
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
