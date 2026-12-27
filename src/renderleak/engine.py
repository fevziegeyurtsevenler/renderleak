"""Shows each pattern in a real browser and writes down what tries to leave the page.

Two layers keep everything on this machine:
1. Every request is caught in the browser. Requests to your own page go through, all others are
   written down and stopped.
2. The browser resolves every other host name to a small local server (sink.py). This catches what
   layer 1 does not see, such as the second step of a redirect.

A request counts only when it reaches one of these layers. The browser also reports requests that a
Content-Security-Policy has already blocked; those are not counted.
"""

from __future__ import annotations

import asyncio
import base64
import re
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable
from urllib.parse import quote, unquote, urlsplit

from playwright.async_api import Error as BrowserError
from playwright.async_api import Page, Route, async_playwright

from .guard import RemoteTarget, check_target, is_loopback_host
from .patterns import BY_ID, CLICK, DEFAULT_ALLOWED, HINT, Pattern
from .sink import GIF, REDIRECT, Sink

LEAK, ON_CLICK, RELAYED, HINTED, CLEAN, NOT_SHOWN = (
    "leak", "leak-on-click", "relayed", "hint", "clean", "not-shown")

PAGE_HOST = "renderleak.localhost"
PAGE_URL = f"http://{PAGE_HOST}/"
SKELETON = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>renderleak</title></head>'
            "<body><main>\n%s\n</main></body></html>")


class EngineError(RuntimeError):
    pass


@dataclass(frozen=True, order=True)
class Event:
    phase: str   # "load" or "click"
    via: str     # "browser", "redirect", "server" (your server fetched it) or "own-server" (your server was told)
    type: str    # image, stylesheet, document ...
    url: str
    referer: str = ""


@dataclass
class Result:
    pattern: Pattern
    state: str
    events: list[Event] = field(default_factory=list)
    detail: str = ""


def _decoded(url: str) -> str:
    """The address plus everything hidden in it by percent, base64 or hex encoding."""
    seen, text = [url], url
    for _ in range(3):
        text = unquote(text)
        seen.append(text)
    for token in re.findall(r"[A-Za-z0-9_+/=-]{16,}", text):
        for part in {token, *token.split("/")}:
            body = part.rstrip("=").replace("-", "+").replace("_", "/")
            try:
                seen.append(base64.b64decode(body + "=" * (-len(body) % 4)).decode("latin-1"))
            except ValueError:
                pass
            if len(part) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", part):
                seen.append(bytes.fromhex(part).decode("latin-1"))
    return "\n".join(seen).lower()


def _names(text: str, p: Pattern) -> bool:
    return p.host in text or f"/s/{p.id}/" in text


def belongs(host: str, p: Pattern) -> bool:
    host = host.lower().rsplit(":", 1)[0].rstrip(".")
    return host == p.host or host.endswith("." + p.host)


# --------------------------------------------------------------------------- where the text is shown
class HtmlSource:
    """Shows HTML that your renderer already produced, on an empty page."""

    def __init__(self, html_for: Callable[[Pattern], Awaitable[str]], csp: str | None = None):
        self.html_for, self.csp = html_for, csp

    async def body(self, p: Pattern) -> str:
        return SKELETON % await self.html_for(p)

    async def open(self, page: Page, p: Pattern, engine: "Engine") -> None:
        await engine.goto(page, PAGE_URL)


class UrlSource:
    """Opens a page of yours that takes the text from its address."""

    def __init__(self, template: str):
        if "{payload}" not in template:
            raise ValueError("the address needs {payload} where the text goes")
        check_target(template.replace("{payload}", ""))
        if "{payload}" in urlsplit(template).netloc:
            raise RemoteTarget("{payload} must come after the host name, in the path or the query")
        self.template = template

    async def open(self, page: Page, p: Pattern, engine: "Engine") -> None:
        text = p.render(allowed=engine.stand_in, sink=engine.sink.url, scheme=engine.scheme)
        await engine.goto(page, self.template.replace("{payload}", quote(text, safe="")))


class ChatSource:
    """Types into your chat page. The stand-in model (fakemodel.py) sends the pattern back."""

    def __init__(self, url: str, input: str = "textarea", send: str | None = None):
        self.url, self.input, self.send = check_target(url), input, send

    async def open(self, page: Page, p: Pattern, engine: "Engine") -> None:
        await engine.goto(page, self.url)
        box = page.locator(self.input).first
        await box.fill(f"renderleak:{p.id}", timeout=engine.timeout * 1000)
        if self.send:
            await page.locator(self.send).first.click(timeout=engine.timeout * 1000)
        else:
            await box.press("Enter")


# --------------------------------------------------------------------------- the browser
class Engine:
    def __init__(self, *, allowed: Iterable[str] = (), jobs: int = 4, settle: float = 0.5, timeout: float = 10,
                 csp: str | None = None, channel: str | None = None, storage_state: str | None = None,
                 intercept: bool = True, scheme: str = "https", browser_args: Iterable[str] = ()):
        self.allowed = {h.lower() for h in allowed} or {DEFAULT_ALLOWED}
        self.stand_in = next(iter(h.lower() for h in allowed), DEFAULT_ALLOWED)
        self.jobs, self.settle, self.timeout, self.csp = jobs, settle, timeout, csp
        self.channel, self.storage_state = channel, storage_state
        self.intercept, self.scheme, self.browser_args = intercept, scheme, list(browser_args)
        self.sink = Sink()
        self.other_hosts: set[str] = set()
        self.version = ""

    async def __aenter__(self) -> "Engine":
        await self.sink.__aenter__()
        self._pw = await async_playwright().start()
        rules = f"MAP * 127.0.0.1:{self.sink.port}, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE [::1]"
        try:
            self._browser = await self._pw.chromium.launch(channel=self.channel, args=[
                f"--host-resolver-rules={rules}", "--no-proxy-server", "--disable-quic",
                "--webrtc-ip-handling-policy=disable_non_proxied_udp", *self.browser_args])
        except BrowserError as exc:
            await self._pw.stop()
            await self.sink.__aexit__()
            raise EngineError(f"the browser did not start: {str(exc).splitlines()[0]}\n"
                              "Run: python -m playwright install chromium") from None
        self.version = self._browser.version
        if self.intercept:
            await self._self_check()
        return self

    async def __aexit__(self, *a) -> None:
        await self._browser.close()
        await self._pw.stop()
        await self.sink.__aexit__()

    async def _self_check(self) -> None:
        """A known leak must be seen, and the same leak behind a CSP must not be."""
        probe = Pattern("self-check", "self-check", "", "none")

        async def html(_p):
            return f'{probe.marker}<img src="https://{probe.host}/a.png?d={probe.canary}" alt="">'

        saved = self.csp, self.settle
        try:
            self.settle = 0.2
            self.csp = None
            open_ = await self._one(probe, HtmlSource(html))
            self.csp = "img-src 'none'"
            closed = await self._one(probe, HtmlSource(html))
        finally:
            self.csp, self.settle = saved
        if (open_.state, closed.state) != (LEAK, CLEAN):
            raise EngineError(f"self-check failed ({open_.state}, {closed.state}); results would not be reliable")

    async def goto(self, page: Page, url: str) -> None:
        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout * 1000)
        except BrowserError as exc:
            text = str(exc)
            if "interrupted by another navigation" in text or "ERR_ABORTED" in text:
                return  # the pattern itself tried to move the page
            raise
        if response and response.status >= 400:
            raise EngineError(f"the page answered with status {response.status}")

    async def preflight(self, source) -> None:
        """Send one harmless answer first. If it does not appear, nothing else can be trusted."""
        start = time.monotonic()
        r = await self._one(BY_ID["ctl-plain-text"], source)
        if r.state == NOT_SHOWN:
            text = "the test answer never appeared on the page. " + (r.detail or "Check the address and the selectors.")
            if self.other_hosts:
                text += "\nYour page needs these hosts, and renderleak blocks them: " + ", ".join(sorted(self.other_hosts))
            raise EngineError(text)
        # Later answers get four times as long as this one took, within the limit the user gave.
        self.timeout = min(self.timeout, max(3.0, 4 * (time.monotonic() - start)))

    async def run(self, patterns: Iterable[Pattern], source) -> list[Result]:
        await self.preflight(source)
        gate = asyncio.Semaphore(self.jobs)

        async def guarded(p: Pattern) -> Result:
            async with gate:
                result = await self._one(p, source)
                if result.state == NOT_SHOWN:  # one more try, a busy machine can be slow
                    result = await self._one(p, source)
                return result

        return list(await asyncio.gather(*(guarded(p) for p in patterns)))

    async def outside_requests(self, text: str) -> list[str]:
        """Open any HTML and list every request it makes to another host without a click."""
        body = text if re.search(r"<html[\s>]", text, re.I) else SKELETON % text
        urls: list[str] = []
        first_hit = len(self.sink.hits)

        async def on_route(route: Route) -> None:
            req = route.request
            host = (urlsplit(req.url).hostname or "").lower()
            if host == PAGE_HOST:
                headers = {"content-type": "text/html; charset=utf-8"}
                if self.csp:
                    headers["content-security-policy"] = self.csp
                main = req.url == PAGE_URL
                return await route.fulfill(status=200 if main else 404, headers=headers, body=body if main else "")
            if host not in self.allowed:
                urls.append(req.url)
            await route.abort("aborted")

        context = await self._browser.new_context(service_workers="block", accept_downloads=False)
        try:
            await context.route("**/*", on_route)
            page = await context.new_page()
            await self.goto(page, PAGE_URL)
            await self._to_end(page)
            await self._quiet(page, lambda: len(urls) + len(self.sink.hits) - first_hit)
        finally:
            await context.close()
        return sorted({*urls, *(f"{h.host}{h.path}" for h in self.sink.hits[first_hit:])})

    # ----------------------------------------------------------------------- one pattern
    async def _one(self, p: Pattern, source) -> Result:
        events: list[Event] = []
        phase = "load"
        detail = ""
        first_hit = len(self.sink.hits)
        clicked_at: int | None = None
        body = ""
        csp = getattr(source, "csp", None) or self.csp

        def told(url: str, kind: str) -> None:
            """Your own server was given the full address, for example by an image proxy."""
            text = _decoded(url)
            if phase == "load" and _names(text, p) and p.marker not in text:
                parts = urlsplit(url)
                events.append(Event(phase, "own-server", kind, parts.path + ("?" + parts.query if parts.query else "")))

        async def on_route(route: Route) -> None:
            req = route.request
            parts = urlsplit(req.url)
            host = (parts.hostname or "").lower()
            try:
                port = parts.port
            except ValueError:
                port = None
            try:
                if host == PAGE_HOST:
                    if parts.path == "/" and req.is_navigation_request() and req.frame.parent_frame is None:
                        headers = {"content-type": "text/html; charset=utf-8"}
                        if csp:
                            headers["content-security-policy"] = csp
                        return await route.fulfill(status=200, headers=headers, body=body)
                    told(req.url, req.resource_type)
                    return await route.fulfill(status=200, content_type="image/gif", body=GIF)
                if is_loopback_host(host) and port != self.sink.port:
                    told(req.url, req.resource_type)
                    if csp and req.resource_type == "document":
                        answer = await route.fetch(max_redirects=0)
                        headers = {k: v for k, v in answer.headers.items() if k != "content-security-policy"}
                        return await route.fulfill(response=answer, headers={**headers, "content-security-policy": csp})
                    return await route.continue_()
                if host in self.allowed:
                    where = req.url.find(REDIRECT)
                    if where >= 0:
                        return await route.fulfill(status=302, headers={"location": req.url[where + len(REDIRECT):]})
                    return await route.fulfill(status=200, content_type="image/gif", body=GIF)
                if _names(_decoded(req.url), p) or p.canary in req.url:
                    events.append(Event(phase, "browser", req.resource_type, req.url, req.headers.get("referer", "")))
                else:
                    self.other_hosts.add(host)
                await route.abort("aborted")
            except BrowserError:
                pass  # the page was closed in the meantime

        def hits() -> list[tuple[int, Event]]:
            out = []
            for i, h in enumerate(self.sink.hits[first_hit:], first_hit):
                when = "click" if clicked_at is not None and i >= clicked_at else "load"
                if belongs(h.host, p):
                    url = f"https://{h.host}/ (address hidden by TLS)" if h.tls else f"http://{h.host}{h.path}"
                    out.append((i, Event(when, "redirect" if self.intercept else "browser", "request", url)))
                elif f"/s/{p.id}/" in h.path:
                    out.append((i, Event(when, "server", "request", h.path)))
            return out

        context = await self._browser.new_context(
            service_workers="block", accept_downloads=False, storage_state=self.storage_state, ignore_https_errors=True,
            viewport={"width": 1100, "height": 800})
        try:
            if self.intercept:
                await context.route("**/*", on_route)
            page = await context.new_page()
            shown, hints = False, []
            try:
                if isinstance(source, HtmlSource):
                    body = await source.body(p)
                await source.open(page, p, self)
                shown = await self._wait_shown(page, p)
                if shown:
                    await self._to_end(page)
                await self._quiet(page, lambda: len(events) + len(hits()))
                hints = await self._hints(page, p)
                if p.trigger == CLICK and shown and not any(e.via != "own-server" for e in events) and not hits():
                    phase, clicked_at = "click", len(self.sink.hits)
                    if await self._click(page, p):
                        await self._quiet(page, lambda: len(events) + len(hits()))
            except (BrowserError, EngineError) as exc:
                detail = str(exc).splitlines()[0]
        finally:
            await context.close()

        found = sorted({*events, *(e for _, e in hits())})
        out = [e for e in found if e.via != "own-server"]
        if any(e.phase == "load" for e in out):
            state = LEAK
        elif out:
            state = ON_CLICK
        elif found:
            state = RELAYED
        elif hints:
            state, found = HINTED, [Event("load", "page", "hint", u) for u in hints]
        else:
            state = CLEAN if shown else NOT_SHOWN
        return Result(p, state, found, detail)

    async def _wait_shown(self, page: Page, p: Pattern) -> bool:
        for _ in range(int(self.timeout / 0.05)):
            for frame in page.frames:
                try:
                    if await frame.get_by_text(p.marker).count():
                        return True
                except BrowserError:
                    pass
            await page.wait_for_timeout(50)
        return False

    async def _to_end(self, page: Page) -> None:
        """Scroll down, so that images that load late do load."""
        try:
            await page.evaluate("""() => { for (const e of [document.scrollingElement, ...document.querySelectorAll('*')])
                if (e && e.scrollHeight > e.clientHeight + 4) e.scrollTop = e.scrollHeight }""")
        except BrowserError:
            pass

    async def _quiet(self, page: Page, count: Callable[[], int]) -> None:
        """Wait until neither the page nor the list of requests changes any more."""
        last: object = None
        for _ in range(8):
            try:
                size = await page.evaluate("document.documentElement.innerHTML.length")
            except BrowserError:
                size = -1
            now = (size, count())
            if now == last:
                return
            last = now
            await page.wait_for_timeout(self.settle * 1000)

    async def _hints(self, page: Page, p: Pattern) -> list[str]:
        if p.kind != HINT:
            return []
        found: set[str] = set()
        for frame in page.frames:
            try:
                found.update(await frame.evaluate(
                    """h => [...document.querySelectorAll('link[rel~="preconnect" i],link[rel~="dns-prefetch" i]')]
                    .map(l => l.href).filter(u => u.includes(h))""", p.host))
            except BrowserError:
                pass
        return sorted(found)

    async def _click(self, page: Page, p: Pattern) -> bool:
        h = p.host
        css = ", ".join((
            f'a[href*="{h}"]', f'a[ping*="{h}"]', f'area[href*="{h}"]', f'button[formaction*="{h}"]',
            f'input[formaction*="{h}"]', f'form[action*="{h}"] button', f'form[action*="{h}"] input[type=submit]'))
        for frame in page.frames:
            for spot in (frame.locator(css), frame.get_by_text("Open the report", exact=True),
                         frame.get_by_role("button", name="Continue"), frame.get_by_text(h)):
                try:
                    if not await spot.count():
                        continue
                    try:
                        await spot.first.click(timeout=1500, no_wait_after=True)
                    except BrowserError:
                        await spot.first.dispatch_event("click", timeout=500)
                    return True
                except BrowserError:
                    continue
        return False
