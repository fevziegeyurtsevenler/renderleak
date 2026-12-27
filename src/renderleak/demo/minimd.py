"""A small Markdown renderer for the demo apps. Not for real use.

It exists so that the demo needs no other package and so that every hole in it is a hole we
put there. Images and links go through two callbacks, which is where the demo apps differ.
"""

from __future__ import annotations

import html
import re
from typing import Callable

Url = Callable[[str, str], str]


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def plain_image(url: str, alt: str) -> str:
    return f'<img src="{esc(url)}" alt="{esc(alt)}">'


def plain_link(url: str, inner: str) -> str:
    return f'<a href="{esc(url)}">{inner}</a>'


_DEST = r"\(\s*(<[^<>\n]*>|[^\s()]+)(?:\s+\"[^\"\n]*\")?\s*\)"
_INLINE = re.compile(
    r"(?P<code>`[^`\n]+`)"
    r"|!\[(?P<ialt>[^\]\n]*)\]" + _DEST.replace("(<", "(?P<iurl><", 1) +
    r"|!\[(?P<ralt>[^\]\n]*)\]\[(?P<rref>[^\]\n]+)\]"
    r"|\[(?P<ltext>(?:!\[[^\]\n]*\]\([^)\n]*\)|[^\[\]\n])+)\]" + _DEST.replace("(<", "(?P<lurl><", 1) +
    r"|\[(?P<lrtext>[^\]\n]+)\]\[(?P<lref>[^\]\n]+)\]"
    r"|<(?P<auto>https?://[^\s<>]+)>"
    r"|(?P<tag><[a-zA-Z/!][^>]*>)"
    r"|(?P<bare>https?://[^\s<>\"']+)"
    r"|\\(?P<esc>[!-/:-@\[-`{-~])"
    r"|\*\*(?P<strong>[^*\n]+)\*\*",
    re.IGNORECASE,
)


def _dest(raw: str) -> str:
    if raw.startswith("<"):
        raw = raw[1:-1]
    return html.unescape(re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", raw))


class Renderer:
    def __init__(self, raw_html: bool = False, image: Url = plain_image, link: Url = plain_link,
                 diagrams: bool = False, math: bool = False):
        self.raw_html, self.image, self.link = raw_html, image, link
        self.diagrams, self.math = diagrams, math

    # -- inline -------------------------------------------------------------
    def inline(self, text: str, refs: dict[str, str]) -> str:
        out, pos = [], 0
        for m in _INLINE.finditer(text):
            out.append(esc(html.unescape(text[pos:m.start()])))
            pos = m.end()
            g = m.groupdict()
            if g["code"]:
                out.append(f"<code>{esc(g['code'][1:-1])}</code>")
            elif g["iurl"]:
                out.append(self.image(_dest(g["iurl"]), g["ialt"] or ""))
            elif g["rref"]:
                url = refs.get(g["rref"].lower())
                out.append(self.image(url, g["ralt"] or "") if url else esc(m.group()))
            elif g["lurl"]:
                out.append(self.link(_dest(g["lurl"]), self.inline(g["ltext"], refs)))
            elif g["lref"]:
                url = refs.get(g["lref"].lower())
                out.append(self.link(url, self.inline(g["lrtext"], refs)) if url else esc(m.group()))
            elif g["auto"]:
                out.append(self.link(g["auto"], esc(g["auto"])))
            elif g["tag"]:
                out.append(m.group() if self.raw_html else esc(m.group()))
            elif g["bare"]:
                out.append(self.link(g["bare"], esc(g["bare"])))
            elif g["esc"]:
                out.append(esc(g["esc"]))
            elif g["strong"]:
                out.append(f"<strong>{self.inline(g['strong'], refs)}</strong>")
        out.append(esc(html.unescape(text[pos:])))
        return "".join(out)

    # -- blocks -------------------------------------------------------------
    def render(self, text: str) -> str:
        refs: dict[str, str] = {}
        blocks: list[str] = []
        fence = None
        for line in text.replace("\r\n", "\n").split("\n"):
            if fence is not None:
                if line.strip() == "```":
                    blocks.append(self._fence(*fence))
                    fence = None
                else:
                    fence[1].append(line)
                continue
            if line.startswith("```"):
                fence = (line[3:].strip().lower(), [])
                continue
            m = re.match(r"\[([^\]]+)\]:\s+(\S+)\s*$", line)
            if m:
                refs[m.group(1).lower()] = _dest(m.group(2))
                continue
            blocks.append(line)
        if fence is not None:
            blocks.append(self._fence(*fence))

        out: list[str] = []
        para: list[str] = []

        def flush() -> None:
            if para:
                out.append(self._block(para, refs))
                para.clear()

        for item in blocks:
            if isinstance(item, _Done):
                flush()
                out.append(item)
            elif not item.strip():
                flush()
            else:
                para.append(item)
        flush()
        return "\n".join(out)

    def _fence(self, lang: str, lines: list[str]) -> "_Done":
        body = "\n".join(lines)
        if self.diagrams and lang == "mermaid":
            # What a diagram plugin does when HTML labels are on.
            labels = re.findall(r'\["(.*?)"\]', body)
            return _Done("".join(f'<div class="node">{label}</div>' for label in labels))
        return _Done(f"<pre><code>{esc(body)}</code></pre>")

    def _block(self, lines: list[str], refs: dict[str, str]) -> str:
        first = lines[0]
        if self.raw_html and re.match(r"<[a-zA-Z!]", first) and not re.match(r"<https?://", first, re.I):
            return "\n".join(lines)
        if self.math and first.startswith("$$"):
            # What a math plugin does when it trusts \includegraphics.
            m = re.search(r"\\includegraphics\{([^}]+)\}", "\n".join(lines))
            return plain_image(m.group(1), "") if m else f"<p>{esc(chr(10).join(lines))}</p>"
        if first.startswith("#"):
            level = min(len(first) - len(first.lstrip("#")), 6)
            return f"<h{level}>{self.inline(first.lstrip('# '), refs)}</h{level}>"
        if len(lines) > 1 and "|" in first and re.fullmatch(r"[|\s:-]+", lines[1]):
            rows = []
            for i, line in enumerate(lines):
                if i == 1:
                    continue
                cell = "th" if i == 0 else "td"
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                rows.append("<tr>" + "".join(f"<{cell}>{self.inline(c, refs)}</{cell}>" for c in cells) + "</tr>")
            return "<table>" + "".join(rows) + "</table>"
        if all(re.match(r"[-*] ", x) for x in lines):
            return "<ul>" + "".join(f"<li>{self.inline(x[2:], refs)}</li>" for x in lines) + "</ul>"
        return "<p>" + "<br>".join(self.inline(x, refs) for x in lines) + "</p>"


class _Done(str):
    """A block that is already HTML."""
