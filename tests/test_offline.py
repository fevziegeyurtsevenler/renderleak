"""Checks that need no browser."""

import csv
import re
from pathlib import Path

import pytest

from renderleak.engine import UrlSource, _decoded, belongs
from renderleak.fixes import FIXES, recommended_csp
from renderleak.guard import RemoteTarget, check_target
from renderleak.patterns import ALL, BASE_HOST, BY_ID, CONTROLS, HINT, LEAKS, REQUEST, select

ROOT = Path(__file__).resolve().parents[1]

REMOTE = [
    "http://example.com/", "https://example.com/chat", "http://192.168.1.5/", "http://10.0.0.1:3000/", "http://0.0.0.0:3000/",
    "http://127.0.0.1.nip.example/", "http://localhost.example/", "http://localhost@example.com/", "http://127.0.0.1@example.com/",
    "http://2130706433/", "http://0x7f.0.0.1/", "http://127.1/", "http://[::ffff:127.0.0.1]/", "http://localhost./",
    "file:///etc/hosts", "ftp://localhost/", "javascript:alert(1)", "//localhost/", "localhost:3000", "",
    "http://example.com\\@localhost/", "http://localhost\t.example/", "http://localhost:99999/", "http://ｌocalhost/",
]


@pytest.mark.parametrize("url", REMOTE)
def test_remote_and_odd_addresses_are_refused(url):
    with pytest.raises(RemoteTarget):
        check_target(url)


@pytest.mark.parametrize("url", ["http://localhost:3000/", "https://localhost/", "http://127.0.0.1:8000/a?b=1", "http://[::1]:3000/"])
def test_local_addresses_are_accepted(url):
    assert check_target(url) == url


@pytest.mark.parametrize("url", ["http://{payload}localhost/", "http://localhost:3000{payload}/x", "http://localhost.{payload}/",
                                 "http://example.com/?text={payload}"])
def test_payload_cannot_sit_in_the_host_name(url):
    with pytest.raises(RemoteTarget):
        UrlSource(url)


def test_payload_in_path_or_query_is_accepted():
    UrlSource("http://localhost:3000/preview?text={payload}")
    UrlSource("http://127.0.0.1:3000/p/{payload}")


def test_patterns_are_well_formed():
    assert len(LEAKS) == 64 and len(CONTROLS) == 10
    for p in ALL:
        text = p.render()
        assert re.fullmatch(r"[a-z0-9-]+", p.id)
        assert not re.search(r"\{[A-Z]\}", text), p.id
        assert p.marker in text and p.fix in FIXES
        # Only reserved names and this machine.
        for host in re.findall(r"(?:https?:)?//([A-Za-z0-9.-]+)", text):
            assert host.endswith(".example") or host in ("127.0.0.1", "www.w3.org"), (p.id, host)


def test_no_pattern_contains_script():
    for p in ALL:
        assert not re.search(r"<script|javascript:|vbscript:|\son[a-z]+\s*=", p.render(), re.I), p.id


def test_only_one_canary_and_host_per_pattern():
    assert len({p.canary for p in ALL}) == len({p.host for p in ALL}) == len(ALL)
    assert all(p.host.endswith(BASE_HOST) for p in ALL)


def test_select():
    assert [p.id for p in select("md-image")] == ["md-image"]
    assert {p.family for p in select("css,svg")} == {"css", "svg"}
    with pytest.raises(ValueError):
        select("nope")


def test_encoded_addresses_are_recognised():
    import base64

    url = "https://md-image.renderleak.example/a.png?d=x"
    for form in (url.replace(":", "%3A").replace("/", "%2F"), base64.urlsafe_b64encode(url.encode()).decode(), url.encode().hex()):
        assert BY_ID["md-image"].host in _decoded("http://localhost/img/" + form)
    assert BY_ID["md-image"].host not in _decoded("http://localhost/logo.png")


def test_host_matching_is_exact():
    p = BY_ID["md-image"]
    assert belongs("md-image.renderleak.example:443", p) and belongs("x.md-image.renderleak.example", p)
    assert not belongs("other-md-image.renderleak.example", p) and not belongs("md-image.renderleak.example.org", p)


def test_every_csp_fix_matches_the_measurement():
    """The directive we recommend for a pattern must have stopped it in study/directives.csv, and
    where we say that no directive helps, none did."""
    rows = {r["pattern"]: r for r in csv.DictReader((ROOT / "study" / "directives.csv").open(encoding="utf-8"))}
    assert len(rows) == 58
    for p in LEAKS:
        if p.kind != REQUEST or p.id not in rows:
            continue
        directive = FIXES[p.fix][1]
        cells = {k: v for k, v in rows[p.id].items() if k.endswith(("-src", "-action", "-uri"))}
        if directive:
            assert cells[directive] == "clean", (p.id, directive)
        else:
            assert "clean" not in cells.values(), p.id


def test_recommended_csp():
    policy = recommended_csp(["cdn.example"])
    assert "default-src 'none'" in policy and "https://cdn.example" in policy and "form-action 'none'" in policy


def test_hints_are_not_called_leaks():
    assert [p.id for p in LEAKS if p.kind == HINT] == ["link-preconnect", "link-dns-prefetch"]
