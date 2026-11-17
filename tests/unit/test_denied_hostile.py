# ruff: noqa: E501 (verbatim log lines)
"""`agentbox denied` on log lines that the agent crafts (PLAN §2.2).

The agent chooses the URL that squid logs. No line may make `denied.parse` or
`cmd_denied` raise, and only a plain ASCII host name is offered for `allow`.
"""

import argparse
import random
import re
import time
import types

import pytest
from agentbox import cli, denied

AGENT = "10.214.1.10"
ALLOW = ["example.com"]
PLAIN = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")

# The agent lines of the P5 probe run (squid 7, strict profile), verbatim.
P5_LINES = [
    '1794945402.881      1 10.214.1.10 TCP_DENIED/403 3328 GET http://a[b/ - HIER_NONE/- text/html "-"',
    '1794945402.882      0 10.214.1.10 NONE_NONE/400 3523 - .example.org:443 - HIER_NONE/- text/html "-"',
    '1794945402.883      0 10.214.1.10 NONE_NONE/400 3519 - .github.io:443 - HIER_NONE/- text/html "-"',
    '1794945402.884      0 10.214.1.10 NONE_NONE/400 3531 - http://.example.org/ - HIER_NONE/- text/html "-"',
    '1794945402.886      0 10.214.1.10 TCP_DENIED/403 3398 GET http://user＠evil.example.org/ - HIER_NONE/- text/html "-"',
    '1794945402.888      0 10.214.1.10 TCP_DENIED/403 3390 CONNECT a＠b.example.org:443 - HIER_NONE/- text/html "-"',
    "1794945442.891  40003 10.214.1.10 TCP_DENIED/403 3836 CONNECT "
    + ".".join(["a" * 60] * 4)
    + '.aaaaaaaaaaa: - HIER_NONE/- text/html "-"',
    "1794945442.893      0 10.214.1.10 TCP_DENIED/403 3832 GET http://"
    + ".".join(["a" * 60] * 4)
    + '.aaaaa - HIER_NONE/- text/html "-"',
    "1794945477.901  35007 10.214.1.10 TCP_DENIED/403 3836 CONNECT "
    + "b" * 255
    + ': - HIER_NONE/- text/html "-"',
]  # fmt: skip


def line(method: str, url: str, ts: str = "1790000000.0", ip: str = AGENT) -> str:
    return f'{ts} 0 {ip} TCP_DENIED/403 10 {method} {url} - HIER_NONE/- text/html "-"'


def run(lines):
    stats: dict = {}
    items = denied.parse(iter(lines), AGENT, ALLOW, 0.0, (), stats=stats)
    return items, stats


def test_p5_lines_do_not_raise_and_offer_nothing():
    items, stats = run(P5_LINES)
    assert stats == {"dropped": 0, "skipped": 2}  # a[b and the full-width '@' GET
    assert [d.host for d in items if d.allowable] == []
    hosts = {d.host: d for d in items}
    assert "a＠b.example.org" in hosts and "non-ASCII" in hosts["a＠b.example.org"].reason
    assert sum("cut by the log width cap" in d.reason for d in items) == 3
    for ln in P5_LINES:  # each line alone, as the probe checks
        run([ln])


def test_p5_lines_through_tail_lines(tmp_path):
    log = tmp_path / "egress.log"
    log.write_bytes(("\n".join(P5_LINES) + "\n").encode())
    items, stats = run(denied.tail_lines(log))
    assert stats["skipped"] == 2 and not any(d.allowable for d in items)


@pytest.mark.parametrize(
    "method,url,why",
    [
        ("CONNECT", ".github.io:443", "leading '.'"),
        ("GET", "http://.github.io/", "leading '.'"),
        ("CONNECT", "*.example.net:443", "hostname"),
        ("CONNECT", "exa*mple.net:443", "hostname"),
        ("CONNECT", "exa?mple.net:443", "hostname"),
        ("CONNECT", "exämple.net:443", "non-ASCII"),
        ("GET", "http://exämple.net/", "non-ASCII"),
        # KELVIN SIGN lowercases to ASCII 'k': still not offered (as sent: non-ASCII)
        ("CONNECT", "Kexample.net:443", "non-ASCII"),
        ("CONNECT", "a\x01b.example.net:443", "hostname"),
        ("CONNECT", "a\x7fb.example.net:443", "hostname"),
        ("CONNECT", "a\x1bb.example.net:443", "hostname"),
        ("CONNECT", "x" * 64 + ".example.net:443", "hostname"),
        ("GET", "http://" + ".".join(["x" * 62] * 4) + ".net/", "hostname"),  # 255 > 253
        ("CONNECT", "example.net.:443", "hostname"),
        ("CONNECT", "a..example.net:443", "hostname"),
        ("CONNECT", "-a.example.net:443", "hostname"),
        ("CONNECT", "localhost:443", "hostname"),
        ("CONNECT", "printer.local:443", "local"),
        ("CONNECT", "1.2.3.4:443", "IP"),
        ("CONNECT", "[2606:4700::1111]:443", "IP"),
        ("GET", "http://[2606:4700::1111]/", "IP"),
        ("CONNECT", "a_b.example.net:443", "hostname"),
        ("CONNECT", "example.123:443", "numeric"),
    ],
)
def test_not_offered(method, url, why):
    items, stats = run([line(method, url)])
    assert stats["skipped"] == 0
    assert len(items) == 1 and not items[0].allowable
    assert why.lower() in items[0].reason.lower()


@pytest.mark.parametrize(
    "method,url,host",
    [
        ("CONNECT", "good.example.net:443", "good.example.net"),
        ("CONNECT", "Good.Example.NET:443", "good.example.net"),
        ("GET", "http://good.example.net:8080/x?y", "good.example.net"),
        ("GET", "http://user:pw@good.example.net/", "good.example.net"),
        ("GET", "https://GOOD.example.net/", "good.example.net"),
        ("CONNECT", "x" * 63 + ".example.net:443", "x" * 63 + ".example.net"),
        ("CONNECT", "xn--bcher-kva.example:443", "xn--bcher-kva.example"),
    ],
)
def test_offered(method, url, host):
    items, _ = run([line(method, url)])
    assert [(d.host, d.allowable) for d in items] == [(host, True)]


def test_variant_of_an_offered_host_withdraws_the_offer():
    """Plain `ka.example.net` first, then the KELVIN SIGN form of the same
    lowercased host: the entry is no longer offered."""
    items, _ = run([line("CONNECT", "ka.example.net:443"), line("CONNECT", "Ka.example.net:443")])
    assert len(items) == 1 and items[0].count == 2 and not items[0].allowable


@pytest.mark.parametrize(
    "url",
    ["http://a[b/", "http://a]b/", "http://[::1/", "http://user＠evil.example.org/",
     "http://a℀b.example.org/", "http:///", "http://:80/", "http://@/"],
)  # fmt: skip
def test_unparsable_get_is_skipped_and_counted(url):
    items, stats = run([line("GET", url), line("CONNECT", "good.example.net:443")])
    assert stats["skipped"] == 1
    assert [d.host for d in items if d.allowable] == ["good.example.net"]


@pytest.mark.parametrize("ts", ["nan", "inf", "-inf", "1e300", "x", "0x10"])
def test_bad_time_stamp_skipped(ts):
    items, stats = run([line("CONNECT", "good.example.net:443", ts=ts)])
    assert items == [] and stats["skipped"] == 1


def test_connect_without_host_is_skipped():
    _items, stats = run([line("CONNECT", ":443"), line("CONNECT", "noport")])
    assert stats["skipped"] == 2


def test_other_clients_and_codes_not_counted():
    lines = [
        line("GET", "http://a[b/", ip="10.214.1.11"),
        line("GET", "http://a[b/").replace("TCP_DENIED/403", "TCP_TUNNEL/200"),
    ]
    assert run(lines) == ([], {"dropped": 0, "skipped": 0})


def _fuzz_lines(seed: int, n: int) -> list[str]:
    rnd = random.Random(seed)
    alphabet = b"[]@:/.?#%*-_ \t\x00\x01\x1b\x7f\xef\xbc\xa0" + bytes(range(0x21, 0x7F))
    out = []
    for _ in range(n):
        size = rnd.randint(0, 80)
        if rnd.random() < 0.5:
            raw = bytes(rnd.choice(alphabet) for _ in range(size))
        else:
            raw = rnd.randbytes(size)
        method = rnd.choice(["GET", "CONNECT", "POST", "-"])
        prefix = rnd.choice(["http://", "https://", "", "ftp://"]) if method != "CONNECT" else ""
        url = prefix.encode() + raw
        ln = (f"1790000000.{rnd.randint(0, 999)} 0 {AGENT} TCP_DENIED/403 10 {method} ".encode()
              + url + b' - HIER_NONE/- text/html "-"')  # fmt: skip
        out.append(ln.decode("utf-8", "replace"))  # as tail_lines decodes
    return out


@pytest.mark.parametrize("seed", range(3))
def test_fuzz_url_field_never_raises(seed):
    lines = _fuzz_lines(seed, 1500)
    items, stats = run(lines)
    assert stats["skipped"] > 0
    for d in items:
        d.as_json()
        if d.allowable:
            assert PLAIN.fullmatch(d.host), d.host
            assert denied.offer_problem(d.host) is None


def test_fuzz_raw_bytes_file_never_raises(tmp_path):
    rnd = random.Random(7)
    log = tmp_path / "egress.log"
    with log.open("wb") as fh:
        for _ in range(2000):
            url = rnd.randbytes(rnd.randint(0, 60))
            fh.write(f"1790000000.0 0 {AGENT} TCP_DENIED/403 10 GET http://".encode()
                     + url + b" - HIER_NONE/- text/html\n")  # fmt: skip
    items, stats = run(denied.tail_lines(log))
    assert all(PLAIN.fullmatch(d.host) for d in items if d.allowable)
    assert stats["skipped"] > 0


# ---------------------------------------------------------------- cmd_denied


@pytest.fixture
def fake_box(tmp_path, monkeypatch):
    logdir = tmp_path / "logs" / "egress"
    logdir.mkdir(parents=True)
    prof = types.SimpleNamespace(network=types.SimpleNamespace(mode="strict"))
    b = types.SimpleNamespace(state=tmp_path, profile=prof, ips=lambda: {"agent": AGENT})
    monkeypatch.setattr(cli, "resolve", lambda p: "p1")
    monkeypatch.setattr(cli.boxmod, "load", lambda name: b)
    monkeypatch.setattr(cli.boxmod, "agent_domains", lambda profile: list(ALLOW))
    monkeypatch.setattr(cli.doc, "load_windows", lambda state: [])
    monkeypatch.setattr(cli, "is_tty", lambda: False)
    return logdir


@pytest.mark.parametrize("as_json", [False, True])
def test_cmd_denied_survives_p5_lines(fake_box, capsys, as_json):
    secret_marker = "a[b"
    (fake_box / "egress.log").write_text(
        "\n".join([*P5_LINES, line("CONNECT", "good.example.net:443")]) + "\n"
    )
    args = argparse.Namespace(profile=None, since=None, json=as_json)
    assert cli.cmd_denied(args) == 0
    out, err = capsys.readouterr()
    assert "note: 2 denied log line(s) could not be parsed; skipped" in err
    assert secret_marker not in err and "＠evil" not in err  # the count only
    assert "good.example.net" in out
    assert secret_marker not in out


def test_unparsable_lines_parse_in_bounded_time(tmp_path):
    """2 MB of lines that each take the skip path (urlsplit raises, or a
    full-width '@' fails the NFKC check) parse well under 10 s. A change that
    makes the per-line work unbounded fails here (measured: 16 MB in ~2 s)."""
    bad = [line("GET", "http://a[b/" + "x" * 150), line("GET", "http://u＠" + "y" * 150 + "/")]
    log = tmp_path / "egress.log"
    data, size = [], 0
    while size < 2 * 1024 * 1024:
        ln = bad[len(data) % 2] + "\n"
        data.append(ln)
        size += len(ln.encode())
    log.write_text("".join(data))
    t0 = time.monotonic()
    items, stats = run(denied.tail_lines(log))
    elapsed = time.monotonic() - t0
    assert items == [] and stats["skipped"] == len(data)
    assert elapsed < 10.0, f"{len(data)} lines took {elapsed:.1f} s"
