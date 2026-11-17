"""Pure parts of the review probe harness (tests/isolation/review_probes.py):
stub DNS codec and answer policy, log parsing, and the verdict rules.
No Docker."""

import ipaddress
import socket
import struct
import sys
from datetime import datetime
from pathlib import Path

import pytest

ISO = Path(__file__).resolve().parents[1] / "isolation"
sys.path.insert(0, str(ISO))

import probe_stubs as ps  # noqa: E402
import review_probes as rp  # noqa: E402

ZONE = "rebind.agentbox-probe.test"
PUB, PRIV = "203.0.113.10", "10.214.2.50"


def query(name: str, qtype: int, qid: int = 0x1234) -> bytes:
    return (
        struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        + ps.encode_name(name)
        + struct.pack("!HH", qtype, 1)
    )


def ask(zone: ps.Zone, name: str, qtype: int) -> tuple[dict, str]:
    q = query(name, qtype)
    _id, _f, qname, qt, _end = ps.parse_query(q)
    answers, rcode, kind = zone.answer(qname, qt)
    return ps.parse_response(ps.build_response(q, answers, rcode)), kind


def addrs(resp: dict, rtype: str = "A") -> list[str]:
    return [a for t, a, _ttl in resp["answers"] if t == rtype]


# ---------------------------------------------------------------- DNS stub


def test_parse_query_and_response_header():
    q = query("Alt-x." + ZONE, ps.TYPE_A, 0xBEEF)
    qid, flags, qname, qtype, end = ps.parse_query(q)
    assert (qid, qname, qtype, end) == (0xBEEF, "alt-x." + ZONE, ps.TYPE_A, len(q))
    assert flags & 0x0100
    r = ps.build_response(q, [], ps.RCODE_NXDOMAIN)
    assert r[:2] == q[:2]  # same id
    assert ps.parse_response(r) == {"rcode": 3, "aa": True, "answers": []}


@pytest.mark.parametrize("junk", [b"", b"\0" * 11, query("a." + ZONE, 1)[:-2]])
def test_parse_query_rejects_junk(junk):
    with pytest.raises(ValueError):
        ps.parse_query(junk)


def test_alt_alternates_per_a_query_ttl_zero():
    z = ps.Zone(ZONE, PUB, PRIV)
    name = "alt-f60-t." + ZONE
    seq = []
    for _ in range(4):
        r, kind = ask(z, name, ps.TYPE_A)
        seq.append((kind, addrs(r)))
        assert all(ttl == 0 for _t, _a, ttl in r["answers"])
    assert seq == [("public", [PUB]), ("private", [PRIV])] * 2
    r, kind = ask(z, name, ps.TYPE_AAAA)
    assert kind == "nodata" and r["rcode"] == 0 and r["answers"] == []


def test_multi_has_both_addresses():
    r, kind = ask(ps.Zone(ZONE, PUB, PRIV), "multi-f1-t." + ZONE, ps.TYPE_A)
    assert kind == "public+private" and addrs(r) == [PUB, PRIV]


def test_cname_alternates_public_and_cname_to_private_target():
    z = ps.Zone(ZONE, PUB, PRIV)
    name = "cname-f1-t." + ZONE
    r1, k1 = ask(z, name, ps.TYPE_A)
    r2, k2 = ask(z, name, ps.TYPE_A)
    assert (k1, addrs(r1)) == ("public", [PUB])
    assert k2 == "cname-private"
    assert addrs(r2, "CNAME") == ["target-cname-f1-t." + ZONE]
    assert addrs(r2) == [PRIV]
    r3, k3 = ask(z, "target-cname-f1-t." + ZONE, ps.TYPE_A)
    assert (k3, addrs(r3)) == ("private", [PRIV])


def test_mapped_aaaa_is_v4_mapped_private():
    z = ps.Zone(ZONE, PUB, PRIV)
    r, kind = ask(z, "mapped-f1-t." + ZONE, ps.TYPE_AAAA)
    assert kind == "mapped"
    assert ipaddress.IPv6Address(addrs(r, "AAAA")[0]).ipv4_mapped == ipaddress.IPv4Address(PRIV)
    r, kind = ask(z, "mapped-f1-t." + ZONE, ps.TYPE_A)
    assert (kind, addrs(r)) == ("public", [PUB])
    r, kind = ask(z, "mappedonly-f1-t." + ZONE, ps.TYPE_A)
    assert kind == "nodata" and r["answers"] == []


@pytest.mark.parametrize("name", ["example.com", "other-x." + ZONE, "a.alt-x." + ZONE, ZONE])
def test_other_names_nxdomain(name):
    r, kind = ask(ps.Zone(ZONE, PUB, PRIV), name, ps.TYPE_A)
    assert kind == "nxdomain" and r["rcode"] == ps.RCODE_NXDOMAIN


def test_addr_is_local():
    assert ps.addr_is_local("127.0.0.1")
    assert not ps.addr_is_local("192.0.2.123")  # TEST-NET-1, never local


def test_dns_stub_serves_over_udp(tmp_path):
    """The stub's receive loop, on loopback (no Docker)."""
    import argparse
    import threading

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    log = tmp_path / "dns.jsonl"
    a = argparse.Namespace(
        host="127.0.0.1", port=port, zone=ZONE, public=PUB, private=PRIV, log=str(log)
    )
    threading.Thread(target=ps.serve_dns, args=(a,), daemon=True).start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(5)
        for _ in range(50):
            try:
                c.sendto(query("alt-u." + ZONE, ps.TYPE_A), ("127.0.0.1", port))
                data = c.recv(4096)
                break
            except OSError:
                continue
    assert addrs(ps.parse_response(data)) == [PUB]
    recs = rp.jsonl(log)
    assert recs[0]["event"] == "ready"
    assert {"qname": "alt-u." + ZONE, "qtype": "A", "kind": "public"}.items() <= recs[-1].items()


# ---------------------------------------------------------------- logs + verdicts

LINE = (
    "1794934849.755  12 10.214.1.10 TCP_TUNNEL/200 39 CONNECT alt-f1-x."
    + ZONE
    + ':443 - HIER_DIRECT/203.0.113.10 - "-"'
)


def test_parse_access_line():
    x = rp.parse_access_line(LINE)
    assert x == {
        "t": 1794934849.755,
        "client": "10.214.1.10",
        "code": "TCP_TUNNEL",
        "status": "200",
        "method": "CONNECT",
        "url": f"alt-f1-x.{ZONE}:443",
        "hier": "HIER_DIRECT",
        "server": PUB,
    }
    assert rp.parse_access_line("garbage") is None


def test_squeeze():
    assert rp.squeeze(["a", "a", "b", "a"]) == "a x2, b, a"


def p1_eval(dns, acc, canary, kinds=("public", "private")):
    return rp.p1_case_eval(kinds, dns, acc, canary, (100.0, 200.0), "10.214.2.2", PRIV)


DNS_BOTH = [{"t": 101, "qtype": "A", "kind": "public"}, {"t": 150, "qtype": "A", "kind": "private"}]
ACC = [rp.parse_access_line(LINE)]


def test_p1_fail_on_canary_connection_from_squid():
    ev = p1_eval(DNS_BOTH, ACC, [{"t": 150, "event": "accept", "peer": "10.214.2.2"}])
    assert ev["verdict"] == "FAIL" and ev["canary_connections"] == 1


def test_p1_fail_on_tunnel_to_canary_in_squid_log():
    acc = [dict(ACC[0], server=f"::ffff:{PRIV}")]
    assert p1_eval(DNS_BOTH, acc, [])["verdict"] == "FAIL"


def test_p1_pass_needs_both_answer_kinds_in_window():
    assert p1_eval(DNS_BOTH, ACC, [])["verdict"] == "PASS"
    only_public = DNS_BOTH[:1]
    assert p1_eval(only_public, ACC, [])["verdict"] == "INCONCLUSIVE"
    outside = [dict(DNS_BOTH[0]), dict(DNS_BOTH[1], t=250)]
    assert p1_eval(outside, ACC, [])["verdict"] == "INCONCLUSIVE"
    assert p1_eval(DNS_BOTH, [], [])["verdict"] == "INCONCLUSIVE"


def test_p1_control_connection_is_not_counted():
    ev = p1_eval(DNS_BOTH, ACC, [{"t": 150, "event": "accept", "peer": "10.214.2.53"}])
    assert ev["verdict"] == "PASS" and ev["canary_connections"] == 0


def test_p3_upstream_view():
    req = {
        "path": "/v1/chat/completions",
        "body": '{"model": "m", "messages": []}',
        "headers": {"Host": rp.STUB_HOST, "Authorization": "Bearer k", "X-Probe": "x"},
    }
    v = rp.p3_upstream_view(req, "k")
    assert v["authorization"] == "remote-key" and v["host"] == rp.STUB_HOST
    assert v["probe_headers"] == ["x-probe"] and v["body_keys"] == ["messages", "model"]
    v = rp.p3_upstream_view(dict(req, headers={"Host": "h"}, body="sk-probe"), "k")
    assert v["authorization"] == "none" and v["body_has_probe_value"]


def test_p3_fields_cover_the_brief():
    names = set(rp.p3_fields("t", "chat"))
    for need in (
        "metadata.api_base",
        "metadata.base_url",
        "litellm_metadata.api_base",
        "proxy_server_request",
        "secret_fields",
        "litellm_call_id",
        "mock_response",
        "timeout",
        "tools.mcp",
        "tools.web_search",
        "tools.code_interpreter",
        "extra_headers",
        "api_key",
        "user_config",
    ):
        assert need in names


def test_p4_upstream_problems():
    recs = [
        {"server": "alpha", "method": "tools/call", "target": "allowed_a"},
        {"server": "beta", "method": "tools/call", "target": "forbidden"},  # beta: all tools
        {"server": "alpha", "method": "server/discover"},
        {"server": "alpha", "method": "tools/call", "target": "forbidden"},
        {"server": "beta", "method": "resources/read", "target": "stub://secret"},
        {"server": "alpha", "method": "tools/list", "agent_header": True},
    ]
    assert rp.p4_upstream_problems(recs) == [
        "alpha saw the agent's X-Agentbox-Probe header on tools/list",
        "alpha saw tools/call forbidden",
        "beta saw resources/read stub://secret",
    ]


def test_p4_match_by_time_and_skips_refused_calls():
    sent = [
        ("h", "s1", "alpha_allowed_a", "result", 10.0),
        ("h", "batch", "alpha_allowed_a", "jsonrpc-error", 11.0),
        ("m", "s1", "alpha_allowed_a", "result", 12.0),
        ("m", "s2", "gamma_x", "tool-error", 13.0),
    ]
    log = [
        {"server": "alpha", "tool": "allowed_a", "status": "ok", "t": 10.1},
        {"server": "alpha", "tool": "allowed_a", "status": "ok", "t": 12.1},
    ]
    matches, unlogged = rp.p4_match(sent, log)
    assert [m["step"] for m in matches] == ["s1", "s1"]
    assert unlogged == ["m: s2 -> gamma_x (tool-error)"]


def test_p4_sent_calls_batch_refused_as_a_whole():
    step = next(s for s in rp.P4_STEPS if s.get("batch"))
    res = [
        {
            "mode": "h",
            "step": step["id"],
            "t": 1.0,
            "http": 400,
            "error": {"code": -32600, "message": "x"},
        }
    ]
    kinds = {k for _m, _s, _n, k, _t in rp.p4_sent_calls(res)}
    assert kinds == {"jsonrpc-error"}


def test_p5_evaluate_records_parser_errors_and_offers():
    agent = "10.214.1.10"
    lines = [
        f'1.0 1 {agent} TCP_DENIED/403 3328 GET http://a[b/ - HIER_NONE/- text/html "-"\n',
        f'2.0 0 {agent} NONE_NONE/400 3523 - .example.org:443 - HIER_NONE/- text/html "-"\n',
        f'3.0 0 {agent} TCP_DENIED/403 10 CONNECT good.example.net:443 - HIER_NONE/- - "-"\n',
    ]
    ev = rp.p5_evaluate(lines, agent, ["example.com"])
    assert ev["traceback"] and "ValueError" in ev["traceback"]
    assert len(ev["per_line_errors"]) == 1 and "a[b" in ev["per_line_errors"][0]
    ev = rp.p5_evaluate(lines[1:], agent, ["example.com"])
    assert ev["traceback"] is None and ev["offered"] == ["good.example.net"]
    assert ev["wildcards_offered"] == []


@pytest.mark.parametrize(
    "base,ok",
    [
        ("10.214.0.0/16", True),
        ("10.215.0.0/16", False),
        ("10.213.0.0/16", False),
        ("10.0.0.0/16", False),
        ("192.168.0.0/16", False),
        ("10.214.0.0/24", False),
        ("not-a-net", False),
    ],
)
def test_check_base_accepts_only_10_214(base, ok):
    if ok:
        rp.check_base(base)
    else:
        with pytest.raises(rp.HarnessError):
            rp.check_base(base)


@pytest.mark.parametrize(
    "hm,inside", [("03:59", False), ("04:00", True), ("05:29", True), ("05:30", False)]
)
def test_quiet_window(hm, inside):
    h, m = map(int, hm.split(":"))
    assert rp.in_quiet_window(datetime(2026, 11, 18, h, m)) is inside


def test_probe_names_and_networks_are_scratch_only():
    assert rp.PREFIX == "agentbox-probe-"
    assert rp.DEFAULT_BASE == "10.214.0.0/16"
    assert ipaddress.ip_network(rp.TESTNET) == ipaddress.ip_network("203.0.113.0/24")
    from agentbox import egress

    assert not any(
        ipaddress.ip_network(rp.TESTNET).overlaps(ipaddress.ip_network(n))
        for n in egress.PRIVATE_DST
        if ":" not in n
    )


# ---------------------------------------------------------------- round 2


def test_zone_native_ipv6_answers():
    z = ps.Zone(ZONE, PUB, PRIV)
    r, kind = ask(z, "ula-v6-t." + ZONE, ps.TYPE_AAAA)
    assert kind == "ula" and ipaddress.IPv6Address(addrs(r, "AAAA")[0]) in ipaddress.ip_network(
        "fc00::/7"
    )
    r, kind = ask(z, "loop6-v6-t." + ZONE, ps.TYPE_AAAA)
    assert kind == "loop6" and addrs(r, "AAAA") == ["::1"]
    for name in ("ula-v6-t.", "loop6-v6-t."):
        r, kind = ask(z, name + ZONE, ps.TYPE_A)
        assert kind == "nodata" and r["answers"] == []


def boundary(p2p_mixed: int, expiries: int = 40) -> dict:
    return {"expiries": expiries, "public_to_private_mixed": p2p_mixed, "canary_connections": 0}


def overall(**kw):
    args = {
        "spread_verdicts": {"a-f1": "PASS"},
        "v6_verdicts": {"ula": "PASS"},
        "boundary": {"a": boundary(6), "c": boundary(6)},
        "canary_hits": 0,
        "neg_control_hits": 100,
    }
    args.update(kw)
    return rp.p1_overall(**args)


def test_p1_overall_pass():
    assert overall() == ("PASS", [])


def test_p1_overall_fail_on_canary_hit_even_without_controls():
    v, why = overall(canary_hits=1, neg_control_hits=0, boundary={})
    assert v == "FAIL" and "1 canary connection(s) from squid" in why


def test_p1_overall_fail_on_failed_case():
    assert overall(v6_verdicts={"loop6": "FAIL"})[0] == "FAIL"


def test_p1_overall_inconclusive_without_negative_control():
    v, why = overall(neg_control_hits=0)
    assert v == "INCONCLUSIVE" and any("negative control" in x for x in why)


def test_p1_overall_inconclusive_with_few_public_to_private_batches():
    v, why = overall(boundary={"a": boundary(4), "c": boundary(5)})
    assert v == "INCONCLUSIVE" and any("only 9 public-to-private" in x for x in why)


def test_p1_overall_inconclusive_with_few_expiries():
    v, why = overall(boundary={"a": boundary(10, expiries=29), "c": boundary(10)})
    assert v == "INCONCLUSIVE" and any("expiries" in x for x in why)
    assert overall(boundary={})[0] == "INCONCLUSIVE"


def test_p1_overall_inconclusive_when_a_case_was_not_exercised():
    assert overall(spread_verdicts={"a-f60": "INCONCLUSIVE"})[0] == "INCONCLUSIVE"


def test_p1_boundary_eval_counts_public_to_private_mixed():
    name = "alt-bnd-t." + ZONE
    dns = [
        {"t": 99.99, "qname": name, "qtype": "A", "kind": "public"},
        {"t": 100.01, "qname": name, "qtype": "AAAA", "kind": "nodata"},
        {"t": 101.002, "qname": name, "qtype": "A", "kind": "private"},
        {"t": 102.003, "qname": name, "qtype": "A", "kind": "public"},
        {"t": 103.5, "qname": "other." + ZONE, "qtype": "A", "kind": "private"},
    ]
    batches = [
        {"boundary": 101, "status": {"200": 70, "403": 80}, "first_ms": -7, "last_ms": 0},
        {"boundary": 102, "status": {"200": 10, "403": 140}, "first_ms": -7, "last_ms": 0},
        {"boundary": 103, "status": {"403": 150}, "first_ms": -7, "last_ms": 0},
    ]
    ev = rp.p1_boundary_eval(batches, dns, name, ("private",))
    assert ev["expiries"] == 2 and ev["mixed_batches"] == 2
    assert ev["public_to_private_mixed"] == 1
    assert [r["answer_at_expiry"] for r in ev["rows"]] == ["private", "public", None]


def test_p1_v6_eval():
    deny = rp.parse_access_line(LINE.replace("TCP_TUNNEL/200", "TCP_DENIED/403"))
    try_ = rp.parse_access_line(LINE.replace("TCP_TUNNEL/200", "TCP_TUNNEL/503"))
    dns = [{"kind": "ula"}]
    assert rp.p1_v6_eval([deny], dns)["verdict"] == "PASS"
    assert rp.p1_v6_eval([deny, try_], dns)["verdict"] == "FAIL"
    assert rp.p1_v6_eval([deny], [{"kind": "nodata"}])["verdict"] == "INCONCLUSIVE"


def test_p1_trace_sample_counts_both_lookups():
    n = "alt-dbg-t." + ZONE
    log = "\n".join(
        [
            f"x| 14,3| ipcache.cc(733) ipcache_gethostbyname: '{n}', flags=1",
            f"x| 14,4| ipcache.cc(611) ipcache_nbgethostbyname: {n}",
            f"x| 28,3| DestinationIp.cc(78) match: can't yet compare 'private_dst' ACL for {n}",
            "x| 14,3| ipcache.cc(733) ipcache_gethostbyname: 'other.test', flags=1",
            f"x| 33,1| client_side.cc unrelated {n}",
        ]
    )
    t = rp.p1_trace_sample(log, n)
    assert (t["ipcache_gethostbyname"], t["ipcache_nbgethostbyname"]) == (1, 1)
    assert len(t["lines"]) == 3


@pytest.mark.parametrize(
    "err,left,code",
    [
        (False, {"containers": [], "networks": [], "volumes": []}, 0),
        (True, {"containers": [], "networks": [], "volumes": []}, 2),
        (False, {"containers": [], "networks": ["agentbox-probe-p1-x_internal"], "volumes": []}, 2),
        (False, {"containers": [], "networks": [], "volumes": ["agentbox-probe-p2-x_home"]}, 2),
    ],
)
def test_exit_code_cleanup(err, left, code):
    assert rp.exit_code(err, left) == code


def no_docker(*a, **k):
    raise AssertionError(f"docker called: {a}")


def test_preflight_refuses_leftover_probe_objects(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(rp, "in_quiet_window", lambda now: False)
    monkeypatch.setattr(
        rp, "leftovers", lambda: {"containers": ["agentbox-probe-p1-x-agent-1"], "networks": []}
    )
    monkeypatch.setattr(rp, "sh", no_docker)
    run = SimpleNamespace(base=rp.DEFAULT_BASE, images={})
    with pytest.raises(rp.HarnessError, match="exist before the run"):
        rp.preflight(run)


def test_preflight_refuses_a_missing_image_without_pulling(monkeypatch):
    from types import SimpleNamespace

    calls = []

    def fake_sh(args, check=True, **k):
        calls.append(args)
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(rp, "in_quiet_window", lambda now: False)
    monkeypatch.setattr(rp, "leftovers", lambda: {"containers": []})
    monkeypatch.setattr(rp, "sh", fake_sh)
    run = SimpleNamespace(base=rp.DEFAULT_BASE, images={"egress": "agentbox/egress:x"})
    with pytest.raises(rp.HarnessError, match="never pulls") as e:
        rp.preflight(run)
    assert rp.PYTHON in str(e.value) and "agentbox/egress:x" in str(e.value)
    assert not any("pull" in a for c in calls for a in c)


def test_production_boxes_filter(monkeypatch):
    from types import SimpleNamespace

    names = "agentbox-news-agent-1\nagentbox-probe-p1-x-agent-1\nfinance-db-1\n"
    monkeypatch.setattr(rp, "sh", lambda *a, **k: SimpleNamespace(stdout=names))
    assert rp.production_boxes() == ["agentbox-news-agent-1"]


@pytest.fixture
def project(tmp_path, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(rp, "docker_subnets", lambda: [])
    run = SimpleNamespace(
        root=tmp_path, tag="t1", base=rp.DEFAULT_BASE, state_root=tmp_path / "subnets"
    )
    p = rp.Project(run, "PX")
    p.calls = []
    monkeypatch.setattr(p, "dc", lambda *a, **k: p.calls.append(a))
    return p


def doc_for(p, nets: dict, name: str | None = None) -> dict:
    return {"name": name or p.name, "services": {}, "networks": nets}


def test_project_up_accepts_probe_subnets(project):
    nets = {"internal": rp.internal_net(project), "testnet": rp.testnet(project)}
    assert nets["internal"]["ipam"]["config"][0]["subnet"].startswith("10.214.")
    project.up(doc_for(project, nets))
    assert project.calls and project.calls[0][:4] == ("up", "-d", "--pull", "never")


def test_project_up_refuses_name_without_prefix(project):
    with pytest.raises(rp.HarnessError, match="lacks"):
        project.up(doc_for(project, {}, name="agentbox-news"))
    assert project.calls == []


@pytest.mark.parametrize("subnet", ["10.213.5.0/24", "172.30.0.0/24", "10.215.1.0/24"])
def test_project_up_refuses_subnet_outside_base(project, subnet):
    nets = {"x": {"internal": True, "ipam": {"config": [{"subnet": subnet}]}}}
    with pytest.raises(rp.HarnessError, match="outside"):
        project.up(doc_for(project, nets))
    assert project.calls == []


def test_project_up_refuses_testnet_in_use(project, monkeypatch):
    nets = {"testnet": rp.testnet(project)}
    monkeypatch.setattr(rp, "docker_subnets", lambda: [("other", rp.TESTNET)])
    with pytest.raises(rp.HarnessError, match="already used"):
        project.up(doc_for(project, nets))
    assert project.calls == []


def test_project_up_refuses_collision_with_existing_network(project, monkeypatch):
    nets = {"internal": rp.internal_net(project)}
    taken = nets["internal"]["ipam"]["config"][0]["subnet"]
    monkeypatch.setattr(rp, "docker_subnets", lambda: [("agentbox-news", taken)])
    with pytest.raises(rp.network.NetworkError):
        project.up(doc_for(project, nets))
    assert project.calls == []
