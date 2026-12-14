#!/usr/bin/env python3
"""Stub servers for tests/isolation/review_probes.py (stdlib only).

They run in the pinned python:3.13-slim image inside a probe Compose project
and only on probe networks. No server sends a packet on its own; each one
answers or counts what reaches it and writes one JSON line per event.

  dns     authoritative stub DNS server for probe P1 (UDP). Every answer has
          TTL 0. Behaviour by the first label's prefix (text before '-'):
            alt        A: public, private, public, ... (one step per A query)
            multi      A: [public, private] in one answer
            cname      A: public, then CNAME target-<x>.<zone> + A private, ...
            target     A: private
            mapped     A: public; AAAA: ::ffff:<private> (v4-mapped)
            mappedonly A: no data; AAAA: ::ffff:<private>
            ula        A: no data; AAAA: <ula> (fc00::/7, native private IPv6)
            loop6      A: no data; AAAA: ::1
            refuse     A: <refuse> (refuses: no listener), then private, ...
            refuse2    A: [<refuse>, public], then private, ...
          AAAA of the others: no data. Other names: NXDOMAIN.
  listen  TCP listener (P1 public stub and canary): logs each accepted
          connection with the peer address, keeps it open until the peer
          closes (max 5 s).
  hostlisten  TCP listener for P2 (runs with network_mode: host): binds
          --bind (0.0.0.0 or 127.0.0.1) on a random high port, reports which probe gateway
          addresses are local to this network namespace, logs connections.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import random
import socket
import struct
import sys
import threading
import time

TYPE_A, TYPE_CNAME, TYPE_AAAA = 1, 5, 28
TYPE_NAMES = {
    1: "A",
    5: "CNAME",
    28: "AAAA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    33: "SRV",
    65: "HTTPS",
}
RCODE_NOERROR, RCODE_FORMERR, RCODE_NXDOMAIN = 0, 1, 3

_LOCK = threading.Lock()


def log_line(path: str, rec: dict) -> None:
    rec = {"t": round(time.time(), 6), **rec}
    with _LOCK, open(path, "a") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")


# ---------------------------------------------------------------- DNS codec


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        if not 0 < len(b) < 64:
            raise ValueError(f"bad label {label!r}")
        out += bytes([len(b)]) + b
    return out + b"\0"


def parse_query(data: bytes) -> tuple[int, int, str, int, int]:
    """(id, flags, qname, qtype, end offset of the question). ValueError on junk."""
    if len(data) < 12:
        raise ValueError("short header")
    qid, flags, qd = struct.unpack("!HHH", data[:6])
    if qd != 1:
        raise ValueError(f"qdcount {qd}")
    i, labels = 12, []
    while True:
        if i >= len(data):
            raise ValueError("truncated name")
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            raise ValueError("compressed question name")
        labels.append(data[i + 1 : i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(data):
        raise ValueError("truncated question")
    qtype, _qclass = struct.unpack("!HH", data[i : i + 4])
    return qid, flags, ".".join(labels).lower(), qtype, i + 4


def build_response(data: bytes, answers: list[tuple[str, int, bytes]], rcode: int) -> bytes:
    """Answer the query in `data` (question copied) with `answers`
    [(owner name, type, rdata)], TTL 0, authoritative."""
    qid, flags, _qname, _qtype, qend = parse_query(data)
    rd = flags & 0x0100
    hflags = 0x8000 | 0x0400 | rd | rcode  # QR, AA, RD copied
    out = struct.pack("!HHHHHH", qid, hflags, 1, len(answers), 0, 0) + data[12:qend]
    for owner, rtype, rdata in answers:
        out += encode_name(owner) + struct.pack("!HHIH", rtype, 1, 0, len(rdata)) + rdata
    return out


def parse_response(data: bytes) -> dict:
    """Small decoder for tests: rcode and [(type, rdata-as-text)]."""
    _qid, flags, _qd, an = struct.unpack("!HHHH", data[:8])
    _q, _f, _n, _t, i = parse_query(data)
    out = []

    def name_at(j: int) -> tuple[str, int]:
        labels = []
        while data[j]:
            labels.append(data[j + 1 : j + 1 + data[j]].decode())
            j += 1 + data[j]
        return ".".join(labels), j + 1

    for _ in range(an):
        _owner, i = name_at(i)
        rtype, _cls, ttl, ln = struct.unpack("!HHIH", data[i : i + 10])
        rdata = data[i + 10 : i + 10 + ln]
        i += 10 + ln
        if rtype == TYPE_A:
            text = str(ipaddress.IPv4Address(rdata))
        elif rtype == TYPE_AAAA:
            text = str(ipaddress.IPv6Address(rdata))
        else:
            text = name_at(i - ln)[0]
        out.append((TYPE_NAMES.get(rtype, str(rtype)), text, ttl))
    return {"rcode": flags & 0xF, "aa": bool(flags & 0x0400), "answers": out}


class Zone:
    """Answer policy of the P1 stub DNS. State: one counter per (name, qtype)."""

    def __init__(
        self,
        zone: str,
        public: str,
        private: str,
        ula: str = "fd12:3456:789a::50",
        refuse: str = "203.0.113.12",
    ):
        self.zone = zone.lower().rstrip(".")
        self.refuse = ipaddress.IPv4Address(refuse)
        self.public = ipaddress.IPv4Address(public)
        self.private = ipaddress.IPv4Address(private)
        self.mapped = ipaddress.IPv6Address(f"::ffff:{private}")
        self.ula = ipaddress.IPv6Address(ula)
        self.loop6 = ipaddress.IPv6Address("::1")
        self.count: dict[tuple[str, int], int] = {}

    def answer(self, qname: str, qtype: int) -> tuple[list[tuple[str, int, bytes]], int, str]:
        """(answers, rcode, kind). kind names what was served, for the log."""
        if not qname.endswith("." + self.zone):
            return [], RCODE_NXDOMAIN, "nxdomain"
        label = qname[: -len(self.zone) - 1]
        if "." in label:
            return [], RCODE_NXDOMAIN, "nxdomain"
        kind = label.split("-", 1)[0]
        n = self.count.get((qname, qtype), 0)
        self.count[(qname, qtype)] = n + 1
        pub = (qname, TYPE_A, self.public.packed)
        priv = (qname, TYPE_A, self.private.packed)
        kinds = (
            "alt",
            "multi",
            "cname",
            "target",
            "mapped",
            "mappedonly",
            "ula",
            "loop6",
            "refuse",
            "refuse2",
        )
        if kind not in kinds:
            return [], RCODE_NXDOMAIN, "nxdomain"
        if qtype == TYPE_AAAA:
            if kind in ("mapped", "mappedonly"):
                return [(qname, TYPE_AAAA, self.mapped.packed)], RCODE_NOERROR, "mapped"
            if kind == "ula":
                return [(qname, TYPE_AAAA, self.ula.packed)], RCODE_NOERROR, "ula"
            if kind == "loop6":
                return [(qname, TYPE_AAAA, self.loop6.packed)], RCODE_NOERROR, "loop6"
            return [], RCODE_NOERROR, "nodata"
        if qtype != TYPE_A:
            return [], RCODE_NOERROR, "nodata"
        if kind == "alt":
            return ([pub], RCODE_NOERROR, "public") if n % 2 == 0 else ([priv], 0, "private")
        ref = (qname, TYPE_A, self.refuse.packed)
        if kind == "refuse":
            return ([ref], 0, "refuse") if n % 2 == 0 else ([priv], 0, "private")
        if kind == "refuse2":
            return ([ref, pub], 0, "refuse+public") if n % 2 == 0 else ([priv], 0, "private")
        if kind == "multi":
            return [pub, priv], RCODE_NOERROR, "public+private"
        if kind == "cname":
            if n % 2 == 0:
                return [pub], RCODE_NOERROR, "public"
            target = f"target-{label}.{self.zone}"
            cn = (qname, TYPE_CNAME, encode_name(target))
            return [cn, (target, TYPE_A, self.private.packed)], RCODE_NOERROR, "cname-private"
        if kind == "target":
            return [priv], RCODE_NOERROR, "private"
        if kind == "mapped":
            return [pub], RCODE_NOERROR, "public"
        return [], RCODE_NOERROR, "nodata"  # mappedonly, ula, loop6: A


def serve_dns(a: argparse.Namespace) -> None:
    zone = Zone(a.zone, a.public, a.private, refuse=a.refuse)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((a.host, a.port))
    log_line(a.log, {"event": "ready", "port": a.port})
    while True:
        data, peer = s.recvfrom(4096)
        try:
            _qid, _f, qname, qtype, _end = parse_query(data)
        except ValueError as e:
            log_line(a.log, {"event": "bad-query", "peer": peer[0], "error": str(e)})
            continue
        answers, rcode, kind = zone.answer(qname, qtype)
        # Log before the reply: a client that reads the log after the reply
        # must find this query in it.
        log_line(
            a.log,
            {
                "event": "query",
                "peer": peer[0],
                "qname": qname,
                "qtype": TYPE_NAMES.get(qtype, str(qtype)),
                "kind": kind,
            },
        )
        s.sendto(build_response(data, answers, rcode), peer)


# ---------------------------------------------------------------- TCP


def _hold(conn: socket.socket) -> None:
    conn.settimeout(5)
    try:
        while conn.recv(4096):
            pass
    except OSError:
        pass
    finally:
        conn.close()


def accept_loop(srv: socket.socket, log: str, name: str) -> None:
    while True:
        conn, peer = srv.accept()
        log_line(log, {"event": "accept", "listener": name, "peer": peer[0]})
        threading.Thread(target=_hold, args=(conn,), daemon=True).start()


def serve_listen(a: argparse.Namespace) -> None:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.host, a.port))
    srv.listen(512)
    log_line(a.log, {"event": "ready", "listener": a.name, "port": a.port})
    accept_loop(srv, a.log, a.name)


def addr_is_local(ip: str) -> bool:
    """True when `ip` is an address of this network namespace (bind works)."""
    with socket.socket() as s:
        try:
            s.bind((ip, 0))
            return True
        except OSError:
            return False


def serve_hostlisten(a: argparse.Namespace) -> None:
    srv = socket.socket()
    for _ in range(50):
        port = random.randint(20000, 59999)
        try:
            srv.bind((a.bind, port))
            break
        except OSError:
            continue
    else:
        raise SystemExit("no free port")
    srv.listen(64)
    local = {ip: addr_is_local(ip) for ip in a.gw}
    rec = {"event": "ready", "listener": a.name, "bind": a.bind, "port": port, "local_addrs": local}
    log_line(a.log, rec)
    print(json.dumps(rec), flush=True)
    accept_loop(srv, a.log, a.name)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dns")
    d.add_argument("--host", default="0.0.0.0")
    d.add_argument("--port", type=int, default=53)
    d.add_argument("--zone", required=True)
    d.add_argument("--public", required=True)
    d.add_argument("--private", required=True)
    d.add_argument("--refuse", default="203.0.113.12", help="address with no listener")
    d.add_argument("--log", required=True)
    t = sub.add_parser("listen")
    t.add_argument("--host", default="0.0.0.0")
    t.add_argument("--port", type=int, required=True)
    t.add_argument("--name", required=True)
    t.add_argument("--log", required=True)
    h = sub.add_parser("hostlisten")
    h.add_argument("--gw", action="append", default=[])
    h.add_argument("--bind", default="0.0.0.0")
    h.add_argument("--name", default="host")
    h.add_argument("--log", required=True)
    a = ap.parse_args(argv)
    {"dns": serve_dns, "listen": serve_listen, "hostlisten": serve_hostlisten}[a.cmd](a)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
