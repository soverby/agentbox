"""Parse the egress access log for the agent's denied requests (PLAN §2.2).

Squid native log format: time elapsed client code/status bytes method URL ...
"""

from __future__ import annotations

import math
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime

from .allowedit import domain_problem

SINCE_RE = re.compile(r"(\d+)([smhd])")
READ_MAX = 16 * 1024 * 1024  # bytes read from the end of each log file
URL_MAX = 256  # egress.URL_MAX: the logformat width cap of the URL field
MAX_HOSTS = 5000  # unique hosts kept; further new hosts are only counted


def tail_lines(path, max_bytes: int = READ_MAX):
    """Lines of the last max_bytes of `path` (a partial first line is dropped).
    Streams: memory does not grow with the file size (PLAN §2.6)."""
    with open(path, "rb") as fh:
        size = fh.seek(0, 2)
        start = max(0, size - max_bytes)
        fh.seek(start)
        if start:
            fh.readline()  # partial line
        for raw in fh:
            yield raw.decode("utf-8", "replace")


class DeniedError(Exception):
    pass


@dataclass
class Denial:
    host: str
    count: int = 0
    first: float = 0.0
    last: float = 0.0
    ports: set[str] = field(default_factory=set)
    allowable: bool = True  # a valid allowlist hostname (not an IP or local name)
    reason: str = ""

    def as_json(self) -> dict:
        return {
            "host": self.host,
            "count": self.count,
            "first": datetime.fromtimestamp(self.first).astimezone().isoformat(timespec="seconds"),
            "last": datetime.fromtimestamp(self.last).astimezone().isoformat(timespec="seconds"),
            "ports": sorted(self.ports, key=lambda p: (len(p), p)),
            "allowable": self.allowable,
            "reason": self.reason,
        }


def parse_since(s: str, now: float | None = None) -> float:
    """`30m`, `2h`, `1d`, `45s`, or an ISO date/datetime (local time if naive)."""
    now = time.time() if now is None else now
    m = SINCE_RE.fullmatch(s)
    if m:
        return now - int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        raise DeniedError(f"--since {s!r}: use 30m, 2h, 1d, or an ISO date/time") from None
    return dt.timestamp() if dt.tzinfo else dt.astimezone().timestamp()


def user_agent(fields: list[str]) -> str | None:
    """The agentbox logformat's last field: "<url-encoded UA>" (None: old format)."""
    if len(fields) < 11:
        return None
    q = fields[10]
    if len(q) < 2 or q[0] != '"' or q[-1] != '"':
        return None
    return urllib.parse.unquote(q[1:-1])


def host_port_raw(method: str, url: str) -> tuple[str, str] | None:
    """(host as logged, port). Raises ValueError for a URL that urlsplit
    refuses (the agent chooses it, PLAN §2.2); parse() skips and counts it."""
    if method == "CONNECT":
        host, _, port = url.rpartition(":")
        if not host:
            return None
        return host.strip("[]"), port
    parts = urllib.parse.urlsplit(url)
    # hostname lowercases (non-ASCII too); take the host as sent from netloc
    host = parts.netloc.rpartition("@")[2]
    if host.startswith("["):
        host = host[1 : host.find("]")] if "]" in host else host[1:]
    else:
        host = host.partition(":")[0]
    if not host:
        return None
    try:
        port = str(parts.port or (443 if parts.scheme == "https" else 80))
    except ValueError:
        port = "?"
    return host, port


def host_port(method: str, url: str) -> tuple[str, str] | None:
    """(lowercased host, port); see host_port_raw."""
    hp = host_port_raw(method, url)
    return None if hp is None else (hp[0].lower(), hp[1])


def offer_problem(raw_host: str) -> str | None:
    """Why a logged host is not offered for `allow` (PLAN §2.2): it must be a
    plain ASCII host name as sent, with no leading '.' (a squid wildcard)."""
    if not raw_host.isascii():
        return "non-ASCII name"
    if raw_host.startswith("."):
        return "leading '.' (a wildcard entry); allow the exact name instead"
    return domain_problem(raw_host.lower())


def host_truncated(method: str, url: str) -> bool:
    """True when the logformat width cap may have cut the host part."""
    if len(url) < URL_MAX:
        return False
    if method == "CONNECT":
        return True
    rest = url.split("://", 1)[-1]
    return "/" not in rest and "?" not in rest


def allow_matches(host: str, allowlist: list[str]) -> bool:
    """Squid dstdomain semantics: `a.b` exact; `.a.b` = a.b and subdomains."""
    for e in allowlist:
        e = e.lower()
        if e.startswith("."):
            if host == e[1:] or host.endswith(e):
                return True
        elif host == e:
            return True
    return False


def parse(
    lines,
    client_ip: str,
    allowlist: list[str] | None = None,
    since: float = 0.0,
    exclude: list[tuple[float, float, str]] = (),
    stats: dict | None = None,
) -> list[Denial]:
    """Unique denied hosts from `client_ip`, allowable first, then most frequent.

    `exclude`: (start, end, user_agent) of doctor runs. A line is dropped only
    when its User-Agent equals that run's nonce UA AND its time is in that
    run's window; other traffic in the window stays visible. Lines in the old
    native format (no UA field) are never dropped. Old-format lines can carry
    uncapped URLs; they parse the same way.

    At most MAX_HOSTS unique hosts are kept; `stats["dropped"]` counts the
    lines of further hosts.

    No line raises (PLAN §2.2): a denied line from `client_ip` that cannot be
    parsed is skipped and counted in `stats["skipped"]`.
    """
    out: dict[str, Denial] = {}
    dropped = skipped = 0
    for line in lines:
        try:
            r = _line(line, client_ip, since, exclude)
        except Exception:  # noqa: BLE001 - agent-chosen text; never stop the command
            skipped += 1
            continue
        if r is None:
            continue
        if r is SKIP:
            skipped += 1
            continue
        ts, method, url, raw_host, port = r
        host = raw_host.lower()
        d = out.get(host)
        if d is None:
            if len(out) >= MAX_HOSTS:
                dropped += 1
                continue
            d = out[host] = Denial(host, first=ts)
            problem = offer_problem(raw_host)
            if host_truncated(method, url):
                d.allowable, d.reason = False, "host cut by the log width cap"
            elif problem:
                d.allowable, d.reason = False, problem
            elif allowlist is not None and allow_matches(host, allowlist):
                d.allowable, d.reason = (
                    False,
                    "on the allowlist now (added later, or denied by port)",
                )
            else:
                d.reason = "not on the allowlist"
        elif d.allowable and (problem := offer_problem(raw_host)):
            # the same lowercased host, also sent in a form that is not offered
            d.allowable, d.reason = False, problem
        d.count += 1
        d.last = max(d.last, ts)
        if len(d.ports) < 20:
            d.ports.add(port)
    if stats is not None:
        stats["dropped"] = dropped
        stats["skipped"] = skipped
    return sorted(out.values(), key=lambda d: (not d.allowable, -d.count, d.host))


SKIP = object()  # a denied line of the client that cannot be parsed


def _line(line: str, client_ip: str, since: float, exclude):
    """None: not a denial of the client, or filtered. SKIP: the client's denial
    that cannot be parsed. Else (ts, method, url, host as logged, port)."""
    f = line.split()
    if len(f) < 7 or f[2] != client_ip or not f[3].startswith("TCP_DENIED"):
        return None
    try:
        ts = float(f[0])
        datetime.fromtimestamp(ts)  # as_json formats it: refuse what it cannot
    except (ValueError, OverflowError, OSError):
        return SKIP
    if not math.isfinite(ts):
        return SKIP
    if ts < since:
        return None
    ua = user_agent(f)
    if ua is not None and any(u == ua and a <= ts <= z for a, z, u in exclude):
        return None
    hp = host_port_raw(f[5], f[6])
    if hp is None:
        return SKIP
    return ts, f[5], f[6], hp[0], hp[1]
