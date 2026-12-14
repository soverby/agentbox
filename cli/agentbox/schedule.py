"""Host scheduling of headless runs (PLAN §2.7).

A job is `<state>/<profile>/schedules/<name>/` with job.json (kind, agent,
model, schedule), prompt.md (0600 copy of the prompt) or, for a command job,
command.sh (0600 copy of the script), last.json (last fire), history.jsonl
(every fire), fire.lock, and launchd.{out,err}. `kind` is "agent" or "cmd"; a
job.json without it is an agent job.

macOS: a launchd agent plist (`StartCalendarInterval` from cron / --at, or
`StartInterval` for --every) that runs `agentbox schedule _fire`. Linux: one
crontab entry after a tag comment `# agentbox:<profile>:<name>`.

Cron support (5 fields: minute hour day-of-month month day-of-week): `*`,
numbers, lists `a,b`, ranges `a-b`, steps `*/n`, `a-b/n`, `a/n`, month and
weekday names (jan..dec, sun..sat), weekday 7 = Sunday. launchd has no step
or range syntax, so the CLI expands the fields into explicit calendar
entries; more than EXPAND_CAP entries is refused (use --every). Not
supported (refused): `@reboot`/`@daily` macros, `L`, `W`, `#`, `?`, six
fields, and `* * * * *` (use --every 1m). When both day-of-month and
day-of-week are restricted, cron fires when either matches; the plist gets
separate Day and Weekday entries for the same result.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import itertools
import json
import os
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from . import firehook, notify, paths, updatelock

EXPAND_CAP = 500
DEFAULT_TIMEOUT = 7200
LOG_ROTATE = 5 * 1024 * 1024
DOCKER_WAIT = 120.0
DOCKER_POLL = 3.0
UPDATE_WAIT = 900.0  # a fire waits this long for a running update (PLAN §2.9)
UPDATE_POLL = 10.0
UPDATE_MSG = "update in progress"
DOCKER_APP_BIN = "/Applications/Docker.app/Contents/Resources/bin"
BASE_PATH = ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin")
# Non-secret env that the job needs to find the same roots as `add` did.
PASS_ENV = (
    "AGENTBOX_CONFIG_HOME",
    "AGENTBOX_STATE_HOME",
    "AGENTBOX_REPO",
    "AGENTBOX_TEST_SECRET_STORE",
    "AGENTBOX_DOCKER_WAIT",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
)
RC_DOCKER_DOWN = 69
RC_PREFLIGHT = 78
RC_SKIPPED = 75  # EX_TEMPFAIL
RC_TERMINATED = 143
SKIP_MSG = "skipped: a run is active"
SKIP_NOTE = "another run of this job is still active"
# How a fire started (PLAN §2.7). `schedule run-now` sets the variable; it is
# not in PASS_ENV, so a scheduled fire never inherits it.
TRIGGER_ENV = "AGENTBOX_FIRE_TRIGGER"
TRIGGERS = ("schedule", "run-now")
SOURCE_MAX = 1024 * 1024  # largest source file the drift check reads


class _NotRun(Exception):
    """Inside `fire`: the run did not happen (the message is set)."""


UPDATE_RETRIES = 5  # box starts per fire that may meet the update lock


class Terminated(Exception):
    """SIGTERM/SIGINT during `_fire`: unwinds so every finally block runs."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"terminated by signal {signum}")
        self.signum = signum


class ScheduleError(Exception):
    pass


# ---------------------------------------------------------------- cron parsing
FIELDS = (  # name, low, high, names
    ("minute", 0, 59, None),
    ("hour", 0, 23, None),
    ("day-of-month", 1, 31, None),
    (
        "month",
        1,
        12,
        ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"],
    ),
    ("day-of-week", 0, 7, ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]),
)
_ITEM = re.compile(r"(\*|[a-z0-9]+(?:-[a-z0-9]+)?)(?:/(\d+))?")


@dataclass(frozen=True)
class Cron:
    minute: tuple[int, ...]
    hour: tuple[int, ...]
    dom: tuple[int, ...] | None  # None = `*`
    month: tuple[int, ...] | None
    dow: tuple[int, ...] | None  # 0 = Sunday


# Clock for the run time in the notify text (seconds since the fire started).
# Only that measurement uses it; deadlines use time.monotonic. Tests fix it.
_run_clock = time.monotonic


def _num(tok: str, lo: int, names: list[str] | None, field: str) -> int:
    if tok.isdigit():
        return int(tok)
    if names and tok in names:
        return names.index(tok) + (lo if lo == 1 else 0)
    raise ScheduleError(f"cron {field}: {tok!r} is not a number" + (" or name" if names else ""))


def _field(text: str, i: int) -> tuple[int, ...] | None:
    field, lo, hi, names = FIELDS[i]
    text = text.lower()
    if any(c in text for c in "#?") or re.search(r"(^|[\d,])[lw]($|,)|\d[lw]", text):
        raise ScheduleError(f"cron {field}: L, W, # and ? are not supported by launchd")
    if text == "*":
        return None
    vals: set[int] = set()
    for item in text.split(","):
        m = _ITEM.fullmatch(item)
        if not m:
            raise ScheduleError(f"cron {field}: cannot parse {item!r}")
        rng, step = m.group(1), m.group(2)
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            x, y = rng.split("-")
            a, b = _num(x, lo, names, field), _num(y, lo, names, field)
        else:
            a = _num(rng, lo, names, field)
            b = hi if step else a
        n = int(step) if step else 1
        if n < 1:
            raise ScheduleError(f"cron {field}: step must be >= 1")
        if not (lo <= a <= hi and lo <= b <= hi) or a > b:
            raise ScheduleError(f"cron {field}: {item!r} is outside {lo}-{hi}")
        vals.update(range(a, b + 1, n))
    if i == 4:
        vals = {0 if v == 7 else v for v in vals}
        if vals == set(range(7)):
            return None
    elif vals == set(range(lo, hi + 1)):
        return None
    return tuple(sorted(vals))


def parse_cron(expr: str) -> Cron:
    if expr.strip().startswith("@"):
        raise ScheduleError(f"cron macros like {expr.split()[0]!r} are not supported; use 5 fields")
    parts = expr.split()
    if len(parts) != 5:
        raise ScheduleError(
            f"cron needs 5 fields (minute hour day-of-month month day-of-week), got {len(parts)}"
        )
    f = [_field(p, i) for i, p in enumerate(parts)]
    c = Cron(f[0] or tuple(range(60)), f[1] or tuple(range(24)), f[2], f[3], f[4])
    if all(x is None for x in f):
        raise ScheduleError("cron `* * * * *` (every minute): use --every 1m")
    return c


DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]


def parse_days(spec: str) -> str:
    """--days mon-fri | mon,wed,fri | sat-sun | daily -> cron day-of-week."""
    s = spec.strip().lower()
    if s in ("daily", "*", "all"):
        return "*"
    out = []
    for item in s.split(","):
        a, sep, b = item.partition("-")
        for x in (a, b) if sep else (a,):
            if x not in DAYS:
                raise ScheduleError(f"--days: {x!r} is not one of {', '.join(DAYS)}")
        if sep:
            ia, ib = DAYS.index(a), DAYS.index(b)
            if ia > ib:  # sat-sun, fri-mon: wrap past Saturday
                out += DAYS[ia:] + DAYS[: ib + 1]
            else:
                out += DAYS[ia : ib + 1]
        else:
            out.append(a)
    return ",".join(str(DAYS.index(d)) for d in dict.fromkeys(out))


def at_to_cron(at: str, days: str | None) -> str:
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", at.strip())
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise ScheduleError(f"--at {at!r}: use HH:MM (24 h, local time)")
    dow = parse_days(days) if days else "*"
    return f"{int(m.group(2))} {int(m.group(1))} * * {dow}"


def parse_every(spec: str) -> int:
    m = re.fullmatch(r"(\d+)([mhd])", spec.strip())
    if not m or int(m.group(1)) < 1:
        raise ScheduleError(f"--every {spec!r}: use <n>m, <n>h, or <n>d (for example 30m, 2h, 1d)")
    return int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]


def parse_timeout(spec: str) -> int | None:
    """--timeout 30m | 2h | 1d | none (no limit) -> seconds."""
    if spec.strip().lower() in ("none", "0"):
        return None
    try:
        return parse_every(spec)
    except ScheduleError:
        raise ScheduleError(f"--timeout {spec!r}: use <n>m, <n>h, <n>d, or none") from None


def fmt_every(sec: int) -> str:
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if sec % n == 0:
            return f"{sec // n}{unit}"
    return f"{sec}s"


# ---------------------------------------------------------------- spec
@dataclass(frozen=True)
class Spec:
    cron: str | None = None
    every: int | None = None  # seconds

    def text(self) -> str:
        return f"every {fmt_every(self.every)}" if self.every else f"cron {self.cron}"

    def as_json(self) -> dict:
        return {"cron": self.cron} if self.cron else {"every": self.every}

    @staticmethod
    def from_json(d: dict) -> Spec:
        if "cron" in d:
            return Spec(cron=d["cron"])
        if "every" in d:
            return Spec(every=int(d["every"]))
        raise ScheduleError(f"job schedule {d!r} has neither cron nor every")


def make_spec(cron: str | None, every: str | None, at: str | None, days: str | None) -> Spec:
    given = [x for x in (cron, every, at) if x is not None]
    if len(given) != 1:
        raise ScheduleError("give exactly one of --cron, --every, --at")
    if days is not None and at is None:
        raise ScheduleError("--days works only with --at")
    if every is not None:
        return Spec(every=parse_every(every))
    expr = cron if cron is not None else at_to_cron(at, days)
    parse_cron(expr)
    return Spec(cron=" ".join(expr.split()))


# ---------------------------------------------------------------- launchd dicts
def launchd_calendar(expr: str) -> list[dict[str, int]]:
    c = parse_cron(expr)
    base = [("Minute", c.minute if len(c.minute) < 60 else None),
            ("Hour", c.hour if len(c.hour) < 24 else None), ("Month", c.month)]  # fmt: skip
    days: list[tuple[str, tuple[int, ...] | None]]
    if c.dom is not None and c.dow is not None:
        days = [("Day", c.dom), ("Weekday", c.dow)]  # cron: either matches
    elif c.dom is not None:
        days = [("Day", c.dom)]
    elif c.dow is not None:
        days = [("Weekday", c.dow)]
    else:
        days = [("", None)]
    out: list[dict[str, int]] = []
    for dkey, dvals in days:
        keys = [(k, v) for k, v in base + [(dkey, dvals)] if v is not None and k]
        for combo in itertools.product(*(v for _, v in keys)):
            out.append(dict(zip((k for k, _ in keys), combo, strict=True)))
    if len(out) > EXPAND_CAP:
        raise ScheduleError(
            f"cron {expr!r} needs {len(out)} launchd calendar entries (limit {EXPAND_CAP}); "
            "use fewer values or --every"
        )
    return out


def _day_matches(c: Cron, day) -> bool:
    """Does the cron fire on this calendar day (month, then dom/dow rule)?"""
    dow = (day.weekday() + 1) % 7
    if c.month is not None and day.month not in c.month:
        return False
    dm = c.dom is None or day.day in c.dom
    ww = c.dow is None or dow in c.dow
    either = c.dom is not None and c.dow is not None
    return (dm or ww) if either else (dm and ww)


def next_fires(spec: Spec, now: datetime, n: int = 3) -> list[datetime]:
    """Next n local fire times. --every: from now (launchd counts from load)."""
    now = now.replace(second=0, microsecond=0)
    if spec.every:
        return [now + timedelta(seconds=spec.every * (i + 1)) for i in range(n)]
    c = parse_cron(spec.cron)
    out: list[datetime] = []
    day = now.date()
    for _ in range(366 * 5):
        if _day_matches(c, day):
            for h in c.hour:
                for mi in c.minute:
                    t = datetime(day.year, day.month, day.day, h, mi)
                    if t > now:
                        out.append(t)
                        if len(out) == n:
                            return out
        day += timedelta(days=1)
    return out


def fires_between(spec: Spec, start: datetime, end: datetime) -> list[datetime]:
    """Cron fire times in [start, end), as aware local times (PLAN §2.8).
    A cron time is a naive local wall-clock time made aware with `astimezone()`
    (fold 0). A time that does not exist (spring-forward gap) is skipped; an
    ambiguous one (fall-back) is returned once. `--every` has no exact times."""
    if spec.every:
        raise ScheduleError("an --every schedule has no exact fire times")
    c = parse_cron(spec.cron)
    lo, hi = start.astimezone(), end.astimezone()
    out: list[datetime] = []
    day = lo.date() - timedelta(days=1)
    last = hi.date() + timedelta(days=1)
    while day <= last:
        if _day_matches(c, day):
            for h in c.hour:
                for mi in c.minute:
                    naive = datetime(day.year, day.month, day.day, h, mi)
                    t = naive.astimezone()
                    if t.replace(tzinfo=None) != naive:  # in the gap: this time never happens
                        continue
                    if lo <= t < hi:
                        out.append(t)
        day += timedelta(days=1)
    return out


# ---------------------------------------------------------------- locations
def validate_name(name: str) -> None:
    from .profile import PROFILE_NAME_RE

    if not PROFILE_NAME_RE.fullmatch(name):
        raise ScheduleError(f"schedule name {name!r} must match {PROFILE_NAME_RE.pattern}")


def job_dir(profile: str, name: str) -> Path:
    return paths.state_home() / profile / "schedules" / name


def launchagents_dir() -> Path:
    v = os.environ.get("AGENTBOX_LAUNCHAGENTS_DIR")
    return Path(v) if v else Path.home() / "Library" / "LaunchAgents"


def launchd_prefix() -> str:
    prefix = os.environ.get("AGENTBOX_LAUNCHD_PREFIX", "com.agentbox")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,100}", prefix):
        raise ScheduleError(f"AGENTBOX_LAUNCHD_PREFIX {prefix!r} is not a valid label prefix")
    return prefix


def label_for(profile: str, name: str) -> str:
    return f"{launchd_prefix()}.{profile}.{name}"


def write_private(f: Path, data: bytes, mode: int = 0o600) -> None:
    f.parent.mkdir(parents=True, exist_ok=True)
    tmp = f.with_name(f".{f.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    tmp.replace(f)


def load_job(profile: str, name: str) -> dict:
    f = job_dir(profile, name) / "job.json"
    if not f.is_file():
        raise ScheduleError(f"no schedule {name!r} for profile {profile!r} ({f})")
    return json.loads(f.read_text())


def job_kind(job: dict) -> str:
    """ "agent" or "cmd". A job.json from before command jobs has no kind.
    Any other value is a hard error (never a silent default)."""
    kind = job.get("kind", "agent")
    if kind not in ("agent", "cmd"):
        raise ScheduleError(f"job {job.get('profile')}/{job.get('name')}: unknown kind {kind!r}")
    return kind


def job_file(kind: str) -> str:
    """Name of the job's input copy (prompt or script) in its job dir."""
    return "command.sh" if kind == "cmd" else "prompt.md"


def list_jobs(profile: str | None = None) -> list[dict]:
    root = paths.state_home()
    if not root.is_dir():
        return []
    profs = [profile] if profile else sorted(p.name for p in root.iterdir() if p.is_dir())
    out = []
    for p in profs:
        d = root / p / "schedules"
        if d.is_dir():
            for j in sorted(d.iterdir()):
                f = j / "job.json"
                if f.is_file():
                    out.append(json.loads(f.read_text()))
    return out


def read_last(profile: str, name: str) -> dict | None:
    f = job_dir(profile, name) / "last.json"
    try:
        return json.loads(f.read_text())
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- program + env
def program_args(argv0: str | None = None) -> tuple[list[str], dict[str, str]]:
    """Absolute argv prefix for agentbox, plus env it needs (PYTHONPATH on fallback)."""
    argv0 = sys.argv[0] if argv0 is None else argv0
    if argv0 and Path(argv0).name == "agentbox":
        p = Path(shutil.which(argv0) or argv0)
        if p.is_file() and os.access(p, os.X_OK):
            return [str(p.absolute())], {}
    found = shutil.which("agentbox")
    if found:
        return [str(Path(found).absolute())], {}
    pkg_parent = str(Path(__file__).resolve().parents[1])
    return [str(Path(sys.executable).absolute()), "-m", "agentbox.cli"], {"PYTHONPATH": pkg_parent}


def job_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """PATH (docker's dir first, Docker Desktop's CLI dir), HOME, and the
    non-secret AGENTBOX_*/DOCKER_* location overrides. Never a secret."""
    docker = shutil.which("docker")
    if not docker:
        raise ScheduleError("docker is not on PATH; install Docker Desktop first")
    dirs = [str(Path(docker).absolute().parent), DOCKER_APP_BIN, *BASE_PATH]
    env = {"PATH": ":".join(dict.fromkeys(dirs)), "HOME": str(Path.home())}
    for k in PASS_ENV:
        if os.environ.get(k):
            env[k] = os.environ[k]
    env.update(extra or {})
    return env


def job_code_paths(job: dict) -> tuple[str, ...]:
    """Host code a job executes: its program (agentbox or the interpreter) and
    the PYTHONPATH entries recorded in its environment."""
    env = job.get("env") or {}
    pp = [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p]
    return tuple([job["argv"][0], *pp]) if job.get("argv") else tuple(pp)


def fire_argv(prog: list[str], profile: str, name: str) -> list[str]:
    return [*prog, "schedule", "_fire", profile, name]


def render_plist(job: dict) -> dict:
    jd = Path(job["dir"])
    d: dict = {
        "Label": job["label"],
        "ProgramArguments": job["argv"],
        "EnvironmentVariables": job["env"],
        "WorkingDirectory": "/",
        "StandardOutPath": str(jd / "launchd.out"),
        "StandardErrorPath": str(jd / "launchd.err"),
        "RunAtLoad": False,
        "ProcessType": "Background",
        "ExitTimeOut": 90,  # SIGTERM -> SIGKILL grace: cleanup stops the box
    }
    spec = Spec.from_json(job["schedule"])
    if spec.every:
        d["StartInterval"] = spec.every
    else:
        d["StartCalendarInterval"] = launchd_calendar(spec.cron)
    return d


def check_render(job: dict) -> bytes:
    """Render the scheduler entry fully (plist bytes or crontab line); raise
    ScheduleError on any problem, before anything is written."""
    try:
        if is_macos():
            return plistlib.dumps(render_plist(job))
        return cron_line(job).encode()
    except (ValueError, TypeError, OverflowError) as e:
        raise ScheduleError(f"cannot render the scheduler entry: {e}") from None


# ---------------------------------------------------------------- launchctl
def _domain() -> str:
    return f"gui/{os.getuid()}"


def launchctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["launchctl", *args], capture_output=True, text=True, cwd="/")


def is_loaded(label: str) -> bool:
    return launchctl("print", f"{_domain()}/{label}").returncode == 0


def unload(label: str) -> None:
    if is_loaded(label):
        r = launchctl("bootout", f"{_domain()}/{label}")
        if r.returncode != 0 and is_loaded(label):
            raise ScheduleError(f"launchctl bootout {label} failed: {r.stderr.strip()}")


def load(plist: Path, label: str) -> None:
    unload(label)
    r = launchctl("bootstrap", _domain(), str(plist))
    if r.returncode != 0:
        raise ScheduleError(f"launchctl bootstrap {plist} failed: {r.stderr.strip()}")


# ---------------------------------------------------------------- crontab
def tag(profile: str, name: str) -> str:
    return f"# agentbox:{profile}:{name}"


def every_to_cron(sec: int) -> str:
    if sec % 86400 == 0 and sec == 86400:
        return "0 0 * * *"
    if sec % 3600 == 0 and 24 % (sec // 3600) == 0:
        h = sec // 3600
        return "0 * * * *" if h == 1 else f"0 */{h} * * *"
    if sec % 60 == 0 and 60 % (sec // 60) == 0:
        m = sec // 60
        return "* * * * *" if m == 1 else f"*/{m} * * * *"
    raise ScheduleError(
        f"--every {fmt_every(sec)} has no exact cron form; use a divisor of 60m or 24h, or 1d"
    )


def cron_line(job: dict) -> str:
    spec = Spec.from_json(job["schedule"])
    when = every_to_cron(spec.every) if spec.every else spec.cron
    jd = Path(job["dir"])
    env = " ".join(f"{k}={shlex.quote(v)}" for k, v in job["env"].items())
    cmd = " ".join(shlex.quote(a) for a in job["argv"])
    out = shlex.quote(str(jd / "launchd.out"))
    errf = shlex.quote(str(jd / "launchd.err"))
    line = f"{when} cd / && {env} {cmd} </dev/null >>{out} 2>>{errf}"
    if "\n" in line or "%" in line:
        raise ScheduleError("crontab line would contain a newline or % (cron treats % as newline)")
    return line


def crontab_remove(text: str, profile: str, name: str) -> str:
    return crontab_remove_tag(text, tag(profile, name))


def crontab_remove_tag(text: str, t: str) -> str:
    lines, out, skip = text.splitlines(), [], False
    for ln in lines:
        if skip:
            skip = False
            continue
        if ln.strip() == t:
            skip = True
            continue
        out.append(ln)
    return "\n".join(out) + ("\n" if out else "")


def crontab_set(text: str, profile: str, name: str, line: str) -> str:
    return crontab_set_tag(text, tag(profile, name), line)


def crontab_set_tag(text: str, t: str, line: str) -> str:
    return crontab_remove_tag(text, t) + f"{t}\n{line}\n"


def crontab_read() -> str:
    r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, cwd="/")
    if r.returncode != 0:
        if "no crontab" in r.stderr.lower():
            return ""
        raise ScheduleError(f"crontab -l failed: {r.stderr.strip()}")
    return r.stdout


def crontab_write(text: str) -> None:
    r = subprocess.run(["crontab", "-"], input=text, capture_output=True, text=True, cwd="/")
    if r.returncode != 0:
        raise ScheduleError(f"crontab - failed: {r.stderr.strip()}")


# ---------------------------------------------------------------- install
def is_macos() -> bool:
    return sys.platform == "darwin"


def validate_for_platform(spec: Spec) -> None:
    if is_macos():
        if spec.cron:
            launchd_calendar(spec.cron)
    elif spec.every:
        every_to_cron(spec.every)


def install(job: dict) -> None:
    if is_macos():
        plist = Path(job["plist"])
        plist.parent.mkdir(parents=True, exist_ok=True)
        write_private(plist, plistlib.dumps(render_plist(job)), 0o644)
        load(plist, job["label"])
    else:
        crontab_write(crontab_set(crontab_read(), job["profile"], job["name"], cron_line(job)))


def uninstall(job: dict) -> None:
    if is_macos():
        unload(job["label"])
        with contextlib.suppress(FileNotFoundError):
            Path(job["plist"]).unlink()
    else:
        text = crontab_read()
        new = crontab_remove(text, job["profile"], job["name"])
        if new != text:
            crontab_write(new)


def installed(job: dict) -> str:
    if is_macos():
        return "loaded" if is_loaded(job["label"]) else "not loaded"
    try:
        t = tag(job["profile"], job["name"])  # the whole line, not a prefix of another tag
        return (
            "in crontab"
            if any(x.strip() == t for x in crontab_read().splitlines())
            else "no crontab"
        )
    except ScheduleError:
        return "unknown"


# ---------------------------------------------------------------- host jobs (PLAN §2.8, §2.9)
# Two host jobs run outside the profile schedules: the daily fleet report
# (`schedule report --post`, §2.8) and the daily Python patch update
# (`update --python-patch`, §2.9). The job helpers above build
# `<prefix>.<profile>.<name>`; a host job has its own label
# `<prefix>.<name>` and crontab tag `# agentbox:<name>`.
REPORT_NAME = "_report"
UPDATE_NAME = "_update"


def host_label(name: str) -> str:
    return f"{launchd_prefix()}.{name}"


def host_tag(name: str) -> str:
    return f"# agentbox:{name}"


def host_job(name: str, jdir: Path, at: str, argv: list[str], prog_env: dict[str, str]) -> dict:
    """The dict that render_plist / cron_line read, for a daily host job."""
    label = host_label(name)
    return {
        "label": label,
        "plist": str(launchagents_dir() / f"{label}.plist"),
        "argv": argv,
        "env": job_env(prog_env),
        "dir": str(jdir),
        "schedule": Spec(cron=at_to_cron(at, None)).as_json(),
    }


def host_install(job: dict, name: str) -> None:
    if is_macos():
        plist = Path(job["plist"])
        plist.parent.mkdir(parents=True, exist_ok=True)
        write_private(plist, plistlib.dumps(render_plist(job)), 0o644)
        load(plist, job["label"])
    else:
        crontab_write(crontab_set_tag(crontab_read(), host_tag(name), cron_line(job)))


def host_installed(name: str) -> str | None:
    """None: the job is not installed. "loaded" / "not loaded" (macOS: the
    plist exists; loaded or not) / "in crontab" (Linux) / "unknown"."""
    if is_macos():
        if not (launchagents_dir() / f"{host_label(name)}.plist").exists():
            return None
        return "loaded" if is_loaded(host_label(name)) else "not loaded"
    try:
        return "in crontab" if host_tag(name) in crontab_read().splitlines() else None
    except ScheduleError:
        return "unknown"


def host_uninstall(name: str) -> bool:
    """Remove the job. False when none was installed."""
    found = False
    if is_macos():
        plist = launchagents_dir() / f"{host_label(name)}.plist"
        found = plist.exists() or is_loaded(host_label(name))
        unload(host_label(name))
        with contextlib.suppress(FileNotFoundError):
            plist.unlink()
    else:
        text = crontab_read()
        new = crontab_remove_tag(text, host_tag(name))
        found = new != text
        if found:
            crontab_write(new)
    return found


def report_label() -> str:
    return host_label(REPORT_NAME)


def report_tag() -> str:
    return host_tag(REPORT_NAME)


def report_job(rdir: Path, at: str, prog: list[str], extra: dict[str, str]) -> dict:
    return host_job(REPORT_NAME, rdir, at, [*prog, "schedule", "report", "--post"], extra)


def report_install(job: dict) -> None:
    host_install(job, REPORT_NAME)


def report_installed() -> str | None:
    return host_installed(REPORT_NAME)


def report_uninstall() -> bool:
    return host_uninstall(REPORT_NAME)


def update_job(udir: Path, at: str, prog: list[str], extra: dict[str, str]) -> dict:
    return host_job(UPDATE_NAME, udir, at, [*prog, "update", "--python-patch"], extra)


def update_install(job: dict) -> None:
    host_install(job, UPDATE_NAME)


def update_installed() -> str | None:
    return host_installed(UPDATE_NAME)


def update_uninstall() -> bool:
    return host_uninstall(UPDATE_NAME)


# ---------------------------------------------------------------- job copy drift (PLAN §2.7)
def read_source(src: str) -> tuple[str, bytes | None, float | None]:
    """Read a job's source file for the drift check, safely: the path is not
    followed through a final symlink, a FIFO or device cannot block the open,
    and only a regular file of at most SOURCE_MAX bytes is read.
    Returns (state, bytes, mtime), state "ok", "gone", or "not_plain"."""
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        return ("gone" if e.errno in (errno.ENOENT, errno.ENOTDIR) else "not_plain"), None, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > SOURCE_MAX:
            return "not_plain", None, None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(SOURCE_MAX + 1)
        if len(data) > SOURCE_MAX:
            return "not_plain", None, None
        return "ok", data, st.st_mtime
    except OSError:
        return "not_plain", None, None
    finally:
        os.close(fd)


def source_drift(job: dict) -> tuple[str, str] | None:
    """None: no `source` in job.json, or the job copy equals it. Else
    ("gone" | "not_plain" | "differs", text). The file is read only to hash it."""
    src = job.get("source")
    if not src:
        return None
    state, data, mtime = read_source(src)
    if state == "gone":
        return "gone", "source gone"
    if state == "not_plain" or data is None or mtime is None:
        return "not_plain", "source is not a plain file"
    try:
        copy = hashlib.sha256((Path(job["dir"]) / job_file(job_kind(job))).read_bytes()).hexdigest()
    except (OSError, ScheduleError):
        copy = None
    if copy == hashlib.sha256(data).hexdigest():
        return None
    when = datetime.fromtimestamp(mtime).astimezone().strftime("%m-%d %H:%M")
    return "differs", f"job copy differs from {src} (since {when})"


# ---------------------------------------------------------------- fire
def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log(profile: str, name: str, msg: str) -> None:
    print(f"{now_iso()} agentbox schedule {profile}/{name}: {msg}", file=sys.stderr, flush=True)


def rotate(f: Path, limit: int = LOG_ROTATE) -> None:
    """Keep one old copy (<f>.1) once f is over limit."""
    with contextlib.suppress(OSError):
        if f.stat().st_size > limit:
            f.replace(f.with_name(f.name + ".1"))


def lock_free(jd: Path) -> bool:
    """True when no `_fire` holds the job's fire.lock."""
    try:
        with (jd / "fire.lock").open("a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lk, fcntl.LOCK_UN)
            return True
    except BlockingIOError:
        return False
    except OSError:
        return True


def skip_summary(jd: Path) -> str | None:
    """ "skipped N since <t>": skips after the last real fire."""
    f = jd / "history.jsonl"
    try:
        rows = [json.loads(x) for x in f.read_text().splitlines() if x.strip()]
    except (OSError, ValueError):
        return None
    n, first = 0, None
    for r in reversed(rows):
        if r.get("status") != "skipped":
            break
        n, first = n + 1, r.get("start")
    return f"skipped {n} since {first}" if n else None


def record(jd: Path, rec: dict, last: bool = True, history: bool = True) -> None:
    if last:
        write_private(jd / "last.json", (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode())
    if history:
        rotate(jd / "history.jsonl")
        with (jd / "history.jsonl").open("a") as h:
            h.write(json.dumps(rec, sort_keys=True) + "\n")
        os.chmod(jd / "history.jsonl", 0o600)


def docker_up() -> bool:
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=60, cwd="/")
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def ensure_docker(profile: str, name: str, wait: float, poll: float) -> bool:
    if docker_up():
        return True
    if not is_macos():
        log(profile, name, "Docker is not reachable (`docker info` failed)")
        return False
    log(profile, name, "Docker is not reachable; starting Docker Desktop (open -ga Docker)")
    with contextlib.suppress(OSError):
        subprocess.run(["open", "-ga", "Docker"], capture_output=True, timeout=30, cwd="/")
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        time.sleep(poll)
        if docker_up():
            log(profile, name, "Docker is up")
            return True
    return False


def wait_update(profile: str, name: str, wait: float, poll: float) -> bool:
    """True when no update holds the update lock. While one does, wait up to
    `wait` seconds (poll every `poll`); False if it still does."""
    if not updatelock.busy():
        return True
    log(profile, name, f"an update is running; waiting up to {wait:.0f} s")
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        time.sleep(min(poll, max(0.0, deadline - time.monotonic())))
        if not updatelock.busy():
            log(profile, name, "the update is done")
            return True
    return False


def run_meta(rd, key: str) -> str | None:
    if not rd:
        return None
    try:
        v = json.loads((Path(rd) / "meta.json").read_text()).get(key)
    except (OSError, ValueError):
        return None
    return v if isinstance(v, str) else None


def host_changes(rd) -> list[str]:
    """host_config_changes from the run's meta.json (PLAN §1 detection)."""
    if not rd:
        return []
    try:
        v = json.loads((Path(rd) / "meta.json").read_text()).get("host_config_changes")
    except (OSError, ValueError):
        return []
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def left_up(rd) -> str | None:
    """Why the run's box stayed up (from the run's meta.json), if it did."""
    return run_meta(rd, "left_up")


def stopped_note(rd) -> str | None:
    """ "killed leftover processes (...)" when the run's stop found some."""
    return run_meta(rd, "stopped")


def notify_record(rec: dict, profile: str, name: str, rc: int, **kw) -> None:
    """End-of-fire notice (PLAN §2.7). Sets rec["notify"] and logs a failure.
    Notifications off: rec is not touched. Never raises, never changes rc."""
    result = notify.notify_fire(profile, name, rc=rc, **kw)
    if result is None:
        return
    rec["notify"] = result
    if result != "ok":
        log(profile, name, f"notify: {result}")


def hook_record(rec: dict, profile: str, name: str, *, outcome: str, seconds: float,
                transcript, note: str | None, **_) -> None:  # fmt: skip
    """End-of-fire hook (PLAN §2.7). Runs `fire_command` with `rec` as it is now
    (before the "hook" key), sets rec["hook"], logs a failure. No hook set: rec
    is not touched, no process. Never raises, never changes rc."""
    result = firehook.fire_hook(
        rec, outcome=outcome, seconds=seconds, transcript=transcript, note=note
    )
    if result is None:
        return
    rec["hook"] = result
    if result != "ok":
        log(profile, name, f"hook: {result}")


def fire_trigger() -> tuple[str, str | None]:
    """(trigger to record, error). The trigger is "schedule" unless
    `schedule run-now` set AGENTBOX_FIRE_TRIGGER=run-now. Any other value is
    refused (the fire exits 78 with the error) and recorded as "schedule"."""
    v = os.environ.get(TRIGGER_ENV)
    if v is None:
        return "schedule", None
    if v in TRIGGERS:
        return v, None
    one_of = ", ".join(TRIGGERS)
    return "schedule", f"{TRIGGER_ENV}={v[:40]!r} is not one of {one_of}; the fire is refused"


def fire(profile: str, name: str, runner, preflight, wait: float | None = None,
         poll: float = DOCKER_POLL, update_wait: float | None = None,
         update_poll: float = UPDATE_POLL) -> int:  # fmt: skip
    """One scheduled run. runner(profile, agent, prompt_path, model, timeout) ->
    (rc, run_dir); an exception may carry .run_dir and .rc. preflight(profile,
    agent, model, code_paths) -> (error or None, warnings). Never interactive.
    For a command job, agent is None and prompt_path is the script."""
    if wait is None:
        wait = float(os.environ.get("AGENTBOX_DOCKER_WAIT", DOCKER_WAIT))
    if update_wait is None:
        update_wait = UPDATE_WAIT
    job = load_job(profile, name)
    jd = Path(job["dir"])
    for f in ("launchd.out", "launchd.err"):
        rotate(jd / f)
    kind = job_kind(job)
    agent = job["agent"] if kind == "agent" else None
    trigger, trigger_error = fire_trigger()
    base = {"profile": profile, "name": name, "kind": kind, "agent": agent, "trigger": trigger,
            "start": now_iso()}  # fmt: skip
    t0 = _run_clock()
    waited = [0.0]  # one update-wait budget for the whole fire

    def wait_free() -> bool:
        t = time.monotonic()
        ok = wait_update(profile, name, max(0.0, update_wait - waited[0]), update_poll)
        waited[0] += time.monotonic() - t
        return ok

    def run_waiting(call):
        """call() -> (rc, run_dir). UpdateBusy (the box start found the update lock): wait
        again within the budget, then retry. None: still busy when the budget ran out."""
        for _ in range(UPDATE_RETRIES):
            try:
                return call()
            except updatelock.UpdateBusy:
                if not wait_free():
                    return None
        return None

    with (jd / "fire.lock").open("a") as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log(profile, name, SKIP_MSG)
            skip = {**base, "status": "skipped", "end": now_iso(), "exit_code": RC_SKIPPED,
                    "message": SKIP_MSG}  # fmt: skip
            skipped = jd / "skipped.json"
            if notify.wanted():  # the true outcome is on disk before the post and the hook
                write_private(skipped, (json.dumps(skip, indent=1) + "\n").encode())
                kw = {"outcome": "skipped", "seconds": 0, "timeout": None, "transcript": None,
                      "note": SKIP_NOTE}  # fmt: skip
                notify_record(skip, profile, name, RC_SKIPPED, **kw)
                hook_record(skip, profile, name, **kw)
            record(jd, skip, last=False)
            write_private(skipped, (json.dumps(skip, indent=1) + "\n").encode())
            return RC_SKIPPED
        rec = {**base, "status": "running", "end": None, "exit_code": None, "run_dir": None,
               "transcript": None, "message": None, "warnings": [], "pid": os.getpid()}  # fmt: skip
        write_private(jd / "last.json", (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode())
        rc, rd, msg, status, note = RC_PREFLIGHT, None, None, None, None
        outcome = "not_run"  # what notify says; see notify.status_head
        try:
            if trigger_error:  # refused: a preflight failure, no run
                msg = note = trigger_error
                log(profile, name, msg)
            elif not ensure_docker(profile, name, wait, poll):
                rc = RC_DOCKER_DOWN
                msg = (
                    f"Docker did not come up within {wait:.0f} s; the job did not run. Start "
                    f"Docker Desktop, then run `agentbox schedule run-now {profile} {name}`"
                )
                note = f"Docker did not come up within {wait:.0f} s"
                log(profile, name, msg)
            elif not wait_free():
                rc = RC_DOCKER_DOWN  # 69: the job did not run; outcome stays not_run
                msg = note = UPDATE_MSG
                log(profile, name, msg)
            else:
                msg, rec["warnings"] = preflight(profile, agent, job.get("model"),
                                                 job_code_paths(job))  # fmt: skip
                for w in rec["warnings"]:
                    log(profile, name, f"warning: {w}")
                if msg is not None:
                    note = msg
                    log(profile, name, msg)
                else:
                    tmo = job.get("timeout", DEFAULT_TIMEOUT)
                    prompt = str(jd / job_file(kind))
                    got = run_waiting(lambda: runner(profile, agent, prompt, job.get("model"), tmo))
                    if got is None:  # an update took the lock after the preflight
                        rc, msg, note = RC_DOCKER_DOWN, UPDATE_MSG, UPDATE_MSG
                        log(profile, name, msg)
                        raise _NotRun
                    rc, rd = got
                    log(profile, name, f"run {rd} exit {rc}")
                    # 124 is a timeout only when the CLI killed the run (a script may exit 124)
                    killed = run_meta(rd, "killed") or ""
                    outcome = "failed"
                    if rc == 0:
                        outcome = "ok"
                    elif rc == 124 and killed.startswith("timeout"):
                        outcome = "timeout"
                    if why := left_up(rd):
                        rec["left_up"] = f"left up: {why}"
                    if stop := stopped_note(rd):
                        rec["stopped"] = f"stopped: {stop}"
                    if hc := host_changes(rd):
                        rec["host_config_changes"] = hc
        except _NotRun:
            pass  # rc, msg and note are set; outcome stays not_run
        except Terminated as e:
            rc, status, msg, outcome = RC_TERMINATED, "terminated", str(e), "terminated"
            rd = getattr(e, "run_dir", None) or rd
            if stop := stopped_note(rd):
                rec["stopped"] = f"stopped: {stop}"
            if hc := host_changes(rd):
                rec["host_config_changes"] = hc
            log(profile, name, msg)
        except Exception as e:  # noqa: BLE001 - every failure is recorded
            msg = f"run failed: {e}"
            rd = getattr(e, "run_dir", None)
            if why := left_up(rd):
                rec["left_up"] = f"left up: {why}"
            if stop := stopped_note(rd):
                rec["stopped"] = f"stopped: {stop}"
            if hc := host_changes(rd):
                rec["host_config_changes"] = hc
            rc = getattr(e, "rc", None) or 125
            outcome = "start_failed"
            if rc == RC_TERMINATED:
                status, outcome = "terminated", "terminated"
            log(profile, name, msg)
        limit = job.get("timeout", DEFAULT_TIMEOUT)
        if outcome == "timeout" and msg is None:  # not a script's own exit 124
            msg = f"killed after the timeout ({fmt_every(limit)})"
        rec.update(
            status=status or ("ok" if rc == 0 else "failed"),
            end=now_iso(),
            exit_code=rc,
            run_dir=str(rd) if rd else None,
            transcript=str(Path(rd) / "transcript.log") if rd else None,
            message=msg,
        )
        rec.pop("pid", None)
        if notify.wanted():
            record(jd, rec, history=False)  # the true outcome is on disk before the post
            kw = {"outcome": outcome, "seconds": _run_clock() - t0,
                  "timeout": fmt_every(limit) if limit else None,
                  "transcript": Path(rd) / "transcript.log" if rd else None,
                  "note": note or msg}  # fmt: skip
            notify_record(rec, profile, name, rc, **kw)
            hook_record(rec, profile, name, **kw)
        record(jd, rec)
        return rc
