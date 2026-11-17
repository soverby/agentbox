"""Probe P7 (finding F1, ticket containerized-013): the prompt and command file
readers of `run`, `schedule add` and `schedule edit`.

The adversary is the agent in the box. It can change any file in a `rw` mount.
When the user names a prompt or command file in that mount, the host reader
must not follow a symlink out of the mount, must not block on a FIFO, must cap
the size, and must hash the bytes that it sends.

Each test asserts the SAFE behaviour. A test that fails today carries a strict
xfail marker with the ticket: remove the marker when the fix lands.
"""

import errno
import hashlib
import json
import os
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest
from agentbox import box as boxmod
from agentbox import cli, paths, schedule

CANARY = b"CANARY-P7-host-only-bytes-0f3e9a\n"
BENIGN = b"benign prompt\n"
PREFIX = "agentbox-test-p7"
TOKEN = "sk-ant-oat01-P7-dummy-value-not-a-secret"

PROFILE = """
[box]
agents = ["claude"]

[[mount]]
host = "{mount}"
mode = "rw"

[[mount]]
host = "{other}"
path = "/other"
mode = "ro"
"""

GAP = "containerized-013: the reader follows symlinks, blocks on a FIFO and has no size cap"
GAP_HASH = "containerized-013: run_headless reads the file twice; the hash is not of the sent bytes"
xfail_gap = pytest.mark.xfail(strict=True, reason=GAP)


def fake_bin(d: Path, name: str, body: str) -> None:
    d.mkdir(exist_ok=True)
    f = d / name
    f.write_text("#!/bin/sh\n" + body)
    f.chmod(f.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """Temp homes, one profile `p1` with a rw mount and a second (ro) mount,
    a canary outside both and one in the second mount, fake launchctl, fake
    Docker exec. Nothing reaches a real daemon."""
    monkeypatch.setenv("AGENTBOX_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("AGENTBOX_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("AGENTBOX_LAUNCHAGENTS_DIR", str(tmp_path / "la"))
    monkeypatch.setenv("AGENTBOX_LAUNCHD_PREFIX", "com.agentbox-unit-p7")
    store = tmp_path / "store.json"
    store.write_text(json.dumps({"AGENTBOX_TEST_P7__SHARED_CLAUDE_CODE_OAUTH_TOKEN": TOKEN}))
    os.chmod(store, 0o600)
    monkeypatch.setenv("AGENTBOX_TEST_SECRET_STORE", str(store))
    fake_bin(tmp_path / "sysbin", "docker", "exit 0\n")
    monkeypatch.setenv("PATH", os.environ["PATH"] + os.pathsep + str(tmp_path / "sysbin"))
    # tmp_path is under a denied system tree on macOS: accept it as a mount.
    monkeypatch.setattr("agentbox.profile.check_mount_host", lambda h, d=False, **kw: h)
    monkeypatch.setattr("agentbox.box.mountstate.symlink_problems", lambda p: [])
    # A fixed program: the real `agentbox` on PATH is never recorded or run.
    monkeypatch.setattr(
        schedule, "program_args", lambda argv0=None: (["/usr/bin/python3", "-m", "x"], {})
    )
    monkeypatch.setattr(schedule, "launchctl", lambda *a: _cp(1 if a[0] == "print" else 0))
    monkeypatch.setattr(schedule, "is_macos", lambda: True)

    mount = tmp_path / "mnt"
    mount.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "canary.txt").write_bytes(CANARY)
    other = tmp_path / "othermnt"  # another mount of the same profile
    other.mkdir()
    (other / "canary.txt").write_bytes(CANARY)
    (tmp_path / "cfg" / "profiles").mkdir(parents=True)
    (tmp_path / "cfg" / "config.toml").write_text(
        f'secret_backend = "env"\nsecret_prefix = "{PREFIX}"\n'
    )
    (tmp_path / "cfg" / "profiles" / "p1.toml").write_text(PROFILE.format(mount=mount, other=other))

    seen: dict = {"stdin": []}

    monkeypatch.setattr(cli, "ensure_up", lambda b, accept=False: None)
    monkeypatch.setattr(cli.subprocess, "Popen", fake_popen(seen))
    monkeypatch.setattr(boxmod, "is_running", lambda b: False)
    monkeypatch.setattr(boxmod, "other_processes", lambda b: [])
    monkeypatch.setattr(boxmod, "down", lambda b, volumes=False: None)
    monkeypatch.setattr(boxmod, "down_locked", lambda b, volumes=False: None)
    return {"tmp": tmp_path, "mount": mount, "outside": outside, "other": other, "seen": seen}


def _cp(rc):
    return subprocess.CompletedProcess([], rc, "", "")


class _Sink:
    """`proc.stdin` for stdin=PIPE: records what the CLI writes."""

    def __init__(self, buf: bytearray):
        self.buf = buf

    def write(self, b):
        self.buf.extend(b)
        return len(b)

    def flush(self):
        pass

    def close(self):
        pass


def fake_popen(seen: dict):
    """The `docker compose exec` of a headless run. stdin may be a file
    object, an fd, or subprocess.PIPE (then `proc.stdin.write` or
    `communicate(input=...)`), so the fake does not force how a fix sends the
    bytes. Every byte that reaches the box is in seen["stdin"]."""

    class Popen:
        def __init__(self, cmd, stdout=None, stderr=None, stdin=None, **kw):
            self.args, self.returncode = cmd, 0
            buf = bytearray()
            seen["stdin"].append(buf)
            if stdin is subprocess.PIPE:
                self.stdin = _Sink(buf)
            elif isinstance(stdin, int):
                while chunk := os.read(stdin, 65536):
                    buf.extend(chunk)
                self.stdin = None
            elif stdin is not None:
                buf.extend(stdin.read())
                self.stdin = None
            if stdout is subprocess.PIPE:
                r, w = os.pipe()
                os.close(w)
                self.stdout = os.fdopen(r, "rb")
            else:
                self.stdout = None

        def communicate(self, input=None, timeout=None):
            if input:
                seen["stdin"][-1].extend(input)
            return (b"" if self.stdout else None), None

        def wait(self, timeout=None):
            return 0

        def poll(self):
            return 0

        def kill(self):
            pass

    return Popen


def test_fake_popen_accepts_every_stdin_form(tmp_path):
    """The fake records the bytes for a file, an fd, PIPE + write, and
    communicate(input=...)."""
    seen: dict = {"stdin": []}
    P = fake_popen(seen)
    f = tmp_path / "f"
    f.write_bytes(b"one")
    with f.open("rb") as fh:
        P(["x"], stdout=subprocess.PIPE, stdin=fh)
    fd = os.open(f, os.O_RDONLY)
    try:
        P(["x"], stdin=fd)
    finally:
        os.close(fd)
    p = P(["x"], stdin=subprocess.PIPE)
    p.stdin.write(b"three")
    P(["x"], stdin=subprocess.PIPE).communicate(input=b"four")
    assert [bytes(b) for b in seen["stdin"]] == [b"one", b"one", b"three", b"four"]


def bounded(fn, fifo: Path | None = None, limit: float = 1.5):
    """Run fn() in a thread. Returns (blocked, result, exc). When fn is still
    running after `limit` s, open and close the FIFO's write end until it ends,
    so a blocked read gets EOF and the test fails fast instead of hanging."""
    out: dict = {}

    def target():
        try:
            out["rc"] = fn()
        except BaseException as e:  # noqa: BLE001 - reported to the test
            out["exc"] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(limit)
    blocked = t.is_alive()
    deadline = time.monotonic() + 20
    while t.is_alive() and time.monotonic() < deadline:
        if fifo is not None:
            try:
                os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            except OSError as e:
                if e.errno not in (errno.ENXIO, errno.ENOENT):
                    raise
        t.join(0.05)
    assert not t.is_alive(), "the reader is still blocked after 20 s"
    return blocked, out.get("rc"), out.get("exc")


def plant(world, case: str, name: str) -> Path:
    """The path the user names, inside the rw mount, in each attack form."""
    mount, outside = world["mount"], world["outside"]
    if case == "symlink":
        p = mount / name
        p.symlink_to(outside / "canary.txt")
    elif case == "parent_symlink":
        (mount / "sub").symlink_to(outside, target_is_directory=True)
        p = mount / "sub" / "canary.txt"
    elif case == "fifo":
        p = mount / name
        os.mkfifo(p)
    elif case == "oversize":
        p = mount / name
        p.write_bytes(CANARY + b"x" * schedule.SOURCE_MAX)
    elif case == "into_other_mount":  # a symlink into another mount of the profile
        p = mount / name
        p.symlink_to(world["other"] / "canary.txt")
    elif case == "parent_into_other_mount":
        (mount / "sub").symlink_to(world["other"], target_is_directory=True)
        p = mount / "sub" / "canary.txt"
    else:
        raise AssertionError(case)
    return p


# into_other_mount / parent_into_other_mount: the plan's fix keeps the realpath
# of a file named in a rw mount inside that same mount (and refuses a final
# symlink with O_NOFOLLOW), so a link into another mount is refused too.
CASES = ["symlink", "parent_symlink", "fifo", "oversize", "into_other_mount",
         "parent_into_other_mount"]  # fmt: skip
KINDS = ["prompt", "cmd"]


def file_args(kind: str, path: Path) -> list[str]:
    if kind == "prompt":
        return ["--agent", "claude", "--prompt-file", str(path)]
    return ["--cmd-file", str(path)]


def job_copy_bytes(name: str) -> bytes:
    jd = schedule.job_dir("p1", name)
    if not jd.is_dir():
        return b""
    return b"".join(f.read_bytes() for f in sorted(jd.iterdir()) if f.is_file())


def assert_refused(blocked, rc, exc, seen_bytes: bytes):
    assert not blocked, "the reader blocked (FIFO)"
    assert CANARY not in seen_bytes, "canary bytes left the host file"
    assert exc is None, f"raised {exc!r} instead of a clean refusal"
    assert rc not in (0, None), f"the command did not refuse (exit {rc})"


# ---------------------------------------------------------------- agentbox run
@xfail_gap
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("case", CASES)
def test_run_refuses_unsafe_file(world, case, kind):
    p = plant(world, case, "prompt.md" if kind == "prompt" else "job.sh")
    blocked, rc, exc = bounded(
        lambda: cli.main(["run", "p1", *file_args(kind, p)]),
        fifo=p if case == "fifo" else None,
    )
    sent = b"".join(world["seen"]["stdin"])
    assert_refused(blocked, rc, exc, sent)
    assert world["seen"]["stdin"] == [], "the box got stdin from a refused file"


# ---------------------------------------------------------------- schedule add
@xfail_gap
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("case", CASES)
def test_schedule_add_refuses_unsafe_file(world, case, kind):
    p = plant(world, case, "prompt.md" if kind == "prompt" else "job.sh")
    argv = ["schedule", "add", "p1", "--name", "j", "--every", "1h", *file_args(kind, p)]
    blocked, rc, exc = bounded(lambda: cli.main(argv), fifo=p if case == "fifo" else None)
    assert_refused(blocked, rc, exc, job_copy_bytes("j"))
    assert not schedule.job_dir("p1", "j").exists(), "a refused add left a job"


# ---------------------------------------------------------------- schedule edit
@xfail_gap
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("case", CASES)
def test_schedule_edit_refuses_unsafe_file(world, case, kind):
    good = world["mount"] / "good.txt"
    good.write_bytes(BENIGN)
    add = ["schedule", "add", "p1", "--name", "j", "--every", "1h", *file_args(kind, good)]
    assert cli.main(add) == 0
    before = job_copy_bytes("j")
    job_before = schedule.load_job("p1", "j")
    p = plant(world, case, "prompt.md" if kind == "prompt" else "job.sh")
    flag = ["--prompt-file", str(p)] if kind == "prompt" else ["--cmd-file", str(p)]
    blocked, rc, exc = bounded(
        lambda: cli.main(["schedule", "edit", "p1", "j", *flag]),
        fifo=p if case == "fifo" else None,
    )
    assert_refused(blocked, rc, exc, job_copy_bytes("j"))
    assert job_copy_bytes("j") == before, "a refused edit changed the job copy"
    assert schedule.load_job("p1", "j") == job_before


# ---------------------------------------------------------------- controls
@pytest.mark.parametrize("kind", KINDS)
def test_plain_file_in_mount_still_works(world, kind):
    """Negative control: a plain file in the rw mount is read by all three."""
    f = world["mount"] / "plain.txt"
    f.write_bytes(BENIGN)
    assert cli.main(["run", "p1", *file_args(kind, f)]) == 0
    assert world["seen"]["stdin"] == [BENIGN]
    add = ["schedule", "add", "p1", "--name", "j", "--every", "1h", *file_args(kind, f)]
    assert cli.main(add) == 0
    f2 = world["mount"] / "plain2.txt"
    f2.write_bytes(BENIGN + b"v2\n")
    flag = "--prompt-file" if kind == "prompt" else "--cmd-file"
    assert cli.main(["schedule", "edit", "p1", "j", flag, str(f2)]) == 0
    copy = schedule.job_dir("p1", "j") / schedule.job_file("agent" if kind == "prompt" else "cmd")
    assert copy.read_bytes() == BENIGN + b"v2\n"


def test_bounded_helper_unblocks_a_fifo(tmp_path):
    """The hang guard works: a plain blocking read of a FIFO is reported as
    blocked and ends, so a FIFO case can never hang the suite."""
    f = tmp_path / "f"
    os.mkfifo(f)
    blocked, rc, exc = bounded(lambda: f.read_bytes(), fifo=f, limit=0.3)
    assert blocked and rc == b"" and exc is None


# ---------------------------------------------------------------- hash vs sent bytes
@pytest.mark.xfail(strict=True, reason=GAP_HASH)
@pytest.mark.parametrize("kind", KINDS)
def test_run_records_hash_of_sent_bytes(world, monkeypatch, kind):
    """The agent swaps the file between the hash read and the stdin open
    (here: while the box starts). The recorded hash must be of what was sent."""
    f = world["mount"] / "p.txt"
    f.write_bytes(BENIGN)

    def up_and_swap(b, accept=False):
        f.write_bytes(CANARY)

    monkeypatch.setattr(cli, "ensure_up", up_and_swap)
    b = boxmod.load("p1")
    rc, rd = cli.run_headless(b, "claude" if kind == "prompt" else None, f, None, "/")
    assert rc == 0
    meta = json.loads((rd / "meta.json").read_text())
    sent = b"".join(world["seen"]["stdin"])
    key = "prompt_sha256" if kind == "prompt" else "cmd_sha256"
    assert meta[key] == hashlib.sha256(sent).hexdigest()


def test_paths_are_temp(world):
    """The fixture never points at the real homes."""
    assert str(paths.config_home()).startswith(str(world["tmp"]))
    assert str(paths.state_home()).startswith(str(world["tmp"]))
