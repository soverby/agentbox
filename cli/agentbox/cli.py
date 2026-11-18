"""agentbox command line (PLAN §2.3)."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import getpass
import hashlib
import json
import os
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import tomllib
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import (
    __version__,
    allowedit,
    compose,
    delivery,
    denied,
    docker,
    egress,
    firehook,
    fleet,
    hostcmd,
    hostscan,
    images,
    launch,
    mcpcmd,
    mcpoauth,
    mountstate,
    network,
    notify,
    paths,
    presets,
    pyupdate,
    report_outputs,
    schedule,
    secretstore,
    srcfile,
    stack,
    term,
    updatelock,
)
from . import box as boxmod
from . import doctor as doc
from . import runs as runsmod
from . import update as upd
from .profile import (
    AGENTS,
    CLAUDE_TOKEN,
    OAUTH_PREFIX,
    PROFILE_NAME_RE,
    ProfileError,
    code_mount_problem,
    load_profile,
    oauth_secret_name,
    parse_profile,
    secret_name_problem,
)
from .template import render_default_profile


class CliError(Exception):
    pass


def err(msg: str) -> None:
    print(f"agentbox: {term.clean(msg, multiline=True)}", file=sys.stderr, flush=True)


def is_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def resolve(name: str | None) -> str:
    if name:
        return name
    return launch.resolve_profile(paths.profiles_dir(), os.getcwd())


def print_results(results: list[doc.Result]) -> bool:
    for r in results:
        print(term.clean(r.line()), flush=True)
    return not any(r.status == "FAIL" for r in results)


def ensure_up(b: boxmod.Box, accept_mount_change: bool = False, explicit: bool = False) -> None:
    """`up` + fast doctor subset (1, 2, 6, 9). Refuses sessions on failure."""
    boxmod.up(b, accept_mount_change, explicit)
    res = doc.fast(b)
    bad = [r for r in res if r.status == "FAIL"]
    if bad:
        raise CliError(
            "fast isolation checks failed, so no session starts (the box is up for "
            "inspection):\n  "
            + "\n  ".join(r.line() for r in bad)
            + f"\nFix the cause (details: `agentbox doctor {b.name}`), then run "
            f"`agentbox up {b.name}`."
        )


# ---------------------------------------------------------------- commands
def cmd_validate(args) -> int:
    try:
        profile = load_profile(args.file, name=args.name)
    except ProfileError as e:
        for path, msg in e.problems:
            print(term.clean(f"error: {path}: {msg}", multiline=True), file=sys.stderr)
        return 1
    print(json.dumps(dataclasses.asdict(profile), indent=2))
    return 0


def cmd_init(args) -> int:
    name = args.name
    if not PROFILE_NAME_RE.fullmatch(name):
        raise CliError(f"profile name {name!r} must match {PROFILE_NAME_RE.pattern}")
    f = paths.profile_file(name)
    if f.exists():
        raise CliError(f"{f} exists; not overwriting")
    agents = None
    if args.agents:
        agents = [a for x in args.agents for a in x.split(",") if a]
        for a in agents:
            if a not in AGENTS:
                raise CliError(f"unknown agent {a!r} (one of {', '.join(AGENTS)})")
    mount = os.path.abspath(os.path.expanduser(args.mount))
    text = render_default_profile(name, mount, agents, args.open, args.allow_dotpath)
    try:
        parse_profile(tomllib.loads(text), name, host_checks=True)
    except ProfileError as e:
        raise CliError(f"profile not written:\n{e}") from None
    f.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    print(f"wrote {f}")
    return 0


def cmd_up(args) -> int:
    b = boxmod.load(resolve(args.profile))
    with boxmod.session_lock(b):
        ensure_up(b, args.accept_mount_change, explicit=True)
        boxmod.pin(b)
    print(f"{b.name}: up ({b.project})")
    if image_outdated(b):
        print(f"{b.name}: {OUTDATED_NOTE.format(name=b.name)}")
    return 0


def cmd_down(args) -> int:
    b = boxmod.load(resolve(args.profile))
    volumes = getattr(args, "volumes", False)
    boxmod.down(b, volumes=volumes)
    if volumes:
        print(f"{b.name}: down; home and OAuth volumes removed (log in to Codex/Pi again)")
    else:
        print(f"{b.name}: down")
    return 0


OUTDATED = "image outdated"
OUTDATED_NOTE = (
    "image outdated: the agent container runs an older image than the current one. "
    "Recreate it with `agentbox down {name}`, then `agentbox up {name}`"
)


def image_outdated(b: boxmod.Box) -> bool:
    """True when the box runs and its agent container image is not the current
    `agentbox/agent` image (or the derived image of the profile). PLAN §2.9."""
    try:
        repo = paths.repo_root()
    except paths.ConfigError:
        return False
    return images.outdated(repo, b.project, b.profile.box.packages)


def cmd_ls(args) -> int:
    names = launch.list_profiles(paths.profiles_dir())
    running = docker.running_projects()
    try:
        repo = paths.repo_root()
    except paths.ConfigError:
        repo = None  # no checkout: no image comparison
    rows = []
    for n in names:
        packages: list[str] = []
        try:
            p = load_profile(paths.profile_file(n), n)
            info = f"{p.network.mode:<6}  " + ", ".join(f"{m.host} ({m.mode})" for m in p.mounts)
            packages = p.box.packages
        except ProfileError:
            info = "invalid profile (run `agentbox validate`)"
        project = compose.project_name(n)
        state = "running" if "agent" in running.get(project, []) else "stopped"
        if state == "running" and repo and images.outdated(repo, project, packages):
            info += f"  {OUTDATED}"
        rows.append(f"{n:<20}  {state:<7}  {info}")
    print("\n".join(rows) if rows else "no profiles; create one with `agentbox init`")
    return 0


def host_scan_start(b: boxmod.Box, path: Path) -> None:
    """Snapshot host-executed config in the rw mounts (PLAN §1); never blocks."""
    try:
        hostscan.save(path, hostscan.snapshot(b.profile))
    except Exception as e:  # noqa: BLE001 - detection is warn-only
        err(f"host config snapshot failed: {e}")


def host_scan_end(b: boxmod.Box, path: Path) -> tuple[list[str], bool]:
    """(changes, incomplete) since host_scan_start; removes the snapshot."""
    old = hostscan.load(path)
    path.unlink(missing_ok=True)
    if old is None:
        return [], False
    try:
        new = hostscan.snapshot(b.profile)
    except Exception as e:  # noqa: BLE001
        return [f"host config re-scan failed: {term.clean(e)}"], True
    return hostscan.diff(old, new), bool(old.get("incomplete") or new.get("incomplete"))


def session(b: boxmod.Box, cmd: list[str], env: dict[str, str] | None = None) -> int:
    with boxmod.session_lock(b):
        ensure_up(b)
        boxmod.pin(b)
        wd = launch.container_workdir(b.profile, os.getcwd())
        argv = launch.exec_argv(b.project, str(b.compose_file), wd, cmd, is_tty(), env)
        snap = b.state / "hostscan" / f"session-{os.getpid()}-{secrets.token_hex(4)}.json"
        host_scan_start(b, snap)
        try:
            return subprocess.call(argv, cwd="/")  # PLAN §2.3: never a box-writable cwd
        finally:
            changes, incomplete = host_scan_end(b, snap)
            if msg := hostscan.report(changes, incomplete):
                print(msg, file=sys.stderr, flush=True)


def cmd_shell(args) -> int:
    b = boxmod.load(resolve(args.profile))
    return session(b, args.rest or ["bash"])


def cmd_agent(args) -> int:
    b = boxmod.load(resolve(args.profile))
    route = launch.parse_model(b.profile, args.model)
    ln = launch.agent_launch(b.profile, args.command, args.rest, model=route)
    return session(b, ln.argv, ln.env)


def check_job_args(
    agent: str | None, prompt_file: str | None, cmd_file: str | None, model: str | None
) -> str | None:
    """Agent job or command job, never both or neither. Returns the cmd file
    for a command job, else None."""
    if cmd_file is not None:
        if not cmd_file:
            raise CliError("--cmd-file needs a file path")
        if agent is not None or prompt_file is not None:
            raise CliError("--cmd-file cannot be combined with --agent or --prompt-file")
        if model is not None:
            raise CliError("--model is not valid with --cmd-file (a command job has no agent)")
        return cmd_file
    if agent is None or prompt_file is None:
        raise CliError("give --agent and --prompt-file (agent run) or --cmd-file (command job)")
    return None


def cmd_run(args) -> int:
    cmd_file = check_job_args(args.agent, args.prompt_file, args.cmd_file, args.model)
    b = boxmod.load(args.profile)
    timeout = schedule.parse_timeout(args.timeout) if args.timeout else None
    if cmd_file is not None:
        # The path as typed (a str): Path() would drop a trailing slash.
        rc, rd = run_headless(b, None, cmd_file, None, os.getcwd(), timeout=timeout)
    else:
        rc, rd = run_headless(b, args.agent, args.prompt_file, args.model, os.getcwd(),
                              timeout=timeout)  # fmt: skip
    print(term.clean(f"run: {rd} (exit {rc})"))
    return rc


Terminated = schedule.Terminated
RC_TIMEOUT = 124
RC_TERMINATED = 143


def kill_run(b: boxmod.Box, run_id: str, proc: subprocess.Popen, all_procs: bool = False) -> None:
    """Kill the `docker compose exec` client and the run's processes in the box
    (`all_procs`: every process but init and the box main process)."""
    with contextlib.suppress(Exception):
        proc.kill()
    script = runsmod.kill_all_script() if all_procs else runsmod.kill_script(run_id)
    with contextlib.suppress(Exception):
        boxmod.dc(b, "exec", "-T", "agent", "sh", "-c", script, check=False, timeout=60)


def read_job_file(path: Path | str, prof, what: str) -> srcfile.Source:
    """A prompt or command file, read by the one safe reader (PLAN §2.3,
    "Prompt and command files"). A refusal is a CliError (exit 1)."""
    try:
        src = srcfile.read(path, prof)
    except srcfile.SourceError as e:
        raise CliError(f"cannot read {what} file {srcfile.show(path)}: {e}") from None
    if src.rw_mount is not None:
        err(
            f"warning: the {what} file {srcfile.show(src.path)} is in the rw mount "
            f"{srcfile.show(src.rw_mount)}: "
            "the agent in the box can change its text"
        )
    return src


def run_headless(
    b: boxmod.Box,
    agent: str | None,
    prompt_file: Path | str,
    model: str | None,
    host_dir: str,
    made: list[Path] | None = None,
    timeout: float | None = None,
) -> tuple[int, Path]:
    """`run` bookkeeping; `made` gets the run dir as soon as it exists.
    Always ends with stop_if_idle (a pinned box stays up).
    agent None: a command job; `prompt_file` is the script (PLAN §2.3), `model`
    must be None. Both kinds send the file on stdin."""
    cmd_job = agent is None
    src = read_job_file(prompt_file, b.profile, "command" if cmd_job else "prompt")
    data = src.data  # read once: these bytes are hashed and sent (stdin below)
    started = datetime.now(UTC).isoformat(timespec="seconds")
    if cmd_job:
        if model is not None:
            raise CliError("a command job has no model")
        argv, run_env = launch.command_argv(), {}
        meta = {
            "profile": b.name,
            "kind": "cmd",
            "argv": argv,
            "env": run_env,
            "cmd_file": src.path,
            "cmd_sha256": hashlib.sha256(data).hexdigest(),
            "started": started,
            "timeout": timeout,
        }
    else:
        route = launch.parse_model(b.profile, model)
        ln = launch.agent_launch(b.profile, agent, [], headless=True, model=route)
        argv, run_env = ln.argv, ln.env
        meta = {
            "profile": b.name,
            "kind": "agent",
            "agent": agent,
            "model": model,
            "argv": argv,
            "env": run_env,
            "prompt": "stdin",
            "prompt_file": src.path,
            "prompt_sha256": hashlib.sha256(data).hexdigest(),
            "started": started,
            "timeout": timeout,
        }
    rd = runsmod.new_run_dir(b.state / "runs", "cmd" if cmd_job else agent)
    if made is not None:
        made.append(rd)
    runsmod.prune(b.state / "runs", b.cfg.runs_keep, current=rd)
    transcript = runsmod.transcript_path(rd)
    rc = 125  # the box could not start / the run did not happen
    with boxmod.session_lock(b):
        was_running = boxmod.is_running(b)
        meta["box_was_running"] = was_running
        if not was_running:  # a pin from an earlier `up` no longer describes this box
            (b.state / boxmod.PIN_FILE).unlink(missing_ok=True)
        try:
            try:
                ensure_up(b)
            except Exception as e:
                transcript.write_text(f"agentbox: box start failed: {e}\n")
                raise
            wd = launch.container_workdir(b.profile, host_dir)
            meta["workdir"] = wd
            host_scan_start(b, rd / "hostscan.json")
            env = {**run_env, runsmod.RUN_ENV: rd.name}
            cmd = launch.exec_argv(b.project, str(b.compose_file), wd, argv, tty=False, env=env)
            # stdin: the bytes read above, from an unlinked file in the private run dir
            with transcript.open("wb") as t, tempfile.TemporaryFile(dir=rd) as stdin:
                stdin.write(data)
                stdin.flush()
                stdin.seek(0)
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        stdin=stdin, cwd="/")  # fmt: skip
                copier = threading.Thread(target=runsmod.copy_capped, args=(proc.stdout, t),
                                          daemon=True)  # fmt: skip
                copier.start()
                try:
                    rc = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    # An unpinned box is the run's own: leftovers die too.
                    kill_run(b, rd.name, proc, all_procs=not boxmod.is_pinned(b))
                    proc.wait()
                    rc = RC_TIMEOUT
                    meta["killed"] = f"timeout after {timeout:.0f} s"
                except BaseException as e:
                    kill_run(b, rd.name, proc)
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=30)
                    rc = RC_TERMINATED if isinstance(e, Terminated | KeyboardInterrupt) else rc
                    meta["killed"] = str(e) or type(e).__name__
                    raise
                finally:
                    copier.join(timeout=30)
                    if "killed" in meta:
                        t.write(f"\n[agentbox: run killed: {meta['killed']}]\n".encode())
            runsmod.finish(rd, rc, meta)
        except (Terminated, KeyboardInterrupt) as e:
            rc = RC_TERMINATED
            meta.setdefault("killed", str(e) or type(e).__name__)
            raise
        finally:
            changes, incomplete = host_scan_end(b, rd / "hostscan.json")
            if changes:
                meta["host_config_changes"] = changes
            if incomplete:
                meta["host_config_scan"] = hostscan.INCOMPLETE
            if msg := hostscan.report(changes, incomplete):
                print(msg, file=sys.stderr, flush=True)
            runsmod.finish(rd, rc, meta)
            note: list[str] = []
            why = stop_if_idle(b, note)
            if why:
                meta["left_up"] = why
            if note:
                meta["stopped"] = note[0]
            if why or note:
                runsmod.finish(rd, rc, meta)
    return rc, rd


def stop_if_idle(b: boxmod.Box, note: list[str] | None = None) -> str | None:
    """Stop the box after a headless run unless it is pinned or in use."""
    try:
        why = boxmod.stop_if_idle(b, note)
    except Exception as e:  # noqa: BLE001
        why = f"stop failed ({e})"
    if why and why != boxmod.PINNED:
        err(f"{b.name}: {why}; leaving it up")
        return why
    return None


def cmd_allow(args) -> int:
    if args.domain is None:
        name, domain = resolve(None), args.first
    else:
        name, domain = args.first, args.domain
    return allow_domain(name, domain)


def allow_domain(name: str, domain: str) -> int:
    f = paths.profile_file(name)
    if not f.is_file():
        raise CliError(f"no profile {name!r}")
    old_text = f.read_text(encoding="utf-8")
    try:
        new_text, changed = allowedit.add_allow(old_text, domain)
    except allowedit.AllowEditError as e:
        raise CliError(str(e)) from None
    try:
        parse_profile(tomllib.loads(new_text), name)
    except ProfileError as e:
        raise CliError(f"not changed: {e}") from None
    if changed:
        _atomic_write(f, new_text)
    b = boxmod.load(name)
    if not boxmod.is_running(b):
        print(f"{domain}: {'added' if changed else 'already allowed'}; applies at next up")
        return 0
    try:
        boxmod.reload_egress(b)
    except boxmod.BoxError as e:
        if changed:
            _atomic_write(f, old_text)
        raise CliError(f"reload failed, profile and allowlist restored: {e}") from None
    print(f"{domain}: {'added' if changed else 'already allowed'}; egress reloaded")
    return 0


def _atomic_write(f: Path, text: str) -> None:
    tmp = f.with_name(f".{f.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, f.stat().st_mode & 0o777)
    tmp.replace(f)


def cmd_denied(args) -> int:
    name = resolve(args.profile)
    b = boxmod.load(name)
    logdir = b.state / "logs" / "egress"
    since = denied.parse_since(args.since) if args.since else 0.0
    allowlist = [] if b.profile.network.mode == "open" else boxmod.agent_domains(b.profile)

    def lines():
        # rotated file first; at most denied.READ_MAX bytes from the end of each
        for log in (logdir / "egress.log.1", logdir / "egress.log"):
            if log.is_file():
                yield from denied.tail_lines(log)

    stats: dict = {}
    items = denied.parse(
        lines(), b.ips()["agent"], allowlist, since, doc.load_windows(b.state), stats=stats
    )
    if stats.get("dropped"):
        print(
            f"note: {stats['dropped']} denied request(s) to more than "
            f"{denied.MAX_HOSTS} hosts not listed",
            file=sys.stderr,
        )
    if stats.get("skipped"):  # the count only, never the line (PLAN §2.2)
        print(f"note: {stats['skipped']} denied log line(s) could not be parsed; skipped",
              file=sys.stderr)  # fmt: skip
    if args.json:
        print(json.dumps([d.as_json() for d in items], indent=1))
        return 0
    if not items:
        print("no denied requests")
        return 0
    for d in items:
        line = f"{d.count:>5}  {d.host:<40}  ports {','.join(sorted(d.ports))}  {d.reason}"
        print(term.clean(line))
    if is_tty():
        for d in items:
            if not d.allowable:
                continue
            ans = input(term.clean(f"allow {d.host}? [y/N] ")).strip().lower()
            if ans in ("y", "yes"):
                allow_domain(name, d.host)
    return 0


def cmd_doctor(args) -> int:
    b = boxmod.load(resolve(args.profile))
    with boxmod.session_lock(b):  # a headless run's stop-if-idle sees doctor
        started = not boxmod.is_running(b)
        if started:  # a running box is tested as it is, not re-rendered
            (b.state / boxmod.PIN_FILE).unlink(missing_ok=True)  # stale: box is down
            boxmod.up(b)
        try:
            # 22 and 23 are host-level: once per call, and not in doc.full, so the
            # update job's scratch doctor never runs them (PLAN §4)
            ok = print_results([*doc.full(b), doc.check_22(), doc.check_23()])
        finally:
            if started:  # stop it again unless pinned or another session uses it
                why = stop_if_idle(b)
                if why is None and not boxmod.is_pinned(b):
                    print(f"{b.name}: stopped again (doctor started it)")
    return 0 if ok else 1


PATCH_AT = "05:00"


def update_options(args) -> None:
    """Flag combinations of `update` (PLAN §2.3, §2.9)."""
    if args.python_patch and args.python_line:
        raise CliError("--python-patch and --python-line cannot be combined")
    if (args.install or args.uninstall) and not args.python_patch:
        raise CliError("--install and --uninstall need --python-patch")
    if args.install and args.uninstall:
        raise CliError("--install and --uninstall cannot be combined")
    if args.at is not None and not args.install:
        raise CliError("--at works only with --install")
    if args.eol is not None and not args.python_line:
        raise CliError("--eol works only with --python-line")
    if args.python_line and args.eol is None:
        raise CliError(
            "--python-line needs --eol YYYY-MM (end of security support, PEP of the line)"
        )
    if args.force and not args.python_line:
        raise CliError("--force works only with --python-line")
    if args.check and (args.python_patch or args.python_line):
        raise CliError("--check cannot be combined with --python-patch or --python-line")
    if args.dry_run and not args.prune:
        raise CliError("--dry-run works only with --prune")
    if args.prune:
        for flag, on in (("--check", args.check), ("--python-patch", args.python_patch),
                         ("--python-line", args.python_line), ("--install", args.install),
                         ("--uninstall", args.uninstall)):  # fmt: skip
            if on:
                raise CliError(f"--prune cannot be combined with {flag}")


def update_job(args) -> int:
    """`update --python-patch --install [--at HH:MM]` / `--uninstall` (PLAN §2.9)."""
    if args.uninstall:
        found = schedule.update_uninstall()
        print(
            "Python patch update job removed" if found else "no Python patch update job installed"
        )
        return 0
    prog, extra = schedule.program_args()
    at = args.at or PATCH_AT
    job = schedule.update_job(updatelock.update_dir(), at, prog, extra)
    schedule.check_render(job)  # before anything is installed
    schedule.update_install(job)
    where = job["plist"] if schedule.is_macos() else "crontab"
    print(term.clean(f"Python patch update: daily at {at} ({where})"))
    print("test it now: agentbox update --python-patch")
    if paths.load_config().notify_webhook_secret is None:
        err("warning: notify_webhook_secret is not set, so the update posts nothing to Slack")
    return 0


def on_update_signal(signum, frame):
    raise KeyboardInterrupt  # apply rolls back, then the exit code is 130


def update_build(repo: Path):
    def build() -> None:
        images.build_agent(repo)
        want = f"{images.AGENT_REPO}:{images.agent_hash(repo)}"
        if docker.image_id(want) is None:
            raise upd.UpdateError(f"build did not tag {want}")

    return build


def cmd_update(args) -> int:
    update_options(args)
    if args.install or args.uninstall:
        return update_job(args)
    repo = paths.repo_root()
    if args.check:
        return update_check(repo)
    if args.prune and args.dry_run:  # read-only: no lock
        return update_prune(repo, dry_run=True)
    sigs = (signal.SIGTERM, signal.SIGHUP)  # a stop rolls back like Ctrl-C
    saved = {sig: signal.signal(sig, on_update_signal) for sig in sigs}
    try:
        with updatelock.hold():
            if args.prune:
                return update_prune(repo, dry_run=False)
            if args.python_patch:
                return update_patch(repo)
            if args.python_line:
                return update_line(repo, args.python_line, args.eol, args.force)
            return update_full(repo)
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)


def update_check(repo: Path) -> int:
    current = upd.read_env((repo / "images/agent/versions.env").read_text())
    releases: list = []
    latest = upd.lookup(current, releases_out=releases)
    print(upd.format_table(upd.table(current, latest)))
    failed = sorted(k for k, v in latest.items() if v.startswith(upd.FAILED))
    if failed:
        print(f"agentbox update: {len(failed)} lookup(s) failed; those pins are left unchanged")
    if "PYTHON_LINE" in current and "PYTHON_LINE_EOL" in current:
        for _, text in pyupdate.notices(current, releases, datetime.now().date()):
            print(term.clean(text))
    return 0


def update_full(repo: Path) -> int:
    env_file = repo / "images/agent/versions.env"
    current = upd.read_env(env_file.read_text())
    latest = upd.lookup(current)
    pyupdate.resolve_pin(current, latest)  # PYTHON_VERSION only when uv can install it
    print(upd.format_table(upd.table(current, latest)))
    failed = sorted(k for k, v in latest.items() if v.startswith(upd.FAILED))
    if failed:
        print(f"agentbox update: {len(failed)} lookup(s) failed; those pins are left unchanged")

    def relock() -> None:
        docker.run(["bash", str(repo / "images/agent/pi-mcp-adapter/lock.sh")], capture=False)

    ok = upd.apply(repo, latest, update_build(repo), scratch_doctor, relock)
    if ok:  # also when all pins are current (PLAN §2.10)
        pyupdate.store_prune(pyupdate.prune_images(repo))
    return 0 if ok else 1


def update_prune(repo: Path, dry_run: bool) -> int:
    """`update --prune [--dry-run]` (PLAN §2.10): exit 1 when the prune has an error."""
    rec = pyupdate.prune_images(repo, dry_run=dry_run)
    if not dry_run:
        pyupdate.store_prune(rec)
    return 1 if rec["error"] else 0


def update_patch(repo: Path) -> int:
    def docker_ready() -> bool:
        return schedule.ensure_docker(
            pyupdate.HOST_JOB, "python-patch", schedule.DOCKER_WAIT, schedule.DOCKER_POLL
        )

    rec = pyupdate.patch(
        repo,
        build=update_build(repo),
        doctor=lambda failed: scratch_doctor(failed),
        docker_ready=docker_ready,
    )
    return 1 if rec["result"] == "failed" else 0


def update_line(repo: Path, line: str, eol: str, force: bool) -> int:
    rec = pyupdate.change_line(
        repo,
        line,
        eol,
        build=update_build(repo),
        doctor=lambda failed: scratch_doctor(failed),
        force=force,
    )
    return 1 if rec["result"] == "failed" else 0


def scratch_doctor(failed: list[str] | None = None) -> bool:
    """Full doctor on a throwaway profile with its own config/state roots.
    `failed` gets the ids of the failed checks. The update lock is held by this
    process (the apply path), so the scratch box may start (PLAN §2.9)."""
    tag = secrets.token_hex(4)
    work = Path.home() / f".agentbox-update-{tag}"
    roots = Path(tempfile.mkdtemp(prefix="agentbox-update-"))
    saved = {k: os.environ.get(k) for k in ("AGENTBOX_CONFIG_HOME", "AGENTBOX_STATE_HOME")}
    real_cfg = paths.config_home()
    work.mkdir()
    b = None
    try:
        os.environ["AGENTBOX_CONFIG_HOME"] = str(roots / "config")
        os.environ["AGENTBOX_STATE_HOME"] = str(roots / "state")
        (roots / "config").mkdir()
        if (real_cfg / "config.toml").is_file():
            shutil.copy(real_cfg / "config.toml", roots / "config" / "config.toml")
        name = f"scratch-{tag}"
        cmd_init(argparse.Namespace(name=name, mount=str(work), agents=None, open=False,
                                    allow_dotpath=True))  # fmt: skip
        b = boxmod.load(name)
        ensure_up(b)
        results = doc.full(b, scratch=True)
        if failed is not None:
            failed.extend(r.check for r in results if r.status == "FAIL")
        return print_results(results)
    except Exception as e:
        err(f"scratch doctor: {e}")
        if failed is not None:
            failed.append("scratch-box")
        return False
    finally:
        if b is not None:
            with contextlib.suppress(Exception):
                boxmod.down(b, volumes=True)
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(roots, ignore_errors=True)


# ---------------------------------------------------------------- secrets
@dataclasses.dataclass
class SecretTarget:
    name: str
    ref: str
    where: str  # "shared" or the profile name


def secret_target(
    shared: bool, first: str, second: str | None, stack_name: str | None = None
) -> SecretTarget:
    """`[--shared | --stack <name> | <profile>] NAME` -> where the value lives."""
    cfg = paths.load_config()
    if stack_name is not None:
        if shared or second is not None:
            raise CliError("give one of --shared, --stack, or a profile")
        if msg := stack.name_problem(stack_name):
            raise CliError(msg)
        if msg := secret_name_problem(first):
            raise CliError(msg)
        return SecretTarget(first, stack.default_ref(cfg, stack_name, first), f"stack {stack_name}")
    if shared:
        if second is not None:
            raise CliError("give either --shared or a profile, not both")
        name = first
    else:
        prof_name, name = (first, second) if second is not None else (resolve(None), first)
    if name == secretstore.OP_SA_NAME:
        # Host-only: the per-profile 1Password service-account token (PLAN §2.4).
        if shared:
            raise CliError(f"{name} is per profile only; give the profile, not --shared")
        return SecretTarget(name, secretstore.sa_token_ref(cfg, prof_name), prof_name)
    if msg := secret_name_problem(name):
        raise CliError(msg)
    if shared:
        return SecretTarget(name, secretstore.default_ref(cfg, "_shared", name), "shared")
    f = paths.profile_file(prof_name)
    if not f.is_file():
        raise CliError(f"no profile {prof_name!r} ({f})")
    try:
        prof = load_profile(f, prof_name)
    except ProfileError as e:
        raise CliError(f"profile {prof_name} is invalid:\n{e}") from None
    s = prof.secrets.get(name)
    if s is None:
        err(f"{name} is not in [secrets] of {prof_name}; it is not delivered until you add it")
        return SecretTarget(name, secretstore.default_ref(cfg, prof_name, name), prof_name)
    if s.scope == "shared":
        raise CliError(f"{name} is shared in profile {prof_name}: use `--shared {name}`")
    return SecretTarget(name, secretstore.ref_for(s, prof_name, cfg), prof_name)


def read_value(prompt: str, from_stdin: bool) -> str:
    """One value: hidden prompt, or one line from stdin (one trailing newline removed)."""
    if from_stdin:
        v = sys.stdin.read()
        v = v[:-1] if v.endswith("\n") else v
        v = v[:-1] if v.endswith("\r") else v
    else:
        if not sys.stdin.isatty():
            raise CliError("stdin is not a terminal: use --stdin to pipe the value")
        v = getpass.getpass(prompt)
    if msg := secretstore.value_problem(v):
        raise CliError(msg)
    return v


def cmd_secret_set(args) -> int:
    t = secret_target(args.shared, args.first, args.second, args.stack)
    value = read_value(f"{t.name} (input hidden): ", args.stdin)
    host_only = args.shared and t.name == paths.load_config().notify_webhook_secret
    if host_only and (msg := notify.webhook_problem(value)):
        raise CliError(f"{t.name} is the notification webhook: {msg}")
    secretstore.set(t.ref, value)
    print(f"{t.name}: stored ({t.where}, {t.ref})")
    if host_only:
        print(f"{t.name}: host only (schedule notifications); no box gets it")
    return 0


def cmd_secret_rm(args) -> int:
    t = secret_target(args.shared, args.first, args.second, args.stack)
    if not secretstore.delete(t.ref):
        raise CliError(f"{t.name}: not found at {t.ref}")
    print(f"{t.name}: removed ({t.where}, {t.ref})")
    return 0


def present(ref: str, fetch) -> bool:
    """op refs need the profile's service-account token; others use exists()."""
    return fetch(ref) is not None if ref.startswith("op://") else secretstore.exists(ref)


def secret_rows(prof, cfg) -> list[tuple[str, str, str, str, str]]:
    """(name, scope, status, targets, ref) for a profile. Never values."""
    rows = []
    fetch = secretstore.fetcher(cfg, prof.name)
    for s in sorted(prof.secrets.values(), key=lambda x: x.name):
        ref = secretstore.ref_for(s, prof.name, cfg)
        status = "present" if present(ref, fetch) else "missing"
        scope = s.scope or "ref"
        rows.append((s.name, scope, status, ",".join(s.to), ref))
    for n, targets in delivery.BOX_TOKENS.items():
        if delivery.TOKEN_NEEDS.get(n) == "router" and not compose.has_router(prof):
            continue
        rows.append((n, "box", "made at up", ",".join(targets), "(state, rotated at down)"))
    sa = secretstore.sa_token_ref(cfg, prof.name)
    if secretstore.exists(sa):
        rows.append((secretstore.OP_SA_NAME, "host", "present", "-", sa))
    return rows


def cmd_secret_ls(args) -> int:
    cfg = paths.load_config()
    if args.stack is not None:
        if args.shared or args.profile:
            raise CliError("give one of --shared, --stack, or a profile")
        if msg := stack.name_problem(args.stack):
            raise CliError(msg)
        print(f"{'NAME':<32} {'STATUS':<8} REF")
        for n, ref in stack.list_items(cfg, args.stack):
            print(f"{n:<32} {'present':<8} {ref}")
        return 0
    if args.shared:
        if args.profile:
            raise CliError("give either --shared or a profile, not both")
        users: dict[str, list[str]] = {CLAUDE_TOKEN: []}
        for n in launch.list_profiles(paths.profiles_dir()):
            try:
                prof = load_profile(paths.profile_file(n), n)
            except ProfileError:
                continue
            for s in prof.secrets.values():
                if s.scope == "shared":
                    users.setdefault(s.name, []).append(n)
        if cfg.notify_webhook_secret:  # host-only: no profile declares it (PLAN §2.4)
            users.setdefault(cfg.notify_webhook_secret, []).insert(0, "host: notify")
        print(f"{'NAME':<32} {'STATUS':<8} USED BY")
        for name in sorted(users):
            ref = secretstore.default_ref(cfg, "_shared", name)
            status = "present" if secretstore.exists(ref) else "missing"
            print(f"{name:<32} {status:<8} {', '.join(users[name]) or '-'}")
        return 0
    name = resolve(args.profile)
    try:
        prof = load_profile(paths.profile_file(name), name)
    except (ProfileError, OSError) as e:
        raise CliError(f"profile {name}: {e}") from None
    print(f"{'NAME':<32} {'SCOPE':<8} {'STATUS':<10} {'TARGETS':<24} REF")
    for r in secret_rows(prof, cfg):
        print(f"{r[0]:<32} {r[1]:<8} {r[2]:<10} {r[3]:<24} {r[4]}")
    return 0


# ---------------------------------------------------------------- stack secrets
def load_stack(args) -> stack.Stack:
    try:
        return stack.load(args.dir or os.getcwd(), paths.load_config())
    except stack.StackError as e:
        raise CliError(str(e)) from None


def cmd_stack_ls(args) -> int:
    st = load_stack(args)
    try:
        table = stack.rows(st)
    except stack.StackError as e:
        raise CliError(str(e)) from None
    w = max([len(r[1]) for r in table] + [3])
    print(f"{'NAME':<32} {'REF':<{w}} STATUS")
    for n, ref, status in table:
        print(f"{n:<32} {ref:<{w}} {status}")
    return 0


def cmd_stack_run(args) -> int:
    if not args.rest:
        raise CliError("stack run needs a command after `--`: agentbox stack run -- <command...>")
    st = load_stack(args)
    try:
        return stack.run(st, args.rest, err=err)
    except stack.StackError as e:
        raise CliError(str(e)) from None


# ---------------------------------------------------------------- setup, login
CLAUDE_TOKEN_PREFIX = "sk-ant-oat01-"
MIN_OLLAMA = (0, 14, 0)


def ollama_note(url: str = "http://127.0.0.1:11434/api/version") -> str:
    import urllib.request

    try:
        with urllib.request.urlopen(url, timeout=3) as r:  # noqa: S310 - fixed local URL
            v = json.loads(r.read()).get("version", "")
    except (OSError, ValueError):
        return "host Ollama: not running (optional; start it for local models)"
    try:
        parts = tuple(int(x) for x in v.split("-")[0].split(".")[:3])
    except ValueError:
        return f"host Ollama {v}: cannot parse the version"
    if parts < MIN_OLLAMA:
        return f"host Ollama {v}: older than 0.14.0; update it (the gate needs >= 0.14.0)"
    return f"host Ollama {v}: ok"


def claude_token_problem(v: str) -> str | None:
    if not v.startswith(CLAUDE_TOKEN_PREFIX):
        return f"the token must start with {CLAUDE_TOKEN_PREFIX} (output of `claude setup-token`)"
    return secretstore.value_problem(v)


def setup_token(from_stdin: bool) -> None:
    cfg = paths.load_config()
    ref = secretstore.default_ref(cfg, "_shared", CLAUDE_TOKEN)
    if secretstore.exists(ref):
        if from_stdin or not is_tty():
            print(f"{CLAUDE_TOKEN}: already stored ({ref}); keeping it")
            return
        if input(f"{CLAUDE_TOKEN} is already stored. Replace it? [y/N] ").strip().lower() not in (
            "y",
            "yes",
        ):
            print(f"{CLAUDE_TOKEN}: kept")
            return
    if not from_stdin:
        print(
            "Run `claude setup-token` on the host (it opens a browser and prints a one-year "
            "token),\nthen paste the token here. The input is hidden."
        )
    v = read_value("Claude token: ", from_stdin)
    if msg := claude_token_problem(v):
        raise CliError(msg)
    secretstore.set(ref, v)
    print(f"{CLAUDE_TOKEN}: stored ({ref})")


def cmd_setup(args) -> int:
    vals = paths.read_config_values()
    backend = vals.get("secret_backend")
    if backend in (None, "keychain") and not secretstore.keychain_available():
        where = "no secret_backend in" if backend is None else "secret_backend = keychain in"
        raise CliError(f"{where} {paths.config_file()}: {secretstore.KEYCHAIN_ONLY_MAC}; "
                       "then run setup again")  # fmt: skip
    r = docker.run(["docker", "info", "--format", "{{.ServerVersion}}"], check=False)
    if r.returncode != 0:
        raise CliError("Docker is not running (start Docker Desktop, then run setup again)")
    print(f"docker: engine {r.stdout.strip()}")
    repo = paths.repo_root()
    print(
        "images: building or reusing agentbox/agent, egress, ollama-gate, mcp-gateway ...",
        flush=True,
    )
    print(f"images: {images.ensure_agent(repo)}")
    for side in ("egress", "ollama-gate", "mcp-gateway"):
        print(f"images: {images.ensure_sidecar(repo, side)}")
    if backend is None:
        vals["secret_backend"] = "keychain"
        print(f"config: wrote {paths.write_config(vals)} (secret_backend = keychain)")
    else:
        print(f"config: {paths.config_file()} (secret_backend = {vals['secret_backend']})")
    if not args.skip_token:
        setup_token(args.token_stdin)
    print(ollama_note())
    if args.skip_doctor:
        return 0
    print("doctor: full isolation self-test on a scratch profile ...", flush=True)
    return 0 if scratch_doctor() else 1


LOGIN_HINTS = {
    "codex": (
        "Codex device-code login. First, in ChatGPT (web) open Settings > Security and turn "
        'on "Allow device code login". Then open the URL that Codex prints in your host '
        "browser and enter the code. The login stays in this profile's home volume."
    ),
    "pi": (
        "Pi login. In Pi, type /login and choose the provider (for ChatGPT: openai-codex). "
        "Open the printed URL in your host browser and sign in. The browser then goes to a "
        "localhost URL that does not load (Pi runs in the box): copy that full URL from the "
        "address bar and paste it into Pi. Quit Pi with /quit or Ctrl+C twice. The login "
        "stays in this profile's home volume."
    ),
}


def cmd_login(args) -> int:
    b = boxmod.load(args.profile)
    if args.agent not in b.profile.box.agents:
        raise CliError(f"{args.agent} is not in [box] agents of {b.name}")
    if not is_tty():
        raise CliError("login is interactive: run it in a terminal")
    print(LOGIN_HINTS[args.agent], flush=True)
    if args.agent == "codex":
        cmd = ["codex", "login", "--device-auth"]
    else:
        cmd = launch.agent_argv(b.profile, "pi", [])
    return session(b, cmd)


# ---------------------------------------------------------------- mcp (P6b)
def cmd_mcp_login(args) -> int:
    return mcpcmd.login(args.profile, args.server, no_browser=args.no_browser,
                        timeout=args.timeout, redirect_port=args.redirect_port)  # fmt: skip


def cmd_mcp_status(args) -> int:
    return mcpcmd.status(resolve(args.profile))


def cmd_mcp_logout(args) -> int:
    return mcpcmd.logout(args.profile, args.server)


# ---------------------------------------------------------------- schedule
class RunFailed(Exception):
    def __init__(self, msg: str, run_dir: Path | None, rc: int | None = None) -> None:
        super().__init__(msg)
        self.run_dir = run_dir
        self.rc = rc


def sched_runner(profile: str, agent: str | None, prompt: str, model: str | None, timeout=None):
    """In-process `run` for `schedule _fire`; the host dir "/" selects the first mount.
    agent None: a command job, `prompt` is its script."""
    made: list[Path] = []
    try:
        b = boxmod.load(profile)
        return run_headless(b, agent, Path(prompt), model, "/", made, timeout=timeout)
    except Terminated as e:
        raise RunFailed(str(e), made[0] if made else None, RC_TERMINATED) from e
    except updatelock.UpdateBusy:
        raise  # an update took the lock after the preflight: `fire` waits again (PLAN §2.9)
    except Exception as e:
        raise RunFailed(str(e), made[0] if made else None) from e


def secret_fix(prof, m) -> str:
    if m.name.startswith(OAUTH_PREFIX):
        srv = next((n for n in prof.mcp_servers if oauth_secret_name(n) == m.name), "?")
        return f"MCP server {srv} is not logged in: `agentbox mcp login {prof.name} {srv}`"
    if m.name == CLAUDE_TOKEN:
        return f"{m.name} is missing: run `agentbox setup` (it stores the shared token)"
    scope = prof.secrets[m.name].scope
    where = "--shared" if scope == "shared" else prof.name
    how = f"`agentbox secret set {where} {m.name}`" if scope else f"store it at {m.ref}"
    return f"{m.name} ({m.ref}) is missing: {how}"


def agent_credential(prof, agent: str | None, model: str | None) -> str | None:
    """The secret the chosen agent itself needs, if a missing one is detectable.
    Claude needs the shared token unless --model routes to ollama/ or remote/.
    Codex and Pi log in inside the box (not cheaply detectable): None.
    A command job (agent None) has no agent: None."""
    if agent != "claude":
        return None
    route = launch.parse_model(prof, model)
    if route is not None and route.kind in ("ollama", "remote"):
        return None
    return CLAUDE_TOKEN


def sched_check(prof, cfg, agent: str | None, model: str | None) -> tuple[str | None, list[str]]:
    """(error, warnings): error only for the agent's own missing credential.
    A command job has none, and its script may start `claude -p`, so the
    missing Claude token is a warning there."""
    need = agent_credential(prof, agent, model)
    error, warnings = None, []
    for m in delivery.collect(prof, cfg, None).missing:
        if m.name == need:
            error = secret_fix(prof, m)
        elif m.name != CLAUDE_TOKEN or agent is None:  # else: not needed by this agent/route
            warnings.append(secret_fix(prof, m))
    return error, warnings


def sched_preflight(profile: str, agent: str | None, model: str | None = None, code: tuple = ()):
    try:
        b = boxmod.load(profile)
        if agent is not None and agent not in b.profile.box.agents:
            return f"{agent} is not in [box] agents of {profile}", []
        if msg := code_mount_problem(b.profile, tuple(code)):
            return msg, []
        return sched_check(b.profile, b.cfg, agent, model)
    except Exception as e:  # noqa: BLE001
        return f"preflight failed: {e}", []


def _schedule_name(profile: str | None, name: str | None = None) -> None:
    if profile is not None and not PROFILE_NAME_RE.fullmatch(profile):
        raise CliError(f"profile name {profile!r} must match {PROFILE_NAME_RE.pattern}")
    if name is not None:
        schedule.validate_name(name)


def cmd_schedule_add(args) -> int:
    _schedule_name(args.profile, args.name)
    cmd_file = check_job_args(args.agent, args.prompt_file, args.cmd_file, args.model)
    kind = "agent" if cmd_file is None else "cmd"
    b = boxmod.load(args.profile)
    if kind == "agent":  # a command job needs no agent in [box] agents
        if args.agent not in b.profile.box.agents:
            raise CliError(f"{args.agent} is not in [box] agents of {b.name}")
        launch.parse_model(b.profile, args.model)
    spec = schedule.make_spec(args.cron, args.every, args.at, args.days)
    schedule.validate_for_platform(spec)
    now = datetime.now()
    fires = schedule.next_fires(spec, now)
    if not fires or fires[0] - now > timedelta(days=366):
        raise CliError(f"{spec.text()} never fires within a year; check the day and month fields")
    timeout = schedule.parse_timeout(args.timeout) if args.timeout else schedule.DEFAULT_TIMEOUT
    jd = schedule.job_dir(b.name, args.name)
    old = None
    if (jd / "job.json").is_file():
        if not args.force:
            raise CliError(f"schedule {args.name} exists for {b.name}; use --force to replace it")
        old = schedule.load_job(b.name, args.name)
    what = "command" if kind == "cmd" else "prompt"
    src = read_job_file(cmd_file or args.prompt_file, b.profile, what)
    data = src.data
    prog, extra = schedule.program_args()
    label = schedule.label_for(b.name, args.name)
    job = {
        "profile": b.name,
        "name": args.name,
        "kind": kind,
        "agent": args.agent,  # None for a command job
        "model": args.model,
        "schedule": spec.as_json(),
        "timeout": timeout,
        "dir": str(jd),
        "label": label,
        "plist": str(schedule.launchagents_dir() / f"{label}.plist"),
        "argv": schedule.fire_argv(prog, b.name, args.name),
        "env": schedule.job_env(extra),
        "created": schedule.now_iso(),
        "source": src.path,
        "source_sha256": hashlib.sha256(data).hexdigest(),
    }
    if msg := code_mount_problem(b.profile, schedule.job_code_paths(job)):
        raise CliError(msg)
    schedule.check_render(job)  # before anything is written
    if old is not None:
        schedule.uninstall(old)
    existed = jd.exists()
    try:
        jd.mkdir(parents=True, exist_ok=True)
        os.chmod(jd, 0o700)
        schedule.write_private(jd / schedule.job_file(kind), data)
        for other in ("agent", "cmd"):  # --force from the other kind: drop its stale copy
            if other != kind:
                (jd / schedule.job_file(other)).unlink(missing_ok=True)
        schedule.write_private(jd / "job.json", (json.dumps(job, indent=1) + "\n").encode())
        schedule.install(job)
    except BaseException:
        with contextlib.suppress(Exception):
            schedule.uninstall(job)
        if not existed:
            shutil.rmtree(jd, ignore_errors=True)
        else:
            (jd / "job.json").unlink(missing_ok=True)
        raise
    where = job["plist"] if schedule.is_macos() else "crontab"
    tmo = schedule.fmt_every(timeout) if timeout else "none"
    print(term.clean(f"{b.name}/{args.name}: {spec.text()}, timeout {tmo} ({where})"))
    approx = " (approximate: launchd counts the interval from load and wake)" if spec.every else ""
    print("next runs" + approx + ":")
    for t in fires:
        print(f"  {t.astimezone().isoformat(timespec='minutes')}")
    print(f"test it now: agentbox schedule run-now {b.name} {args.name}")
    names = sorted(k for k in job["env"] if k not in ("PATH", "HOME"))
    print("job environment: PATH, HOME" + (", " + ", ".join(names) if names else ""))
    for w in schedule_warnings(b, args.agent, args.model, extra):
        err(w)
    return 0


def hook_warning(cfg: paths.Config) -> str | None:
    """`schedule add` / `edit` (PLAN §2.7): a warning when the program check
    refuses fire_command. The job itself is fine, so it is not refused."""
    if cfg.fire_command is None or not (why := hostcmd.check(cfg.fire_command)):
        return None
    return f"warning: the fire hook (fire_command) will not run: {why}"


def schedule_warnings(b: boxmod.Box, agent: str | None, model: str | None,
                      extra: dict) -> list[str]:  # fmt: skip
    error, warns = sched_check(b.profile, b.cfg, agent, model)
    out = [f"warning: {x}" for x in ([error] if error else []) + warns]
    if hook := hook_warning(b.cfg):
        out.append(hook)
    if "PYTHONPATH" in extra:
        out.append(
            "warning: no installed `agentbox` command was found, so the job runs "
            f"{sys.executable} -m agentbox.cli; install it with `uv tool install -e ./cli` "
            "and re-add the job with --force"
        )
    uses_op = b.cfg.secret_backend == "op" or any(
        s.scope is None and s.ref.startswith("op://") for s in b.profile.secrets.values()
    )
    if uses_op and not secretstore.exists(secretstore.sa_token_ref(b.cfg, b.name)):
        out.append(
            f"warning: {b.name} reads secrets from 1Password without a service-account token; "
            "a scheduled job cannot answer a 1Password prompt. Store one: "
            f"`agentbox secret set {b.name} {secretstore.OP_SA_NAME}`"
        )
    if agent in ("codex", "pi"):
        out.append(
            f"note: {agent} login is not checked here; if the job fails with an auth "
            f"error, run `agentbox login {b.name} {agent}`"
        )
    return out


def cmd_schedule_edit(args) -> int:
    _schedule_name(args.profile, args.name)
    job = schedule.load_job(args.profile, args.name)
    kind = schedule.job_kind(job)
    new_file = args.cmd_file if kind == "cmd" else args.prompt_file
    if args.prompt_file is None and args.cmd_file is None and args.timeout is None:
        raise CliError("give --prompt-file (agent job), --cmd-file (command job), and/or --timeout")
    if kind == "cmd" and args.prompt_file is not None:
        raise CliError(
            f"{args.profile}/{args.name} is a command job: use --cmd-file, not --prompt-file"
        )
    if kind == "agent" and args.cmd_file is not None:
        raise CliError(
            f"{args.profile}/{args.name} is an agent job: use --prompt-file, not --cmd-file"
        )
    timeout = schedule.parse_timeout(args.timeout) if args.timeout is not None else None
    jd = Path(job["dir"])
    what = "command" if kind == "cmd" else "prompt"
    if new_file is not None:
        # The mount rule needs the profile's mounts: no profile, no read.
        src = read_job_file(new_file, boxmod.load(args.profile).profile, what)
        data = src.data
        schedule.write_private(jd / schedule.job_file(kind), data)
        job["source"] = src.path
        job["source_sha256"] = hashlib.sha256(data).hexdigest()
        print(f"{args.profile}/{args.name}: {what} replaced")
    if args.timeout is not None:
        job["timeout"] = timeout
        print(f"{args.profile}/{args.name}: timeout {args.timeout}")
    if new_file is not None or args.timeout is not None:
        schedule.write_private(jd / "job.json", (json.dumps(job, indent=1) + "\n").encode())
    with contextlib.suppress(paths.ConfigError):  # a config error shows in every other command
        if hook := hook_warning(paths.load_config()):
            err(hook)
    return 0


def cmd_schedule_ls(args) -> int:
    _schedule_name(args.profile)
    jobs = schedule.list_jobs(args.profile)
    if not jobs:
        print("no schedules; add one with `agentbox schedule add`")
        return 0
    now = datetime.now()
    for j in jobs:
        spec = schedule.Spec.from_json(j["schedule"])
        jd = Path(j["dir"])
        try:
            nxt = schedule.next_fires(spec, now, 1)
            nxt_s = nxt[0].astimezone().isoformat(timespec="minutes") if nxt else "-"
            if spec.every:
                nxt_s = "~" + nxt_s
        except schedule.ScheduleError:
            nxt_s = "-"
        last = schedule.read_last(j["profile"], j["name"]) or {}
        status = last.get("status", "-")
        if status == "running" and schedule.lock_free(jd):
            status = "running (stale: the fire process is gone)"
        rc = last.get("exit_code")
        try:
            what = "kind=cmd" if schedule.job_kind(j) == "cmd" else f"agent={j['agent']}"
        except schedule.ScheduleError:
            what = f"kind={j.get('kind')!r} (unknown)"
        lines = [
            f"{j['profile']}/{j['name']}  {what}  {spec.text()}  [{schedule.installed(j)}]",
            f"  next: {nxt_s}",
            f"  last: {last.get('start', 'never')}  status={status}  "
            f"exit={'-' if rc is None else rc}",
            f"  transcript: {last.get('transcript') or '-'}",
        ]
        if last.get("message"):
            lines.append(f"  message: {last['message']}")
        if last.get("left_up"):
            lines.append(f"  {last['left_up']}")
        if last.get("stopped"):
            lines.append(f"  {last['stopped']}")
        for c in last.get("host_config_changes") or []:
            lines.append(f"  WARNING host config changed: {c}")
        for w in last.get("warnings") or []:
            lines.append(f"  warning: {w}")
        if str(last.get("notify", "")).startswith("error"):
            why = last["notify"].removeprefix("error: ")
            lines.append(f"  warning: notification failed: {why}")
        if str(last.get("hook", "")).startswith("error"):
            why = last["hook"].removeprefix("error: ")
            lines.append(f"  warning: fire hook failed: {why}")
        if sk := schedule.skip_summary(jd):
            lines.append(f"  {sk}")
        if drift := schedule.source_drift(j):
            src = j["source"]
            if drift[0] == "differs":
                opt = "--cmd-file" if j.get("kind") == "cmd" else "--prompt-file"
                fix = f"agentbox schedule edit {j['profile']} {j['name']} {opt} {shlex.quote(src)}"
                lines.append(f"  warning: job copy differs from {src}; run `{fix}` to update it")
            else:
                lines.append(f"  warning: {drift[1]} ({src})")
        print(term.clean("\n".join(lines), multiline=True))
    return 0


def cmd_schedule_rm(args) -> int:
    _schedule_name(args.profile, args.name)
    jd = schedule.job_dir(args.profile, args.name)
    try:
        job = schedule.load_job(args.profile, args.name)
    except schedule.ScheduleError:
        label = schedule.label_for(args.profile, args.name)
        job = {"profile": args.profile, "name": args.name, "label": label,
               "plist": str(schedule.launchagents_dir() / f"{label}.plist")}  # fmt: skip
        if not jd.exists() and not Path(job["plist"]).exists():
            raise
    schedule.uninstall(job)
    shutil.rmtree(jd, ignore_errors=True)
    print(f"{args.profile}/{args.name}: removed (run records stay in runs/)")
    return 0


def _in_fire_hook() -> bool:
    """True inside a fire hook (PLAN §2.7): `run-now` and `_fire` refuse, so a
    hook cannot chain fires. Prints the one-line refusal."""
    if firehook.HOOK_ENV not in os.environ:
        return False
    err(f"refused: {firehook.HOOK_ENV} is set; a fire hook cannot start a fire")
    return True


def cmd_schedule_run_now(args) -> int:
    if _in_fire_hook():
        return schedule.RC_PREFLIGHT
    _schedule_name(args.profile, args.name)
    job = schedule.load_job(args.profile, args.name)
    print(term.clean(f"running as the scheduler would: {' '.join(job['argv'])}"), flush=True)
    env = {**job["env"], schedule.TRIGGER_ENV: "run-now"}  # the fire records how it started
    rc = subprocess.run(job["argv"], env=env, cwd="/", stdin=subprocess.DEVNULL).returncode
    if rc == schedule.RC_SKIPPED:
        print(schedule.SKIP_MSG)
        return rc
    last = schedule.read_last(args.profile, args.name) or {}
    print(term.clean(f"exit {rc}; transcript: {last.get('transcript') or '-'}"))
    if last.get("message"):
        print(term.clean(f"message: {last['message']}"))
    if last.get("notify"):
        print(term.clean(f"notify: {last['notify']}"))
    if last.get("hook"):
        print(term.clean(f"hook: {last['hook']}"))
    return rc


def reason_text(e: BaseException, scrubber: fleet.Scrubber) -> str:
    """One line for the FAILED message, scrubbed against every value that the
    report read (before the length cap, so a cut cannot leave a secret piece)."""
    if isinstance(e, urllib.error.URLError):
        text = f"network error: {e.reason}"
    elif isinstance(e, notify.NotifyError | secretstore.SecretError | paths.ConfigError
                    | fleet.FleetError | report_outputs.OutputError):  # fmt: skip
        text = str(e)
    else:
        text = f"{type(e).__name__}: {e}"
    return notify.clean_line(scrubber.scrub(text), notify.REASON_CAP)


def report_failed(e: BaseException, post: bool, scrubber: fleet.Scrubber) -> int:
    reason = reason_text(e, scrubber)
    if not post:
        err(f"fleet report failed: {reason}")
        return 1
    print(report_outputs.render_failed(reason), flush=True)
    with contextlib.suppress(Exception):  # the line is on stdout already
        report_outputs.post_failed(reason, paths.load_config())
    return 1


def cmd_schedule_report(args) -> int:
    if args.install or args.uninstall:
        return report_job(args)
    if args.at is not None:
        raise CliError("--at works only with --install")
    if args.json and args.post:
        raise CliError("--json cannot be combined with --post; set report_outputs for --post")
    try:
        since = fleet.parse_since(args.since or "24h")
    except fleet.FleetError as e:
        raise CliError(str(e)) from None
    scrubber = fleet.Scrubber()
    try:
        cfg = paths.load_config()
        rep = fleet.build_report(datetime.now().astimezone(), since, post=args.post,
                                 investigate=not args.no_investigate, cfg=cfg,
                                 scrubber=scrubber)  # fmt: skip
        outs = cfg.report_outputs if args.post else (("json",) if args.json else ("stdout",))
        if "command" in outs and (note := report_outputs.command_refusal(cfg)):
            # PLAN §2.8: the report says so; the other outputs deliver as usual
            rep.host_notes.append(note)
            outs = tuple(o for o in outs if o != "command")
            if not outs:
                raise report_outputs.OutputError(note)
        failures = []
        for name in outs:
            out = report_outputs.OUTPUTS[name]
            try:
                out.deliver(out.render(rep), cfg)
            except report_outputs.OutputError as e:
                failures.append(str(e))
        if failures:
            raise report_outputs.OutputError("; ".join(failures))
        if args.post:
            fleet.save_last_report(rep)  # only after a delivery that worked
            print(f"fleet report delivered: {', '.join(outs)}")
    except Exception as e:  # noqa: BLE001 - a failing report still says so
        return report_failed(e, args.post, scrubber)
    return 0


def report_job(args) -> int:
    """`schedule report --install [--at HH:MM]` / `--uninstall` (PLAN §2.8)."""
    if args.install and args.uninstall:
        raise CliError("--install and --uninstall cannot be combined")
    for opt, given in (("--post", args.post), ("--json", args.json),
                       ("--no-investigate", args.no_investigate),
                       ("--since", args.since is not None)):  # fmt: skip
        if given:
            raise CliError(f"{opt} cannot be combined with --install or --uninstall")
    if args.uninstall:
        if args.at is not None:
            raise CliError("--at works only with --install")
        found = schedule.report_uninstall()
        print("fleet report job removed" if found else "no fleet report job installed")
        return 0
    prog, extra = schedule.program_args()
    job = schedule.report_job(fleet.report_dir(), args.at or "09:30", prog, extra)
    schedule.check_render(job)  # before anything is installed
    schedule.report_install(job)
    where = job["plist"] if schedule.is_macos() else "crontab"
    print(term.clean(f"fleet report: daily at {args.at or '09:30'} ({where})"))
    print("test it now, without a post: agentbox schedule report")
    cfg = paths.load_config()
    if "slack" in cfg.report_outputs and cfg.notify_webhook_secret is None:
        err("warning: report_outputs includes slack, but notify_webhook_secret is not set")
    return 0


def on_fire_signal(signum, frame):
    for s in (signal.SIGTERM, signal.SIGINT):  # one unwind; cleanup is not interrupted
        signal.signal(s, signal.SIG_IGN)
    if firehook.defer_signal(signum):  # Popen of the hook is running: run() raises it
        return
    raise Terminated(signum)


def cmd_schedule_fire(args) -> int:
    if _in_fire_hook():  # before the lock: no outcome, no notify, no hook
        return schedule.RC_PREFLIGHT
    _schedule_name(args.profile, args.name)

    signal.signal(signal.SIGTERM, on_fire_signal)
    signal.signal(signal.SIGINT, on_fire_signal)
    return schedule.fire(args.profile, args.name, sched_runner, sched_preflight)


# ---------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentbox", description="Docker sandboxes for AI agents")
    parser.add_argument("--version", action="version", version=f"agentbox {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.required = True

    p = sub.add_parser("validate", help="validate a profile file and print it resolved")
    p.add_argument("file")
    p.add_argument("--name", help="profile name (default: file name without .toml)")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("init", help="create a profile")
    p.add_argument("name")
    p.add_argument("--mount", required=True, help="host path to mount rw")
    p.add_argument("--agents", action="append", help="comma-separated (default: all)")
    p.add_argument("--open", action="store_true", help='network mode "open"')
    p.add_argument("--allow-dotpath", action="store_true", help="mount is a dot-path under $HOME")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("up", help="start the box")
    p.add_argument("profile", nargs="?")
    p.add_argument(
        "--accept-mount-change",
        action="store_true",
        help="accept mounts whose resolved host path changed since the last up",
    )
    p.set_defaults(func=cmd_up)
    for cmd, fn, hlp in (
        ("down", cmd_down, "stop the box (keeps the home volume)"),
        ("doctor", cmd_doctor, "full isolation self-test"),
    ):
        p = sub.add_parser(cmd, help=hlp)
        p.add_argument("profile", nargs="?")
        if cmd == "down":
            p.add_argument(
                "-v",
                "--volumes",
                action="store_true",
                help="also remove the home volume (logins, caches, anything the agent left "
                "there) and the gateway OAuth volume: a full reset",
            )
        p.set_defaults(func=fn)

    p = sub.add_parser("ls", help="list profiles")
    p.set_defaults(func=cmd_ls)

    p = sub.add_parser("shell", help="bash in the box [-- cmd ...]")
    p.add_argument("profile", nargs="?")
    p.set_defaults(func=cmd_shell)
    model_help = (
        "ollama/<model> (host Ollama), remote/<name> ([models.remote.<name>]), or a model name"
    )
    for a in AGENTS:
        p = sub.add_parser(a, help=f"{a} in the box [-- args ...]")
        p.add_argument("profile", nargs="?")
        p.add_argument("--model", help=model_help)
        p.set_defaults(func=cmd_agent)

    p = sub.add_parser("run", help="headless run: --agent A --prompt-file F, or --cmd-file F")
    p.add_argument("profile")
    p.add_argument("--agent", choices=AGENTS)
    p.add_argument("--prompt-file", help="the prompt, on stdin of the agent (with --agent)")
    p.add_argument("--cmd-file", help="a shell script to run in the box, on stdin of bash")
    p.add_argument("--model", help=model_help)
    p.add_argument("--timeout", help="kill the run after this long: 30m, 2h (rc 124)")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("allow", help="allow a domain: allow [profile] <domain>")
    p.add_argument("first")
    p.add_argument("domain", nargs="?")
    p.set_defaults(func=cmd_allow)

    p = sub.add_parser("denied", help="recent denied domains")
    p.add_argument("profile", nargs="?")
    p.add_argument("--since", help="30m, 2h, 1d, or ISO date/time")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_denied)

    p = sub.add_parser("secret", help="manage secrets: set / ls / rm")
    ssub = p.add_subparsers(dest="secret_command", metavar="<set|ls|rm>")
    ssub.required = True
    for cmd, fn, hlp in (
        (
            "set",
            cmd_secret_set,
            "store a secret: set [--shared | --stack NAME | <profile>] NAME [--stdin]",
        ),
        ("rm", cmd_secret_rm, "delete a secret: rm [--shared | --stack NAME | <profile>] NAME"),
    ):
        q = ssub.add_parser(cmd, help=hlp)
        q.add_argument("--shared", action="store_true", help="shared scope (agentbox/_shared)")
        q.add_argument("--stack", metavar="NAME", help="stack scope (agentbox/_stack/NAME)")
        q.add_argument("first", metavar="profile|NAME")
        q.add_argument("second", nargs="?", metavar="NAME")
        if cmd == "set":
            q.add_argument("--stdin", action="store_true", help="read one value from stdin")
        else:
            q.set_defaults(stdin=False)
        q.set_defaults(func=fn)
    q = ssub.add_parser("ls", help="names, scope, present/missing, targets (never values)")
    q.add_argument("--shared", action="store_true")
    q.add_argument("--stack", metavar="NAME", help="items present under agentbox/_stack/NAME")
    q.add_argument("profile", nargs="?")
    q.set_defaults(func=cmd_secret_ls)

    p = sub.add_parser("stack", help="secrets for a plain Compose stack: ls / run")
    ssub = p.add_subparsers(dest="stack_command", metavar="<ls|run>")
    ssub.required = True
    q = ssub.add_parser("ls", help="manifest secrets: name, ref, present/missing (never values)")
    q.add_argument("-C", dest="dir", metavar="DIR", help="stack directory (default: current)")
    q.set_defaults(func=cmd_stack_ls)
    q = ssub.add_parser("run", help="run a command with the stack secrets: run [-C DIR] -- cmd...")
    q.add_argument("-C", dest="dir", metavar="DIR", help="stack directory (default: current)")
    q.set_defaults(func=cmd_stack_run)

    p = sub.add_parser("setup", help="first run: Docker, images, config, Claude token, doctor")
    p.add_argument("--skip-token", action="store_true", help="do not ask for the Claude token")
    p.add_argument("--token-stdin", action="store_true", help="read the Claude token from stdin")
    p.add_argument("--skip-doctor", action="store_true", help="do not run the scratch doctor")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("login", help="subscription login in the box: login <profile> codex|pi")
    p.add_argument("profile")
    p.add_argument("agent", choices=("codex", "pi"))
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("mcp", help="OAuth MCP servers: login / status / logout")
    ssub = p.add_subparsers(dest="mcp_command", metavar="<login|status|logout>")
    ssub.required = True
    q = ssub.add_parser("login", help="OAuth login on the host: login <profile> <server>")
    q.add_argument("profile")
    q.add_argument("server")
    q.add_argument("--no-browser", action="store_true", help=argparse.SUPPRESS)
    q.add_argument("--timeout", type=float, help=argparse.SUPPRESS)
    q.add_argument("--redirect-port", type=int, default=0,
                   help="fixed loopback port (for a pre-registered client_id)")  # fmt: skip
    q.set_defaults(func=cmd_mcp_login)
    q = ssub.add_parser("status", help="per OAuth server: logged in, expiry, refresh, needs login")
    q.add_argument("profile", nargs="?")
    q.set_defaults(func=cmd_mcp_status)
    q = ssub.add_parser("logout", help="delete the token set (backend + gateway volume), revoke")
    q.add_argument("profile")
    q.add_argument("server")
    q.set_defaults(func=cmd_mcp_logout)

    p = sub.add_parser(
        "schedule", help="scheduled headless runs: add / ls / rm / run-now / edit / report"
    )
    ssub = p.add_subparsers(dest="schedule_command", metavar="<add|ls|rm|run-now|edit|report>")
    ssub.required = True
    q = ssub.add_parser("add", help="add a job: add <profile> --name N "
                        "(--agent A --prompt-file F | --cmd-file F)")  # fmt: skip
    q.add_argument("profile")
    q.add_argument("--name", required=True)
    q.add_argument("--agent", choices=AGENTS)
    q.add_argument("--prompt-file", help="the prompt, copied into the state dir at add")
    q.add_argument("--cmd-file", help="a shell script instead of an agent, copied at add")
    q.add_argument("--model", help=model_help)
    q.add_argument("--cron", help='5 fields, local time: "m h dom mon dow"')
    q.add_argument("--every", help="interval: 30m, 2h, 1d")
    q.add_argument("--at", help="HH:MM local time, every day or --days")
    q.add_argument("--days", help="with --at: mon-fri, sat-sun, mon,wed,fri")
    q.add_argument("--timeout", help="kill a run after this long (default 2h; none = no limit)")
    q.add_argument("--force", action="store_true", help="replace a job with the same name")
    q.set_defaults(func=cmd_schedule_add)
    q = ssub.add_parser("ls", help="jobs, next run, last result")
    q.add_argument("profile", nargs="?")
    q.set_defaults(func=cmd_schedule_ls)
    q = ssub.add_parser("report", help="fleet report: what was due, what ran, idle boxes")
    q.add_argument("--since", help="window: 1h to 14d, as 24h or 3d (default 24h)")
    q.add_argument("--json", action="store_true", help="print the report object")
    q.add_argument("--post", action="store_true", help="deliver to the report_outputs")
    q.add_argument("--no-investigate", action="store_true", help="skip the investigator box")
    q.add_argument("--install", action="store_true", help="install the daily report job")
    q.add_argument("--uninstall", action="store_true", help="remove the daily report job")
    q.add_argument("--at", help="with --install: HH:MM local time (default 09:30)")
    q.set_defaults(func=cmd_schedule_report)
    for cmd, fn, hlp in (
        ("rm", cmd_schedule_rm, "unload and remove a job"),
        ("run-now", cmd_schedule_run_now, "run a job now, exactly as the scheduler does"),
        (
            "edit",
            cmd_schedule_edit,
            "replace the prompt or script: edit <profile> <name> --prompt-file F | --cmd-file F",
        ),
        ("_fire", cmd_schedule_fire, None),  # hidden: the scheduler calls it
    ):
        q = ssub.add_parser(cmd, **({"help": hlp} if hlp else {}))
        q.add_argument("profile")
        q.add_argument("name")
        if cmd == "edit":
            q.add_argument("--prompt-file", help="new prompt (agent job)")
            q.add_argument("--cmd-file", help="new script (command job)")
            q.add_argument("--timeout", help="30m, 2h, 1d, or none")
        q.set_defaults(func=fn)

    p = sub.add_parser("update", help="bump versions.env, rebuild, doctor")
    p.add_argument("--check", action="store_true", help="only list current vs latest")
    p.add_argument("--python-patch", action="store_true",
                   help="Python patch update only (the daily job runs this)")  # fmt: skip
    p.add_argument("--install", action="store_true",
                   help="with --python-patch: install the daily job")  # fmt: skip
    p.add_argument("--uninstall", action="store_true",
                   help="with --python-patch: remove the daily job")  # fmt: skip
    p.add_argument("--at", help=f"with --install: HH:MM local time (default {PATCH_AT})")
    p.add_argument("--python-line", metavar="X.Y", help="move Python to another line (with --eol)")
    p.add_argument("--eol", metavar="YYYY-MM", help="with --python-line: end of security support")
    p.add_argument("--force", action="store_true",
                   help="with --python-line: go on although the lock check fails")  # fmt: skip
    p.add_argument("--prune", action="store_true",
                   help="remove superseded agentbox images and old build cache")  # fmt: skip
    p.add_argument("--dry-run", action="store_true",
                   help="with --prune: list the tags it would remove, remove nothing")  # fmt: skip
    p.set_defaults(func=cmd_update)
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    rest: list[str] = []
    if "--" in argv:
        i = argv.index("--")
        argv, rest = argv[:i], argv[i + 1 :]
    args = build_parser().parse_args(argv)
    if rest and args.func not in (cmd_shell, cmd_agent, cmd_stack_run):
        err("`--` arguments are only for shell, claude, codex, pi, stack run")
        return 2
    args.rest = rest
    try:
        return args.func(args)
    except (
        CliError,
        boxmod.BoxError,
        launch.ResolveError,
        docker.DockerError,
        images.ImageError,
        paths.ConfigError,
        denied.DeniedError,
        upd.UpdateError,
        egress.EgressError,
        network.NetworkError,
        presets.PresetError,
        mountstate.MountChangeError,
        secretstore.SecretError,
        schedule.ScheduleError,
        fleet.FleetError,
        mcpcmd.McpCmdError,
        mcpoauth.OAuthError,
    ) as e:
        err(str(e))
        return 1
    except updatelock.UpdateBusy as e:
        err(str(e))
        return updatelock.RC_BUSY
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
