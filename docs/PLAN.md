# agentbox — Implementation Plan

Status: v1 built (all phases committed on `build/p0-scaffold`). Design: r5 +
usability pass u1, amended during the build. Adversarial design review: APPROVED
in
round 5 of 5, conditional on the R5 edits (applied). The usability pass (§9)
was done by the architect after the review closed. Requirements: `PROJECT.md`.
Change log: §8.

## 1. Goal and threat model

One command starts a sandbox ("box") for one purpose ("profile"). AI agents in
the box can use only what the profile grants: listed host paths, network
destinations, secrets, and MCP servers. **The box must be easy enough to use
every day** — usability targets are in §9.

Host platform today: macOS 26 on Intel (x86_64), Docker Desktop 4.67 (Engine
29.3, Compose v5). Linux hosts with Docker Engine are a secondary target.

**Adversary:** the agent itself (prompt injection, a malicious dependency, a
wrong tool call). It has arbitrary code execution as a non-root user inside
the agent container, and it can send any request to any sidecar it can reach.

**Must hold against that adversary:**

| ID | Property |
| --- | --- |
| T1 | No read or write to host paths that the profile does not mount. rw only where declared. |
| T2 | No network egress except through the egress proxy. In `strict` mode (default) only allowlisted domains; in `open` mode (explicit per-profile opt-in) any public domain. In both modes: port 443 only (80 opt-in), no direct IP, no IP-literal requests, no private / loopback / link-local destinations, no DNS resolution of external names in the box, no host services except the filtered `ollama-gate`, no cloud metadata. This holds also when a sidecar is abused (SSRF). |
| T3 | No access to the Docker socket, host network, privileged mode, or added capabilities. |
| T4 | Secrets of other profiles, and secrets targeted at sidecars (router keys, MCP upstream tokens), are not visible in the agent container. |
| T5 | MCP access only to the servers and tools the profile allows, through one gateway that logs every call. No other MCP path (claude.ai connectors, Codex apps, remote plugins). |
| T6 | Boxes of different profiles cannot reach each other. |

**Accepted residual risks (documented, not solved):**

- Exfiltration to an allowed domain (for example a gist on github.com). In
  `open` mode, any public domain (`mcp-proxy.anthropic.com` stays denied
  in every mode).
- The agent can read the credentials its own CLIs need (subscription tokens,
  `GH_TOKEN`). With the ChatGPT token and chatgpt.com allowed, the agent can
  also call the connector backend by raw HTTP.
- A shared secret (§2.4) is visible in every box that uses it.
- Domain fronting: squid sees the `CONNECT` host, not the TLS SNI, so a
  CDN-hosted allowed domain (npm, PyPI) can front other tenants of that CDN.
- Doctor results can be faked by a persistent agent process (same uid, no
  Yama ptrace restriction). Isolation does not depend on doctor; only its
  report does.
- Host tools the user runs in a rw-mounted directory execute config the
  agent can plant there: `.git/config` (`core.fsmonitor`, aliases),
  `.git/hooks`, `.envrc`, `.vscode/tasks.json`, `package.json` scripts,
  Makefiles, project `.claude/` and `.mcp.json` for host Claude Code.
  Mitigation: review before running host tools there (USAGE, SECURITY),
  plus host-side detection: at the end of every session and headless run
  the CLI compares a snapshot (taken at session start) of host-executed
  config in each rw mount — risky `.git/config` keys (`core.fsmonitor`,
  `core.hooksPath`, `core.sshCommand`, `core.pager`, `core.editor`,
  `core.askPass`, `core.gitProxy`, `sequence.editor`, `gpg[.*].program`,
  `diff.external`, `diff.*.textconv|command`, `pager.*`, `merge.*.driver`,
  `difftool|mergetool.*.cmd`, `remote.*.uploadpack|receivepack`,
  `alias.*` starting with `!`, `filter.*`, `credential.helper`,
  `include.path`/`includeIf`; repos at the mount root, enclosing it, or
  one level below; the parser is tolerant, not git-exact: a leading BOM
  is stripped, unclassified lines and non-UTF-8 content are reported as
  changes; include targets and deeper repos are not scanned), non-sample
  files in
  `.git/hooks`, a `.git/commondir` file, `.envrc`,
  `.vscode/{tasks,settings,launch}.json` —
  and warns (terminal, run meta, `schedule ls`) on any change. Warn-only;
  never blocks. Rejected: read-only nested binds over `.git`
  (`protect_git`): Docker Desktop drops nested binds from a running
  container whenever any other container starts, and `.git/commondir`
  bypassed it anyway.
- Agent-planted hooks and rc files in the home volume run in every later
  session, scheduled runs included; the full reset is `agentbox down -v`
  (removes the home and gateway OAuth volumes).
- Raw terminal escape sequences reach the user's terminal in interactive
  sessions (terminal-emulator bugs, OSC 52 clipboard writes).
- The agent can fill the home volume (Docker Desktop VM disk, shared with
  other containers) and, through rw mounts, the host disk.
- `agentbox denied` offers hostnames the agent chose (social engineering).
- A container-escape kernel bug in the Docker Desktop VM.
- A sidecar compromise gives that sidecar's own secrets (each sidecar holds
  only its own).
- Provider-side web tools (Claude `WebFetch`/`WebSearch`, Codex web search)
  read arbitrary URLs outside the egress allowlist and return the content
  into the box. Opt-out per profile: `[box] web_tools = false`.
- T5 for remote MCP servers the agent adds to its own Codex/Pi config
  relies on T2: strict mode limits them to allowlisted domains; open mode
  allows any public domain, unlogged by the gateway (no worse than raw
  HTTP).
- stdio MCP servers run as the gateway user and can read the gateway's
  secrets (upstream bearers, OAuth token sets in `/run/secrets` and the
  OAuth volume — a stdio server could rotate a refresh token and lock the
  gateway out); one with a shell or file tool hands them to
  the agent, and it shares the gateway's network position. Declare only trusted
  stdio servers; `uvx`/
  `npx` packages are pinned only as far as the profile pins them.
- A mounted repo can declare stdio MCP servers for Codex or Pi. They are only
  in-box code. Claude Code loads only the root-owned `managed-mcp.json`.
- The scheduled-run notification (§2.7) posts one line of box output (the
  last transcript line) to the user's Slack webhook. The agent controls the
  text: it is capped, stripped of control characters, and escaped, so it
  cannot inject Slack mentions or links markup. It is shown as plain text.

## 2. Architecture

Diagram: [`docs/assets/architecture.svg`](assets/architecture.svg) (storage,
runtime topology, cloud portability).

Per profile, one Compose project `agentbox-<profile>` with two networks:

- `internal` (`internal: true`, fixed subnet, fixed IP per service): all
  containers.
- `external` (normal bridge): only `egress` and `ollama-gate`.
- At every `up` the CLI calls `network.verify()` against Docker's in-use
  subnets, excluding the profile's own Compose project.
- The CLI allocates each profile a unique internal subnet (`10.213.<n>.0/24`,
  `n` stored in the profile state dir; Docker refuses overlapping bridge
  subnets) and fixed IPs inside it. `n` is 1–254; freed values are reused.
  The base is configurable in `~/.config/agentbox/config.toml` (Linux hosts
  with a VPN route in `10.213.0.0/16` must change it).

```text
                         host (macOS)
  ┌────────────────────────────────────────────────────────────────┐
  │ agentbox CLI ── secret backend (Keychain / 1Password)          │
  │ launchd jobs     host ollama :11434     host MCP servers :port │
  └──────┬────────────────────▲────────────────────▲───────────────┘
         │ compose up         │                    │ (via egress)
  ┌──────▼──── net: internal (no gateway) ─────────┼───────────────┐
  │  agent ──► egress (squid, per-source ACL) ─────┴──► internet   │
  │    │          ▲            ▲                        [external] │
  │    │          │            │                                   │
  │    ├──► router (LiteLLM, optional; Modal/remote keys)          │
  │    ├──► mcp-gateway (MCP tokens, tool allowlist)               │
  │    └──► ollama-gate :11434 ───► host.docker.internal:11434     │
  │                                               [external]       │
  └────────────────────────────────────────────────────────────────┘
```

- `agent`, `router`, `mcp-gateway` have no route out. They reach the outside
  only through `egress`, which applies a separate allowlist per source IP.
  An SSRF in `router` or `mcp-gateway` therefore reaches only that sidecar's
  allowlist.
- `ollama-gate` forwards to host Ollama only inference paths and allowed
  models (§2.5). It is the only host path for the agent. A raw TCP relay is
  rejected: the full Ollama API lets the agent make the host pull from any
  registry host (unproxied egress with data in the URL) and write or delete
  host models.
- Source IPs are fixed in Compose. The agent cannot change its IP (no
  `CAP_NET_ADMIN`, no `CAP_NET_RAW`; confirmed in round 2).
- Verified on this host (round 1): on an internal network there is no
  default route, embedded DNS returns SERVFAIL for external names and for
  `host.docker.internal`, and TCP to external or VM IPs fails with
  ENETUNREACH. Container names still resolve. Doctor checks keep this true.

### 2.1 Agent container (`images/agent/Dockerfile`)

- Base `ubuntu:24.04` (ARG; 26.04 LTS is an option, see §7). The image
  ships user `ubuntu` at uid 1000: `userdel -r ubuntu` before creating `agent`.
- Tools, each version pinned by build ARG in `images/agent/versions.env`
  (`agentbox update` bumps them, §2.3):
  - Claude Code ≥ 2.1.246 — Anthropic signed apt repository, pinned version.
    Key fingerprint checked at build against the value in Anthropic docs.
    Env `DISABLE_AUTOUPDATER=1`, `DISABLE_UPDATES=1`,
    `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`,
    `ENABLE_CLAUDEAI_MCP_SERVERS=false`.
    Root-owned `/etc/claude-code/managed-mcp.json` lists only the gateway
    (`http://mcp-gateway:8080/mcp`, header
    `Authorization: Bearer ${MCP_GATEWAY_TOKEN}`). This blocks
    `claude mcp add`, plugin and `--mcp-config` servers, and claude.ai
    connectors, in interactive and headless sessions. The CLI never passes
    `--mcp-config` or `--strict-mcp-config` (with a managed file present,
    Claude Code exits at startup).
  - Codex CLI — `@openai/codex` (npm), pinned.
  - Pi — `@earendil-works/pi-coding-agent` (npm, `--ignore-scripts`), pinned;
    plus `pi-mcp-adapter` (pinned) for MCP. Pi has no system-wide extension
    directory, so `/usr/local/bin/pi` is a wrapper that adds
    `--extension /usr/local/lib/agentbox/pi-mcp-adapter/node_modules/pi-mcp-adapter`
    (adapter installed by `npm ci` from a committed lockfile; not for
    `install|remove|uninstall|update|list|config|auth`).
  - Node.js 24 LTS (Pi needs Node ≥ 22.19).
  - Ollama — client binary only: a build stage downloads the release archive
    (`ollama-linux-amd64.tar.zst`, ~1.4 GB of GPU libs; needs `zstd`) and
    copies only `bin/ollama`.
    Docker Desktop on macOS has no GPU passthrough; models run on the host or
    on Modal.
  - GitHub CLI `gh` — the release `.deb` (`gh_<version>_linux_amd64.deb`).
    The apt repository of `gh` keeps only the newest build, so an apt pin
    breaks at each release. `versions.env` pins `GH_VERSION` and
    `GH_SHA256`. The build stage downloads the file from the GitHub release,
    checks the pinned sha256, and checks it again against the published
    `gh_<version>_checksums.txt`. The final stage bind-mounts the file from
    the build stage for the install step only (`RUN --mount=type=bind`), so
    it never enters an image layer, and installs it with `apt-get` (so its
    dependencies resolve). The build fails if `gh --version` does not report
    `GH_VERSION`.
  - Python — the latest patch release of one CPython line (`PYTHON_LINE`,
    3.14 today), pinned in `versions.env` as `PYTHON_VERSION`, installed
    with `uv python install`; `python3`/`python` symlinked to it. `uv` also
    installed. Patch releases come in automatically; a line change is
    deliberate (§2.9).
  - `jq`, `git`, `ripgrep`, `curl`, `ca-certificates`, `unzip`, `less`,
    `build-essential`, `make`.
- Per-profile extra packages: `[box] packages = ["ffmpeg", …]`. The CLI
  builds a derived image (`FROM agentbox/agent`, `apt-get install`) at `up`,
  cached by package-list hash. The runtime stays non-root.
- User-space installs work at runtime through the proxy: `uv`/`pip`
  (`pip install --user` works: the image removes the `EXTERNALLY-MANAGED`
  marker),
  `npm -g` (`NPM_CONFIG_PREFIX=~/.npm-global` on `PATH`), `cargo`, `go`.
- Runtime hardening (Compose): user `agent` (uid 1000, no sudo),
  `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `pids_limit`,
  `mem_limit`, `cpus`, `init: true`, no `privileged`, no Docker socket.
  `read_only: true` is not used: Compose refuses `secrets` with an
  `environment:` source on read-only services (confirmed in round 1), and the
  non-root user protects system paths (doctor 16).
- `/home/agent` is a per-profile named volume (logins, caches, config).
- Git setup at `up`: the CLI copies host `user.name`/`user.email` into the
  box `~/.gitconfig` (host git runs from `/`, §2.3), sets
  `url."https://github.com/".insteadOf
  git@github.com:` (port 22 is blocked), and runs `gh auth setup-git` so
  `git push` uses `GH_TOKEN`.
- The container runs `sleep infinity` under `init`. All agent processes start
  through `docker compose exec agent /usr/local/bin/with-secrets <cmd>`
  (§2.4). `docker exec` uses the container config env, not PID 1's runtime
  env, so an entrypoint export never reaches exec sessions (confirmed in
  round 2).

### 2.2 Egress proxy (`images/egress/`)

- Squid (pinned `ubuntu/squid` digest). Generated `squid.conf`:
  - One `src` ACL per client (agent, router, mcp-gateway), fixed IPs.
  - Per-client domain allowlist files, `dstdomain -n` (`-n` stops
    reverse-DNS matching, so an IP-literal request never matches a domain).
  - Always denied, all modes: IP-literal hosts (`dstdom_regex -n` for IPv4
    and bracketed IPv6); `dst` ACL for `0/8`, `10/8`, `100.64/10`, `127/8`,
    `169.254/16`, `172.16/12`, `192.168/16`, `::/96` (unspecified,
    loopback, IPv4-compatible), `100::/64`, `2001::/32`, `2001:db8::/32`,
    `64:ff9b:1::/48`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`,
    `2002::/16` (never `::ffff:0:0/96`: squid stores IPv4 as mapped IPv6, so
    it means all IPv4; `::1` next to `::/96` makes a squid warning)
    (checked on squid's resolved address, which is also the address it
    connects to); `CONNECT` to any port other than 443 (80 only with
    `allow_http`); `manager`.
  - Agent network mode (profile `[network] mode`):
    - `strict` (default): agent allowlist = presets + `allow`.
    - `open`: any public domain, subject to the always-denied rules.
  - Host MCP servers (plain HTTP): the gateway sends absolute-URI forward
    requests, not `CONNECT`, and `dstdomain` carries no port. Rule:
    `http_access allow gw_src !CONNECT host_dom host_mcp_ports` with a
    separate `port` ACL built from the profile, placed before the private-
    range deny. Only the gateway source gets this rule.
  - No cache. Access log to `<state>/logs/egress.log`.
- Allowlist files are bind-mounted read-only from the host state dir. Changes
  apply with `squid -k reconfigure` in the egress container — no box restart.
- Squid rejects `a.com` together with `.a.com` (FATAL), so allowlists are
  merged with `merge_domains`. A bad config fails `squid -k reconfigure` and
  the old config stays active; the CLI runs `squid -k parse` first.
- Doctor checks call curl with `--noproxy ''` wherever traffic must go
  through the proxy (curl honours `NO_PROXY` even with `-x`).
- Agent env: `HTTPS_PROXY`/`HTTP_PROXY=http://egress:3128`,
  `NO_PROXY=router,mcp-gateway,ollama-gate,localhost,127.0.0.1` (upper and
  lower case forms). Tools that ignore proxy env fail
  closed (no route).
- Presets in `presets/*.toml` (builder confirms each list against real
  traffic):
  - `anthropic`: `api.anthropic.com`, `claude.ai`, `claude.com`,
    `platform.claude.com`. Never `mcp-proxy.anthropic.com`.
  - `openai`: API, ChatGPT login and Codex domains.
  - `github`: github.com, API, codeload, raw/objects/release-assets
    githubusercontent.
  - `dev`: PyPI, npm, crates.io, Go proxy/sum, RubyGems, python-build-
    standalone downloads.
- A blocked domain is fixed in one command: `agentbox denied` lists recent
  denials from the log and offers to allow each; `agentbox allow <domain>`
  adds it to the profile and reloads squid.
- The agent controls the URL that squid logs. So `agentbox denied` treats
  each log line as hostile input:
  - No log line can make it fail. A denied line from the agent that it
    cannot parse (a URL that the URL parser refuses, a bad time stamp, any
    other error) is skipped and counted. The command prints only the count
    of skipped lines, never the line.
  - It offers a host for `allow` only when the host is a plain host name
    as the agent sent it: ASCII only (no case folding of non-ASCII
    letters), no leading `.` (that is a wildcard entry for squid), and
    valid by the allowlist rules (labels `a-z0-9-` of 1 to 63 characters,
    at least two labels, at most 253 characters, no wildcard, control
    character, IP literal or local name). A host that the log width cap may
    have cut is not offered. Other hosts are listed with the reason.

### 2.3 Host CLI (`cli/agentbox/`, Python stdlib only, host Python ≥ 3.11)

Install: `uv tool install -e ./cli` (editable: the CLI reads `images/`,
`presets/`, and `tests/isolation/doctor_checks.sh` from the repo it was
installed from). Profiles live in
`~/.config/agentbox/profiles/<name>.toml`; state (generated config, logs,
transcripts) in `~/.local/state/agentbox/<name>/`. The CLI works from any
directory.

Host processes: the CLI starts every host process (`git`, `docker`,
`docker compose`, `security`, `op`, `gh`, `launchctl`, `crontab`, `open`,
`sysctl`, `pmset`, the fire hook, `report_command`, a command job) with the
working directory `/`. A session usually starts in a `rw` mount, and the
agent can write that folder. The rule: no host process starts in a folder
that a box can write. A tool that looks for files in its working directory
then finds what the agent planted there. Host git does repository
discovery from it (a `.git` file with `gitdir:` points git at any path; a
config line that git cannot parse makes it fail), and other tools look up
per-directory config. No box can write `/`. `docker.run` uses `/` as its
default. (`docker compose` with an absolute `-f` reads `.env` from the
project directory, the directory of the first `-f` file, not from the
working directory.)

- Host `git config --global --get` (the git identity at `up`) also runs
  without the inherited variables that point git at a repository
  (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`,
  `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`,
  `GIT_NAMESPACE`, `GIT_DISCOVERY_ACROSS_FILESYSTEM`), and with
  `GIT_CEILING_DIRECTORIES=/`. A `GIT_DIR` that points into a mount makes
  git read that config also from `/`. The ceiling is a second layer: from
  `/` git has no parent to search.
- Paths that the CLI gives to these processes are absolute.
  `AGENTBOX_REPO`, `AGENTBOX_CONFIG_HOME` and `AGENTBOX_STATE_HOME` are
  made absolute against the start directory when the CLI reads them.
- Exception: `stack run` execs the owner's command in the stack directory
  (§2.11): the owner names the directory and the command.
- A unit test fails when a process call in the CLI does not name `cwd`.

Profile resolution: commands take `[profile]`; if it is omitted, the CLI uses
the profile whose mount contains the current directory, and starts the agent
in that directory.

| Command | Purpose |
| --- | --- |
| `agentbox setup` | First run: check Docker, build images, choose secret backend, store the shared Claude token (`claude setup-token` output, pasted), detect host Ollama, run `doctor` on a scratch profile. |
| `agentbox init <name> --mount <path> [--agents …] [--open]` | Create a working profile with defaults (below). |
| `agentbox claude\|codex\|pi [profile] [-- args]` | Start the box if needed and open that agent interactively in the current (or first) mount. |
| `agentbox shell [profile]` | Bash in the box. |
| `agentbox run <profile> --agent X --prompt-file F` | Headless run (`claude -p`, `codex exec`, `pi -p`); exit code and transcript to `<state>/runs/`. Starts and stops the box if it is not running. |
| `agentbox run <profile> --cmd-file F [--timeout T]` | Headless command job: a shell script (no agent) runs in the box (§2.3 Command jobs). Same record, lock, timeout, and box start/stop as an agent run; the exit code is the script's. |
| `agentbox login <profile> codex\|pi` | Subscription login in the box (`codex login --device-auth`; Pi paste-redirect-URL). |
| `agentbox allow [profile] <domain>` / `agentbox denied [profile]` | Allowlist edit + live reload / review recent denials. |
| `agentbox secret set/ls/rm [--shared \| profile] <NAME> [--stdin]` | Manage secrets (hidden prompt by default). |
| `agentbox mcp login <profile> <server>` | OAuth for an MCP upstream, on the host (§2.6). |
| `agentbox up/down/ls` | Explicit start/stop/status (sessions auto-start). |
| `agentbox schedule add/ls/rm/edit/run-now` | Host scheduling of agent runs and command jobs (§2.7). |
| `agentbox update` | Bump the agent image pins in `versions.env` to current releases (values validated), rebuild, run full `doctor`; keep the previous image tag if doctor fails. Python stays in its line (§2.9). Sidecar image digests and the gateway lockfile change by hand (listed in SECURITY.md). |
| `agentbox update --python-patch [--install [--at HH:MM] \| --uninstall]` | Python patch update only, for the daily host job (§2.9). |
| `agentbox update --python-line X.Y` | Move Python to another line, with the lock check (§2.9). |
| `agentbox update --prune [--dry-run]` | Remove superseded agentbox images and old build cache (§2.10). Every update also does this. |
| `agentbox secret set/rm --stack <name> <NAME>` | Secrets of a plain Compose stack, scope `_stack/<name>` (§2.11). |
| `agentbox stack ls/run [-C DIR] [-- command]` | List the manifest secrets of a stack; run a command (for example `docker compose up -d`) with them in its environment only (§2.11). |
| `agentbox doctor [profile]` | Full isolation self-test (§4). |

Agent launch flags set by the CLI (the box is the external sandbox):

- Claude Code: `--dangerously-skip-permissions` (opt-out per profile:
  `[box] skip_permissions = false`; default `true`).
  `web_tools = false` adds `--disallowedTools WebFetch WebSearch` (two
  arguments).
- Codex, on every launch (interactive and `exec`), highest-precedence layer
  that the agent cannot edit: `-c features.apps=false
  -c features.remote_plugin=false -c apps._default.enabled=false`
  (`-c features.plugins=false` too if P6 shows remote plugins survive);
  `--dangerously-bypass-approvals-and-sandbox` (Codex's own Landlock/seccomp
  sandbox can fail inside a hardened container and report the failure only
  to the model); `codex exec` adds `--skip-git-repo-check`;
  `web_tools = false` adds `-c web_search=disabled`.
- Pi: default mode.
- Working directory: current host dir if inside a mount, else first mount.

Command jobs (`run --cmd-file`, `schedule add --cmd-file`): a shell script
that runs headless in the box with no agent. This is for work that needs no
LLM (a data fetch) or that starts its own `claude -p` (a pipeline).

- Exactly one of `--agent` + `--prompt-file` or `--cmd-file`. `--model` is
  refused with `--cmd-file`.
- The script goes to the box on stdin, never on a command line (same rule as
  a prompt). The CLI runs `with-secrets bash -euo pipefail` (non-login) via
  `launch.exec_argv`. The flags are those of the repo's own scripts: a failed
  command or an unset variable stops the job, so a half-run job does not
  report success. The script can use `set +e` or `set +u`. A small
  fixed wrapper (`bash -c`) first moves the script to fd 3 and gives it
  `/dev/null` as stdin. Plain `bash -s` would let any child that reads stdin
  (`claude -p`, `python -`) eat the rest of the script.
- Same working directory rule, `session_lock`, `ensure_up`, run record,
  timeout (rc 124), SIGTERM (rc 143), host-config scan, `stop_if_idle`, and
  prune as an agent run. The record is `<state>/runs/<UTC time>-cmd/`. Its
  `meta.json` has `kind: "cmd"`, `cmd_file`, and `cmd_sha256`, and no prompt
  fields. The run's exit code is the script's exit code.
- Isolation is that of an agent session in the same box: same container,
  user, networks, mounts, and the same secrets (those the profile targets at
  the agent, so a child `claude -p` finds the shared token if `claude` is in
  `[box] agents`). The command job makes no new isolation claim and needs no
  new doctor check. The script is trusted host input, the same as a prompt
  file: it runs with the full rights of the box.
- `skip_permissions`, `web_tools`, and `[box] agents` are launch settings for
  the agents that the CLI starts. They do not apply to the script. An agent
  that the script starts gets the flags the script gives it (so
  `web_tools = false` does not cover it; the residual in §1 applies). A
  command job needs no particular agent in `[box] agents`.
- Sessions never start through a login shell (`bash -l`): Ubuntu's
  `~/.profile` would put `~/.local/bin` before system `PATH` entries.

Prompt and command files (`run`, `schedule add`, `schedule edit`, and the job
copy at a fire). The file can be in a `rw` mount, where the agent can replace
it with a symlink, a FIFO, or a large file. One reader reads the file for all
of these (`cli/agentbox/srcfile.py`):

- Read once. The reader opens the file one time and reads it one time. The
  CLI hashes these bytes, records the hash (`prompt_sha256`, `cmd_sha256`,
  `source_sha256`), and sends or stores the same bytes. It never opens the
  file again. A run sends the bytes on stdin from an unlinked temporary file
  in its run folder.
- Walk. The reader resolves the path itself, one name at a time, from `/`. A
  relative path starts at the current folder. For each folder it holds an
  open descriptor (`openat` with `O_DIRECTORY | O_NOFOLLOW`, plus
  `O_SEARCH` where Python has it: macOS, and musl Linux, where it equals
  `O_PATH`). It reads each symlink with `readlinkat` and follows the target
  in the same walk, at most 40 symlinks. A `..` goes back to the folder that
  the walk came from. A name followed by `/` or `/.` must be a folder, so
  `file.md/` is refused (the kernel also answers `ENOTDIR`). A resolved path
  with a control character (newline, CR, tab, ESC, C1, U+2028, U+2029) is
  refused: the CLI shows `source` and `prompt_file` as text later.
- The file. `lstat` in its folder must show a regular file: a FIFO, device,
  socket, or folder is refused before any open. Then one `open`
  (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`) relative to the folder descriptor.
  `fstat` of the descriptor must show a regular file with the same device and
  inode as the `lstat`, and a size of at most `SOURCE_MAX` (1 MiB). The reader
  reads at most `SOURCE_MAX` + 1 bytes and refuses a longer file.
- Mount rule. The reader gets the device and inode of the root of each `rw`
  mount of the profile. When the walk enters one of these roots (through the
  path as written or through a symlink), the walk touches that mount. The
  file must be inside every mount that the walk touched: each such root must
  be in the folder chain of the file at the end of the walk. So a symlink
  from a `rw` mount to a path outside that mount is refused, in the last name
  or in a parent folder. A symlink into another mount of the same profile is
  refused too: name that path directly. A `..` that leaves a touched mount is
  refused.
- Outside every `rw` mount the mount rule does not apply. A file outside all
  mounts, a file in a `ro` mount, and the user's own symlinks to such files
  work: the walk follows them. The file checks (regular file, size, read
  permission) still apply.
- No gap between check and open. Each step works on the folder descriptor
  that the walk checked, not on a path. When the agent swaps a folder for a
  symlink after the walk opened it, the walk keeps the old folder. When the
  agent swaps the file, the `open` fails (`O_NOFOLLOW`) or the device and
  inode differ, and the reader refuses. Limits: (1) the rule trusts the
  kernel: the agent cannot move a folder from a `rw` mount to a place outside
  it (it cannot name such a place, and a rename across a mount boundary
  fails). (2) A hard link shares the inode of its target; the agent cannot
  make a link to a file outside its mounts. (3) Without `O_SEARCH` (glibc
  Linux) the folder open needs read permission, so a folder that the user
  can search but not read is refused there. (4) Only the `rw` mounts of the profile that the command names
  count. A file in a `rw` mount of another profile is outside every mount
  for this rule.
- A refusal is one line on stderr and exit 1: `cannot read prompt file <path>:
  <reason>` (or `command file`). Nothing goes to the box and nothing is
  stored. Names in the message (path names and symlink targets) can come from
  the agent: the reader shows each one as one line, with every control,
  format, and line separator character as a visible escape, and cuts it at
  240 characters. A fire writes the same line to the job log, `last.json`,
  the notification, and the hook payload.
- A file in a `rw` mount that passes the rule gives a warning: the agent can
  change its text. It is not refused, so jobs whose source is a plain file
  in a `rw` mount keep working.
- A fire reads the job copy in the state folder with the same reader. The
  state folder is never in a mount (denylist), so only the file checks apply.
  A job copy over `SOURCE_MAX` (possible only for a job added before this
  rule) fails its fire with the same message; add the job again with a
  smaller file.
- The job copy drift check (§2.8, `schedule.read_source`) does not change.

Profile file — what `agentbox init foo --mount ~/Projects/foo` writes:

```toml
[box]
agents = ["claude", "codex", "pi"]
resources = { cpus = 4, memory = "8g" }
# packages = ["ffmpeg"]
# web_tools = true

[[mount]]
host = "~/Projects/foo"
mode = "rw"                  # init writes rw for the project; schema default is ro
# path defaults to the same absolute path as on the host

[network]
mode = "strict"              # or "open"
presets = ["anthropic", "openai", "github", "dev"]
allow = []

[secrets]
# NAME = "shared": agent, keychain agentbox/_shared/NAME.
# NAME = { to = "...", ref = "..." }: defaults agent + agentbox/<profile>/NAME.
GH_TOKEN = "shared"
# CLAUDE_CODE_OAUTH_TOKEN is implicit (shared) when "claude" is in agents.

[models]
ollama = "local"             # all non-cloud models on the host; or a list

# [models.remote.qwen-modal]
# api_base = "https://<workspace>--vllm-serve.modal.run/v1"
# key = "MODAL_API_KEY"      # goes to router automatically

# [mcp.servers.docs]
# url = "https://mcp.example.com/mcp"
# bearer = "DOCS_MCP_TOKEN"  # goes to mcp-gateway automatically; or auth = "oauth"
# tools = ["search", "fetch"]
```

Mount validation (T1):

- Resolve realpath of the host path. Refuse when it is missing (Docker would
  create it as root).
- Container path defaults to the host realpath (paths in errors and
  transcripts match the host). Override with `path`.
- Refuse when the realpath equals, is an ancestor of, or is a descendant of
  any denylist entry: `/`, `/etc`, `/private`, `/var`, `/System`, `/Library`,
  `/tmp`, `/run`, `/proc`, `/sys`, `/dev`, `/boot`, `/root`, `/snap` (Linux
  agent sockets live in `/tmp` and `/run/user/<uid>`), `/Users` and `/home`
  (itself), `$HOME` (itself), the Docker socket, `~/Library`,
  `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config`,
  `~/.cache`, `~/.local`, `~/.claude`, `~/.codex`, `~/.pi`, `~/.netrc`,
  `~/.npmrc`, `~/.pypirc`, `~/.gitconfig`. Writable (`rw`) mounts also may
  not equal, contain, or sit inside the agentbox repo the CLI runs from
  (editable install: the agent could change code that runs on the host);
  read-only mounts of it or its parents (e.g. `~/Projects`) are allowed.
- Any other dot-path under `$HOME` needs `allow_dotpath = true` on that mount.
- Unit tests include symlink, `..`, and trailing-slash cases.

### 2.4 Secrets (T4)

- The secret store lives on the host, outside every box. No box has backend
  access. The CLI fetches only the secrets the profile needs, at `up` time.
- Backends behind one interface (`get(ref)`): `keychain` (macOS `security`,
  zero install, default), `op` (1Password CLI, read-only; service account
  per profile: its token is the keychain item
  `agentbox/<profile>/_OP_SERVICE_ACCOUNT_TOKEN`, else the ambient `op`
  session), `env` (tests only). `bws` and Linux `secret-tool` later.
- Keychain values: never in argv (`security -i` on stdin). agentbox-owned
  items are stored as `agentbox:b64v1:` + base64, so any value without NUL
  works (multi-line PEM, JSON); raw size cap 1,500 bytes (the `security -i`
  line limit); larger secrets use the `op` backend. Explicit `keychain:`
  refs read items of any account, raw.
- Scopes: profile (`agentbox/<profile>/<NAME>`, default) and shared
  (`agentbox/_shared/<NAME>`, opt-in per secret). Shared secrets are for
  credentials that are the same in every box anyway (the Claude token) or
  that the user chooses to share (a GitHub PAT). A profile-scoped secret is
  still the recommendation for sensitive work.
- Host-only secret: the notification webhook (§2.7). Its name is the host
  setting `notify_webhook_secret` (shared scope, stored with `secret set
  --shared NAME`). The name must not be `CLAUDE_CODE_OAUTH_TOKEN` or any
  other name that agentbox owns or reserves (`load_config` refuses it). The
  secret has no container target: the CLI reads it on the host at fire time
  and delivers it to no service. Delivery enforces this: `collect` refuses
  any profile secret, whatever its name, scope, or target, whose resolved
  ref is the same store item as the webhook (`keychain:` and
  `agentbox-keychain:` compared by service name; `env:` refs compared as
  written; `op://` refs compared without case). The error names the fix:
  store the box's own value under a profile-scope secret or another name. A
  profile-scope secret with the same name is a different item and stays
  valid. The check compares refs, not values. Residuals: a copy of the same
  URL that the owner stores under a different item and then declares in a
  profile; and an `op://` ref that names the same item in a different way
  (by ID, or with query parameters). `secret ls
  --shared` lists the webhook with `host: notify` as its user. Error text is
  scrubbed of the value (this section, Keychain bullet), and the value is
  never in argv, a generated file, a log, `job.json`, `last.json`, or
  history.
- Targets: a secret's targets are its explicit `to` (a name or a list) plus
  the inferred ones: named by `[models.remote.*].key` → `router`; by
  `[mcp.servers.*].bearer` → `mcp-gateway`; no explicit `to` and no
  inference → `agent`. Inference adds targets, never removes them. The
  shorthand `NAME = "shared"` means `{ shared = true, to = "agent" }`, so a
  shared `GH_TOKEN` for the agent can also serve a GitHub MCP server. A
  table without `to` that a sidecar uses goes only to that sidecar (T4).
  `CLAUDE_CODE_OAUTH_TOKEN`, when declared, must target exactly `agent`.
- Reserved names (rejected in `[secrets]`, `key`, `bearer`):
  `MCP_GATEWAY_*`, `AGENTBOX_*`, `PATH`, `HOME`, `USER`, `SHELL`,
  `LD_*`, `*_PROXY` and `NPM_CONFIG_*` (any case), `NODE_OPTIONS`,
  `PYTHON*`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`, `OLLAMA_HOST`,
  `DISABLE_AUTOUPDATER`, `DISABLE_UPDATES`, `ENABLE_CLAUDEAI_MCP_SERVERS`,
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` (the CLI sets these),
  `BASH_ENV`, `ENV`, `IFS`, `PS4`, `NODE_*`, `SSL_CERT_*`,
  `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_*` (code execution or TLS
  weakening). `with-secrets` enforces the same list, except the names the
  CLI itself delivers as secrets (`MCP_GATEWAY_TOKEN`, `AGENTBOX_*`,
  `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`); the profile validator is
  the policy point for those. Also
  `CLAUDE_CODE_OAUTH_TOKEN` as a `key` or `bearer`.
- Ref formats: `keychain:<service>`, `op://<vault>/<item>/<field>`,
  `env:<VAR>`.
- Delivery: Compose `secrets:` with `environment:` source; the CLI passes the
  values only in the environment of the `docker compose up` process. Compose
  copies each secret into the target container at `/run/secrets/<NAME>` at
  create time (confirmed: not in `docker inspect`; not on host disk). The CLI
  recreates a container when its secret set changes (hash compare).
- Sidecars: an entrypoint shim exports `/run/secrets/*` as env and then
  `exec`s the service.
- Agent: `/usr/local/bin/with-secrets` exports each `/run/secrets/<NAME>` as
  `NAME` and `exec`s its arguments. The CLI never execs a bare command in the
  agent container.
- Per-box random tokens (router master key, `MCP_GATEWAY_TOKEN`) are
  generated by the CLI at first `up`, rotated at `down`, and delivered the
  same way. They and the per-profile HMAC key for the secret-set label live
  in the state dir as 0600 files: box-local random values, not user
  credentials. User secrets never touch disk.
- In the agent, `/run/secrets/*` are root:root 0444 (the agent cannot
  rewrite them; it is the only uid in the box). Compose hands the file to
  the container user whenever `uid`/`gid` is set, so neither is set. Rendered
  Compose strings escape `$`.
- A secret change recreates the target container only when no session is
  using it; otherwise `up` keeps the running container and says the change
  applies after sessions end (or `agentbox down`).
- Claude: one shared `CLAUDE_CODE_OAUTH_TOKEN` (one-year token from
  `claude setup-token`, stored at `agentbox setup`) serves interactive and
  headless sessions in every profile. No per-profile Claude login.
- Codex and Pi: login once per profile, stored in the profile home volume.
  Not shared: their refresh tokens rotate, and one box refreshing would
  break the others.

### 2.5 Model routing

Requirement: subscription access must work; routing must not require API keys
for Claude Code or Codex. Routing is per session (choose agent + model at
launch), not per request: subscription traffic cannot pass through a
third-party router.

| Agent | Default (subscription) | Open models |
| --- | --- | --- |
| Claude Code | `CLAUDE_CODE_OAUTH_TOKEN`, direct to Anthropic via egress | Host ollama: `ANTHROPIC_BASE_URL=http://ollama-gate:11434`, `ANTHROPIC_AUTH_TOKEN=ollama` (Ollama serves `/v1/messages`). Remote: `ANTHROPIC_BASE_URL=http://router:4000` + router key. CLI shortcut: `agentbox claude --model ollama/<m>` or `--model remote/<m>`. |
| Codex | ChatGPT login, direct to OpenAI via egress | `model_providers.<x>` with `wire_api = "responses"` (the only supported value): host ollama (`/v1/responses`, host Ollama ≥ 0.14.0) or router (LiteLLM Responses API bridged to chat completions for vLLM). Rendered by the CLI; same `--model` shortcut. |
| Pi | `openai-codex` (ChatGPT login). Not the Claude plan: Anthropic does not permit subscription OAuth in third-party tools. | Root-owned extension `/usr/local/lib/agentbox/pi-models.ts` (loaded by the wrapper) registers the ollama-gate / router provider; only the route and model id come from exec env. |
| ollama CLI | — | `OLLAMA_HOST=http://ollama-gate:11434`, in `NO_PROXY`. Read and inference commands (`list`, `show`, `ps`, `run`). `pull`/`rm`/`cp`/`create`/`push` are denied: run them on the host. |

- Host Ollama ≥ 0.14.0 (`/v1/messages`; `/v1/responses` non-stateful only).
- `models.ollama = "local"` (default): the gate reads host `/api/tags` at
  start and every 60 s and allows every model with an empty `remote_host`.
  Ollama routes any model reference ending `:cloud` or `:<tag>-cloud` (any
  case) to ollama.com even without a local model (`server/cloud_proxy.go`);
  the gate always denies such names, in `local` and list modes.
  Cloud models (`*-cloud`, non-empty `remote_host`) are never allowed: they
  send the prompt from the host to ollama.com outside squid. A list instead
  of `"local"` pins the allowed models.
- `ollama-gate` (`images/ollama-gate/`): stdlib Python streaming proxy
  (`ThreadingHTTPServer`, `protocol_version = "HTTP/1.1"`, upstream read with
  `read1()`, streamed responses re-chunked) on both networks. Rules:
  - Explicit method + path list, nothing else (403):
    `GET /api/tags`, `/api/ps`, `/api/version`, `/v1/models`,
    `/v1/models/<name>` (allowed name);
    `POST /api/chat`, `/api/generate`, `/api/embed`, `/api/embeddings`,
    `/api/show`, `/v1/chat/completions`, `/v1/completions`,
    `/v1/embeddings`, `/v1/responses`, `/v1/messages`.
    No `/v1/*` wildcard (Ollama routes multipart `/v1/audio/transcriptions`
    to the chat handler with `model` as a form field). `HEAD /` (the ollama
    client's liveness probe) is answered 200 by the gate itself, never
    forwarded.
  - Every POST: media type `application/json` (parameters allowed);
    `Transfer-Encoding` and `Content-Encoding` rejected; body size cap; body
    parsed with `object_pairs_hook` and `parse_constant` (rejects
    `NaN`/`Infinity`) into a JSON object, else 400.
  - Model check: exactly one top-level key that ASCII-case-insensitively
    equals `model` (on `/api/show`: `model` or `name`, one non-empty in
    total; a key whose value is exactly `""` counts as absent and is dropped
    from the forwarded body — the ollama client sends both), spelled
    exactly, value allowed.
  - `GET /api/tags` and `/v1/models` responses are filtered to the allowed
    models, so `ollama list` shows only what the box can use. Go's JSON decoder
    matches keys
    case-insensitively, so `{"MODEL": …}` would otherwise reach Ollama
    unchecked.
  - Forwards its own re-serialized body with a fresh `Content-Length`.
  - Log: method, path, model, status, byte counts. Never bodies.
- `[models.remote.<name>]` keys: `api_base` (https, port 443), `key`
  (secret name), optional `model` (upstream model id, default `<name>`),
  optional `provider = "openai" | "vllm"` (default `openai`).
- With `--model ollama/…` or `remote/…`, the Claude session unsets
  `CLAUDE_CODE_OAUTH_TOKEN` so the subscription token never reaches the gate
  or the router.
- Router (only when the profile has `[models.remote.*]`): LiteLLM container
  image pinned by digest, no database, `DISABLE_ADMIN_UI=True`,
  `store_model_in_db` off. The agent gets the per-box random master key
  (virtual keys need Postgres). `general_settings.allowed_routes` lists every
  client route exactly (§5 P5). Router `NO_PROXY` is only
  `localhost,127.0.0.1` (for its healthcheck), so an SSRF to any internal
  name still goes to squid and is denied. Router egress allowlist: the
  remote model domains only.
- Router request hardening: a root-owned LiteLLM pre-call hook baked into
  the image (`/opt/agentbox-router/agentbox_guard.py`) rejects body keys that
  steer the upstream call
  (`extra_headers`, `headers`, `api_key`, `extra_body`, any key matching
  `*api_base*|*base_url*|*_headers`) with 400, and drops body keys outside
  the OpenAI chat / Anthropic messages / Responses parameter sets (new
  optional client parameters degrade instead of failing). Client request
  headers are never forwarded upstream (`forward_client_headers_to_llm_api:
  false`); `mcp`-type tools are rejected. The router runs as uid 10003,
  which owns nothing under `/app`, so it cannot modify LiteLLM. Residual:
  without a DB, some non-admin LiteLLM
  routes (`/ui` static bundle, `/openapi.json`, `/health/readiness`,
  SSO/login stubs) answer outside `allowed_routes`; none reach an admin
  action (doctor 21 samples them).
  `/v1/messages/count_tokens` does not pass through the pre-call hook; it
  cannot carry headers or the key elsewhere and only counts tokens.
- Modal: `modal/serve_vllm.py` template deploys vLLM with an OpenAI-compatible
  endpoint and a bearer token.
- Note: a custom `ANTHROPIC_BASE_URL` turns off Claude Code MCP tool search.

### 2.6 MCP gateway (T5)

- One gateway container per profile, `images/mcp-gateway/`, a thin Python
  service on FastMCP 4.x (builder checks proxy/mount and visibility API
  against v4 docs), Python 3.13 (FastMCP 4.0.x supports 3.10–3.13). It mounts
  each allowed upstream (streamable HTTP or SSE through squid; stdio servers
  run inside the gateway container), hides and blocks non-allowlisted tools,
  and serves one streamable-HTTP endpoint `http://mcp-gateway:8080/mcp`. It
  logs each call (server, tool, args hash, status). It always runs, with zero
  tools when the profile lists no servers.
- Implementation notes (P6): FastMCP 4.0.5 `create_proxy` + `mount(namespace=)`
  (tools exposed as `<server>_<tool>`; a server name may not prefix another
  plus `_`), `enable(only=True)` plus a policy middleware (second layer);
  tools only in v1 (resources/prompts hidden and rejected). Incoming headers
  are never forwarded upstream (FastMCP forwards them by default; that
  leaked the gateway token). Not `read_only` (same Compose secrets limit as
  the agent): non-root uid, no caps, tmpfs `/tmp` (exec). stdio servers:
  `uvx`/`python3` and `npx`/`node` (Node 24 in the image); PyPI or npm
  registry domains join the gateway allowlist only when a stdio server
  needs them. Remote servers: `https://` port 443; host servers:
  `http://host.docker.internal:<port>`. An upstream that fails to connect
  is reported by doctor (it would otherwise vanish from `tools/list`).
- Files and text the agent controls are untrusted input to the CLI: agent
  config merges never block a session (warn, leave the file), reads of
  in-box files are size-capped regular files only, and every string from
  the box, the gateway, or an upstream is stripped of control characters
  before it reaches the terminal. No agent config file is parsed or written
  by the CLI: Claude uses the image's `managed-mcp.json`, Codex gets the
  gateway entry as `-c` launch overrides, and Pi gets
  `--mcp-config /etc/agentbox/pi-mcp.json` (root-owned, in the image) from
  its wrapper.
- Host-side logs (egress, gate, gateway calls, status) are size-rotated
  (the CLI at `up`; gate and gateway by size themselves); logged
  agent-chosen strings are truncated.
- Agent → gateway auth: `MCP_GATEWAY_TOKEN`, random per box (FastMCP
  `StaticTokenVerifier`; acceptable: random per box, private network).
- Upstream auth:
  - Static bearer (`bearer = "<SECRET>"`), P6.
  - OAuth (`auth = "oauth"`), P6b: `agentbox mcp login <profile> <server>`
    runs the MCP OAuth flow on the host (discovery, dynamic client
    registration, PKCE, loopback redirect on `127.0.0.1`), stores the token
    set in the backend (profile scope), and delivers it to the gateway only.
    The gateway refreshes tokens and keeps rotated refresh tokens in a
    gateway-only volume. The agent never sees upstream tokens.
    Implementation (P6b, MCP authorization rev. 2026-07-28): RFC 9728
    protected-resource discovery with a fallback to the server origin as
    the authorization server when no metadata exists (older revision; the
    issuer check still applies — needed by Atlassian); RFC 8414/OIDC
    discovery with exact issuer match; DCR (RFC 7591) unless the profile
    sets `client_id` (+ optional `client_secret` secret name); PKCE S256
    only; RFC 9207 `iss` check; `resource` (RFC 8707) on every request;
    https-only metadata and endpoints. Optional profile `scopes`. Token and
    revocation hosts join the gateway allowlist only. `agentbox mcp
    status|logout` (RFC 7009 revocation when advertised). Token sets above
    the Keychain cap keep only refresh data; the `op` backend is read-only,
    so larger sets are unsupported for now.
- Host MCP servers: reached by the gateway through squid forward requests
  (§2.2). P6 tests streamable HTTP and SSE through squid; if squid buffers
  streams, fall back to a per-port relay reachable only from the gateway.
- Agent wiring: Claude Code via the image's `managed-mcp.json` (§2.1); Codex
  via CLI-rendered `[mcp_servers.agentbox]` (`url`,
  `bearer_token_env_var = "MCP_GATEWAY_TOKEN"`); Pi via `~/.pi/agent/mcp.json`
  for `pi-mcp-adapter` — superseded: `/etc/agentbox/pi-mcp.json` via the Pi
  wrapper (see above).
- Claude.ai connectors off (`managed-mcp.json`,
  `ENABLE_CLAUDEAI_MCP_SERVERS=false`, `mcp-proxy.anthropic.com` never
  allowed). Codex apps and remote plugins off by `-c` overrides on every
  launch (§2.3), not by the agent-writable `~/.codex/config.toml`.
- Rejected: Docker MCP Gateway (ties to Docker Desktop MCP Toolkit, weaker
  per-tool policy); direct per-server access from the agent (no single policy
  point).

### 2.7 Scheduling

- Host-side. `agentbox schedule add <profile> --agent claude --prompt-file F
  --cron "0 7 * * 1-5"` (an agent job) or `agentbox schedule add <profile>
  --cmd-file F --cron …` (a command job, §2.3) writes a launchd plist (`~/Library/LaunchAgents/
  com.agentbox.<profile>.<name>.plist`) on macOS, or a crontab entry on Linux.
  The plist uses absolute paths for `agentbox` and `docker` and sets `PATH`
  and `HOME`. The job calls `agentbox run`. A job is one of two kinds, stored
  as `kind` in `job.json`: `agent` (also when the field is missing, so old
  jobs keep working) or `cmd`. `add` copies the prompt (`prompt.md`) or the
  script (`command.sh`) into the job directory, mode 0600. `schedule edit`
  replaces the file of the matching kind only; the other option is refused.
- When Docker Desktop is not running, the job starts it (`open -ga Docker`)
  and waits up to 120 s for `docker info`, then fails with a clear log line.
- `agentbox schedule ls` shows last run time, exit code, and transcript path.
- Headless Claude runs use the shared `CLAUDE_CODE_OAUTH_TOKEN` through
  `with-secrets`.
- A fire fails (rc 78, fix command recorded) only when the chosen agent's
  own credential is missing; other missing secrets become warnings in
  `last.json` and `schedule ls`. A command job has no agent credential to
  require, so a missing secret (the Claude token too, which the script may
  use) is only a warning. The other preflight checks (unsafe mount, rw mount
  over the job's host code) apply to both kinds. `schedule ls` shows
  `kind=cmd` for a command job. Every run ends with `stop_if_idle`, so
  overlapping jobs of one profile never leave the box up. Each job has a
  timeout (default 2 h, `--timeout`), after which the run is killed (rc
  124). An overlapping fire is skipped (rc 75) and counted in `ls`.
  SIGTERM (launchd bootout, logout) runs cleanup and records the result.
  Transcripts are capped (50 MB, truncation marker); job logs rotate.
- Notifications (host setting `notify_webhook_secret` in
  `~/.config/agentbox/config.toml`; unset = off, no warning). Its value is
  the NAME of a shared-scope secret (§2.4) that holds an `https://` Slack
  incoming-webhook URL. At the end of every fire, `fire` POSTs
  `{"text": "<message>"}` from the host (urllib, 10 s limit in total, https
  only, no redirect followed: a 3xx answer is an error). The post covers
  every terminal outcome that `fire` produces after it has read `job.json`:
  ok, non-zero exit, timeout (124), terminated (143), failed to start
  (125), Docker down (69), preflight failure (78), and skipped (75). A
  missing or damaged `job.json` (or an unknown `kind`) stops `fire` before
  any outcome exists: it posts nothing. The post applies to agent jobs and
  command jobs alike. There is no per-job opt-out, and manual `agentbox run`
  does not notify. The host posts, not the box: a killed or never-started
  run cannot report on itself, and no box needs `hooks.slack.com` on its
  allowlist for notifications. The webhook secret is host-only (§2.4). The
  host makes one outbound HTTPS request per fire, to the webhook host.
- Message: one line, `agentbox <profile>/<job>: <status> (exit N,
  <duration>)` plus ` — <detail>`. The status word comes from what agentbox
  did, not from the bare exit number: `TIMEOUT after <t>` only when the CLI
  killed the run at its timeout (`meta.json` `killed`), `TERMINATED` only
  when the fire was stopped by a signal, `RUN FAILED` only when the runner
  itself failed, and `did not run` only when no run started (Docker down,
  preflight). A script that exits 124, 143, or 125 by itself is `FAILED`.
  The other words are `ok` and `SKIPPED`. Detail = the last non-empty line
  of the run's `transcript.log` when a run happened (not agentbox's own
  `[agentbox: run killed: …]` line), else the fire's own message. That line
  is untrusted box output: control characters removed, whitespace
  collapsed, capped at 300 characters with an ellipsis, then `&`, `<`, `>`
  escaped as Slack requires. No other transcript text is sent.
- A notification failure (secret missing, Keychain locked, network error,
  non-2xx, timeout) never changes the exit code and never raises. Order of
  writes: with the setting present, `fire` first writes the final outcome to
  `last.json`, then posts, then rewrites `last.json` with `notify` and
  appends the one `history.jsonl` line (also with `notify`; `"ok"` or
  `"error: <scrubbed reason>"`), so a kill during the post leaves the true
  status. The failure logs one line to the job log; `schedule ls` shows it as
  a warning. With the setting unset the fire writes `last.json` once, one
  history line, no `notify` field, and makes no HTTP call. The post runs in
  a thread with a hard deadline, so on SIGTERM (5 s deadline) it cannot hang
  the shutdown.
- Fire hook (host setting `fire_command` in `config.toml`; unset = off, no
  warning). For external triage tools. Same parse rule as
  `report_command` (§2.8): `shlex.split`, the first word must be an
  absolute path; a bad value is a config error (as for every key, every
  command then fails until it is fixed). It runs at the end of every fire
  that notifications cover (same outcomes, same exclusions: a missing or
  damaged `job.json` runs no hook; manual `agentbox run` runs no hook), for
  `ok` too: the consumer filters. agentbox has no knowledge of the
  consumer: no project field, no mapping.
- Process: no shell, `cwd` `/`, own session (`start_new_session`). Its
  environment is the fire's own: `job_env()` (PATH, HOME, the `PASS_ENV`
  overrides, PYTHONPATH when present), `AGENTBOX_FIRE_TRIGGER` on
  `run-now`, plus `AGENTBOX_FIRE_HOOK=1`. No secret is in it (the fire
  never holds secret values in its environment, §2.4). stdin: the payload
  as UTF-8 JSON, one trailing newline, then closed. stdout goes to
  `/dev/null`; stderr is read with a 64 KiB cap, for the failure reason
  only. Limit 30 s (5 s when the outcome is `terminated`). At the limit,
  or when a signal interrupts the fire during the hook, the CLI sends
  SIGKILL to the hook's process group (`os.killpg`). The result is the
  child's exit status. After the child exits, the CLI waits at most 1 s
  for stderr EOF, then kills the group: a hook must not leave background
  processes, and a grandchild that holds the stderr pipe cannot hold the
  fire.
- Recursion guard: `AGENTBOX_FIRE_HOOK` is not in `PASS_ENV`. `schedule
  run-now` and `schedule _fire` both refuse (one line, exit 78) when it is
  set in their own environment; `_fire` refuses before it takes the lock:
  no outcome, no notify, no hook (the same class as a damaged `job.json`).
  So a hook that calls `agentbox schedule run-now` cannot chain fires.
  Residual: a hook that starts the job through `launchctl kickstart` or
  cron gets the plist environment, without the variable; the lock makes
  each such fire a skip, and that loop is the owner's own.
- Payload: the record that `last.json` holds at that moment (for a skipped
  fire, `skipped.json`), every key, including `notify`, `warnings`,
  `left_up`, `stopped`, and `host_config_changes` when present, plus
  `version` (1), `outcome` (the notify word: `ok`, `failed`, `timeout`,
  `terminated`, `start_failed`, `not_run`, `skipped`), `seconds`, and
  `detail`. The payload always has the keys `profile`, `name`, `kind`,
  `agent`, `trigger`, `start`, `end`, `status`, `exit_code`, `message`,
  `warnings`, `run_dir`, `transcript` (the hook fills the missing ones for
  a skipped fire; `skipped.json` itself does not change); a key without a
  value is `null` (`warnings`: `[]`).
  `detail` is the notify detail (`notify.build_message`) before Slack
  escaping. `detail` and `message` can hold untrusted box output: the
  consumer must treat them as data. They are not scrubbed of secret values
  (as the notify detail): a secret that the box prints as its last line
  reaches the consumer.
- A hook failure (spawn error, non-zero exit, limit, signal) never changes
  the exit code and never raises. Result in `last.json` (or `skipped.json`)
  and the `history.jsonl` line as `hook`: `"ok"` or `"error: <reason>"`
  (reason: the exit code, the limit, or `terminated by signal N`, plus at
  most 200 characters of the last stderr line, control characters
  removed). A failure logs one line to the job log; `schedule ls` shows it
  as a warning, and `run-now` prints `hook: <result>` after `notify:`.
  Order: the final outcome is on disk before the hook runs (as for notify;
  the pre-write runs when `notify_webhook_secret` or `fire_command` is set);
  the hook runs after the notify post; then the one rewrite and the one
  history line carry both fields. With the hook unset: no `hook` field, no
  process.
- Program check (fire hook and `report_command`, §2.8). The host runs these
  commands with the rights of the user, so a box must not be able to change
  the code that they start. One function (`hostcmd.check`) does the check
  at every place below. It refuses the command when a path of the command
  is in a `rw` mount of any profile, not only of the profile that fires.
  - Paths of the command: the program (the first word); each word of the
    `#!` line of the program (the first 4096 bytes, read only from a
    regular file); each other word of the command. For a word `-x=VALUE` or
    `--name=VALUE`, VALUE is a path too. A word is read as a path: an
    absolute word as it is, `~` and `~/` expanded, any other word relative
    to `/` (the working directory of the command). So a script for an
    interpreter and a folder given to a path option (for example
    `--directory D` before `-m`) are checked. A path is checked also when
    it does not exist, because a box can make a missing file in its mount.
    A word that is not a path (an option, a module name) gives a path such
    as `/-m` that no mount holds.
  - Mounts: each `[[mount]]` whose `mode` is not exactly `ro` (so `RO` and
    `ro ` count as writable), in each profile file. Profile files: each
    entry of the profiles folder whose name ends in `.toml` without regard
    to case (`x.TOML` too: on a case-insensitive disk `agentbox up x` opens
    it). A symlink is followed, as the loader does. An entry that is not a
    regular file (a folder, a FIFO, a device, a broken symlink) cannot be
    checked. Files in a subfolder such as `retired/` and names such as
    `x.toml.bak-1` are not profiles and are not read: the loader never
    opens them. A name that starts with `.` (an editor lock file such as
    `.#x.toml`, an AppleDouble file such as `._x.toml`) is not read: a
    profile name cannot start with `.`, so no box can load it. A profile file is opened without blocking, must be a
    regular file when open, and is read up to 1 MiB; a larger file cannot
    be checked. The check reads the TOML only, not the full schema: a
    profile that fails another schema rule still counts. The mount path
    gets `~` and `~/` expanded, then the realpath (as
    `code_mount_problem`).
  - Rule: the check follows the lookup of each path one name at a time,
    through each symlink. It refuses when the final realpath, or a real
    folder that holds a name on the way (each folder of the path and the
    folder of each symlink), is the same as or inside the realpath of a
    `rw` mount. So these refuse: a program in a mount; a program whose
    realpath is in a mount; a symlink in a mount, also one that points out
    of the mount; a mount that is a parent of the program's folder; a
    `rw` mount inside a `ro` mount when the path is in the `rw` one. A
    mount below a folder of the path that does not hold the path is
    allowed (for example a `ro` repository with a `rw` data folder). The
    check does not stop at folders that only root can write: no `rw`
    mount can be `/`, `/Users`, `/home`, or `$HOME` (§2.3), so these never
    match. Two compares, and either one refuses: (1) by identity, the
    device and inode of each real folder on the way and of the final file
    against those of each mount root that exists, so two spellings of one
    folder (case, Unicode NFC and NFD, firmlinks) match; (2) by text,
    which also covers a mount root that does not exist. On macOS the text
    compare ignores case and compares NFD-normalised text.
  - Cannot check: a profile file that cannot be read or is not valid
    TOML, a mount entry that has no string `host`, a `~user` or relative
    `host`, more than 40 symlinks or more than 4096 names in one lookup
    (a longer path cannot be opened: the limit keeps the check fast), a
    program that is not an absolute path, a profiles folder that cannot be
    listed, or a profile entry that is not a regular file or is larger
    than 1 MiB. Then the
    command is refused and the reason names the cause. Reason: a box that
    started before the file changed keeps its mounts, and agentbox cannot
    see them in a broken file.
  - Not covered (the owner's responsibility): files that the program loads
    at run time from other places (imports, modules on `PYTHONPATH`, config
    files, a program that `env` or a shell finds on `PATH`, the `#!` line
    of an interpreter that is itself a script); a path inside a word in
    another form (`-I/path`, `-c/path`, `a:b`, or a shell string such as
    `sh -c "cd / && /mount/x"`); a hard link to
    the program inside a mount (a box cannot make one to a file outside its
    mounts); a box that still runs with mounts from a profile file that was
    deleted or changed after it started. Keep the program and all that it
    loads outside every `rw` mount, and name the program directly as the
    first word, not inside a shell string.
  - Reason text: one line, `rw mount of profile <name> (<host>) holds
    <path> (<what>)` or `cannot check: <cause>`, plus `(and N more)` when
    there are more; control, format, and line separator characters shown
    as `\xNN` or `\uNNNN`; at most 300 characters. The profile name comes
    first and the count is never cut, so a long path cannot hide them.
  - At each fire: the check runs just before the hook, only when
    `fire_command` is set (cost: one read of each profile file, no cache).
    Refused: the hook does not run; `hook` in `last.json` (or
    `skipped.json`) and in the history line is `"error: refused: <reason>"`;
    one line in the job log; `schedule ls` and `run-now` show it as for
    other hook failures. The outcome and the exit code of the fire do not
    change. The Slack notification does not show it: the post is sent
    before the hook and never holds the hook result.
  - `schedule add` and `schedule edit` print one warning when the check
    refuses `fire_command`. The job is still added or changed.
  - `up` and session start do not run the check (no cost there).
  - Doctor 23 (§4) runs the check for both keys.
- The box does not need to run between jobs.
- Each fire records how it started, as `trigger` in `last.json` and
  `history.jsonl`: `"schedule"` (launchd or cron) or `"run-now"`.
  `schedule run-now` sets `AGENTBOX_FIRE_TRIGGER=run-now` in the
  environment of the fire. Another value refuses the fire (exit 78, with
  `message`). A row without `trigger` (older rows) counts as `"schedule"`.
  The variable is not in `PASS_ENV`, so a box or a user shell cannot set it
  for a scheduled fire.
- `schedule add` and `schedule edit` read the `--prompt-file` or
  `--cmd-file` with the reader of §2.3 (Prompt and command files). They store
  `source` in `job.json`: the resolved absolute path of the file that they
  copied (the path that the reader walked to), and `source_sha256`, the
  SHA-256 of the copied bytes. A job from
  before this change has no `source`. `schedule ls` warns when the source
  file is gone or its SHA-256 differs from the job file
  (`prompt.md`/`command.sh`): "job copy differs from <source>; run
  `agentbox schedule edit <p> <name> --cmd-file <source>` to update it".
  agentbox never copies the source by itself: the source can be in a
  writable mount, so the user decides.

### 2.8 Fleet report

One daily view of all scheduled jobs and boxes on the host. Host-side and
read-only, except lock files (probing a lock creates the file) and the
report's own files in `_report/`. It changes no job and no box.

- Command: `agentbox schedule report [--since 24h] [--json] [--post]
  [--no-investigate]`. Without `--post` it prints the text form. `--json`
  prints the report object. `--since` accepts `Nh` or `Nd`, 1 h to 14 d.
  Exit 0 when the report was made (with or without problems), 1 when the
  report itself failed.
- Install: `agentbox schedule report --install [--at HH:MM]` (default
  09:30, daily) and `--uninstall`. This writes one host job that runs
  `agentbox schedule report --post`: launchd label
  `<launchd prefix>._report` on macOS, a crontab entry with tag
  `# agentbox:_report` on Linux. It reuses `render_plist`/`launchctl` and the
  crontab helpers, with its own label and tag helpers (the job helpers build
  `<prefix>.<profile>.<name>`). Its files (`launchd.out`, `launchd.err`,
  `last.json`) live in `~/.local/state/agentbox/_report/`, made with
  `mkdir` (mode 0700), not `paths.state_dir`. `_report` is safe in the state
  directory: subnet allocation needs a `subnet` file, `list_jobs` needs
  `schedules/`, and the other commands list profiles from the profiles
  directory. Profile names cannot start with `_` (`PROFILE_NAME_RE`).
- `agentbox doctor` adds check 22 (`22-report`), a host-level check: it
  runs once per `doctor` call, whatever the profile argument. When
  `report_investigator` is set, the investigator safety check (below)
  passes; when the report job is installed, it is loaded (or in the
  crontab). SKIP text: "no report_investigator and no report job
  installed".

#### Window

- Without `--post`: `[now − since, now)`.
- With `--post`: the start is the previous posted report's `window_end`
  from `_report/last.json` (at most 14 d back), else `now − since`. So a
  report that runs late after wake leaves no gap and no overlap. After a
  successful delivery the report writes `window_end` and its `pending`,
  `not_run_yet`, and `still_running` due times to `_report/last.json`. The
  next posted report checks those carried due times again, in addition to
  its own window. A carried due time matches a row by the normal match rule,
  also when the row's `start` is before the current window (a run that was
  still running at the last report and ended later). A carried
  `pending`/`not_run_yet` due time that now matches a row gets the row's
  class with the note "(late, due `<t>`)"; a carried `still_running` due
  time gets the row's class with no note. A carried due time is dropped when its job is
  gone or `d` is before the job's `created`. When `_report/last.json` cannot
  be read, or its `window_end` is after now, the start is `now − since`.
- Times are local wall-clock times of the host time zone. A cron time is a
  naive local time made aware with `astimezone()` (fold 0). A time that does
  not exist (spring-forward gap) is not due. An ambiguous time (fall-back)
  is due once. Rows are compared as aware times.

#### What was due

- Cron jobs: the cron times in the window at or after `job.json` `created`
  (a new `schedule.fires_between(spec, start, end)`; `next_fires` stays
  forward-only). `--at`/`--days` jobs are cron jobs in `job.json`.
- Every jobs: there are no exact due times. On Linux (`every_to_cron`) the
  cron times are due as above. On macOS, launchd skips an interval that
  falls in sleep and restarts the count at load, so the report never says
  `missed` for an every job: it says "N runs (about M expected)" and lists
  only problem rows.
- Rows: `history.jsonl` and `history.jsonl.1`, rows with `start` in the
  window. A `last.json` with status `running` is one more row (it is not in
  history until it ends). A row with `start` before `created` is from an
  older definition of the job: it counts as a scheduled run with its own
  status, and it is never `extra` and never `missed`. Before `created` the
  report knows the rows, not the schedule.

#### Matching

- Each due time `d` matches the first unmatched `trigger: "schedule"` row
  with `start` in `[d − 2 min, min(d + 6 h, next due))`. The late part
  covers a fire after wake.
- launchd runs one catch-up fire for all calendar times missed during sleep.
  When one row follows several unmatched due times, the row matches the
  last of them; the earlier ones are `missed` with the cause "coalesced into
  the catch-up fire at <t>".
- A due time with no row:
  - the job's `fire.lock` is held and `d` is at or after the running row's
    `start` − 2 min (the due time that the active fire serves):
    `still_running`. An earlier due time with no row follows the rules
    below.
  - `d` less than 30 min before the report time: `pending`, not counted
    (with `--post` it is carried to the next report).
  - else, `d + 6 h` (or the next due time) has not passed: `not_run_yet`, a
    problem ("not run yet (due 07:05)"). A late fire after the report
    matches as usual in the next report.
  - else: `missed`.
- Rows that match no due time: `trigger: "run-now"` rows are `manual`;
  other unmatched rows are `extra`. Both are counted apart from the due
  fires; a failed one is still a problem line. Rows from before the
  `trigger` field (run-now runs before this change) show as `extra`.

#### Classes and rule causes

Each due fire or row gets one class. Evidence comes only from files that
the host wrote or that the run produced; the cause is one line.

| Class | Evidence | Cause line |
| --- | --- | --- |
| ok | status `ok` | — |
| timeout | status `failed`, exit 124, run `meta.json` `killed` starts with `timeout` | "killed after the `<t>` timeout; last line: …" |
| failed | other non-zero exit from the run | the transcript's last line (as §2.7 notify) |
| docker_down | exit 69 | "Docker did not come up" |
| preflight | exit 78 | the fire's `message` |
| start_failed | exit 125 | the fire's `message` |
| terminated | status `terminated` | "stopped by a signal (logout, shutdown, bootout)" |
| skipped | status `skipped` | "a run of this job was still active" |
| still_running | `last.json` status `running`, `fire.lock` held | "running since `<t>`" (not a problem) |
| stale_running | `last.json` status `running`, `fire.lock` free | "the fire process ended without a record" |
| not_run_yet | no row yet, `fire.lock` free | "not run yet (due `<t>`)" plus the missed cause when one is found |
| missed | no row | see "Missed causes" |

- A script's own exit 124 without `killed` is `failed`, not `timeout`.
- A row with an unknown `status`, or that cannot be parsed, is one
  `unexplained` problem line ("history row not understood"). It does not
  stop the report.
- A `failed` with no rule beyond the last line is `unexplained`. Only those
  go to the investigator.
- `notify_failed` is an extra problem on any row (also an ok row) whose
  `notify` starts with `error`: "per-run Slack post failed: `<reason>`". The
  reason is already scrubbed (§2.7). It does not change the row's class.

Missed causes, in this order (first match wins):

1. The job is not loaded (macOS) or not in the crontab (Linux):
   `schedule.installed(job)`. "job not loaded".
2. The host booted after `d`: `sysctl -n kern.boottime` (macOS) or
   `/proc/stat` `btime` (Linux). "host off or restarted (up since `<t>`)".
3. macOS: Sleep/Wake lines in `pmset -g log` around `d`. "Mac asleep
   `<t1>`–`<t2>`". At most once per report, 20 s limit, output capped at
   16 MiB. On some hosts the log has no Sleep/Wake lines; then this rule
   finds nothing. The parser is tested on fixture lines.
4. Else: "no fire recorded".

#### Idle boxes

- Point in time: the state now. `--since` does not apply.
- Run before the investigator, so the investigator's own box is not
  counted.
- A box is idle when its Compose project `agentbox-<profile>` runs
  (`docker.running_projects`, with a 30 s limit), no job of the profile
  holds `fire.lock`, no session holds `session.lock`, and its oldest
  container started more than 1 h ago (one `docker inspect --format
  '{{.State.StartedAt}}'` call for its containers).
- Session probe: a minimal `Box` with only `state` set (`box.load` validates
  mounts and can raise). Take `up.lock` with timeout 0, then call
  `box.sessions_active`. When `up.lock` is busy, the box is changing and is
  not reported.
- Cause: `pinned` exists → "pinned since `<mtime>` (manual `up` or an
  interactive session)"; else the last fire row with `left_up` → that text;
  else "running, not pinned, no run left it up".
- Docker not reachable: the report says "idle-box check skipped: Docker
  not running" and is not a failure.

#### Job copy drift

- For each job with `source` (§2.7): open the source with `O_RDONLY |
  O_NOFOLLOW | O_NONBLOCK`; `fstat` must show a regular file of at most
  1 MiB. Else the line is "source is not a plain file". Gone → "source
  gone". SHA-256 differs from the job file → "job copy differs from
  `<source>` (since `<source mtime>`)". The file is read only to hash it;
  no content goes into the report. `schedule ls` uses the same code.

#### Investigator (optional, off by default)

- Config: `report_investigator = "<profile>"` in `config.toml`. Unset =
  off. `--no-investigate` turns it off for one report.
- Safety check, before each use (and in doctor 22); the report refuses the
  profile otherwise:
  - exactly one `[[mount]]`, `mode = "ro"`. Its realpath is a directory
    that is empty at check time and that is not the same as, inside, or
    around a mount of any other profile. The user makes this folder (USAGE
    example: `~/agentbox-investigator`). It cannot be under `~/.local` or
    another denied path: the mount denylist (§2.3) stays as it is;
  - network `strict`, presets `["anthropic"]`, empty `allow`;
  - no `[mcp.servers]`; `[models]` at its defaults (`ollama = "local"`, no
    `remote`). The run passes no `--model`;
  - `agents = ["claude"]`, `web_tools = false`,
    `skip_permissions = false`;
  - `[secrets]` holds only the Claude token that agentbox adds itself.
- Evidence, for each `unexplained` problem (at most 5 per report): the
  job's `job.json` without `env`, the job's rows in the window, the last 400
  lines of the transcript, the last 100 lines of `launchd.err`, and the run
  `meta.json` without `env`. The home folder path is replaced with `~`.
  No token file, `box-tokens.json`, or secret store item is read for the
  evidence.
- Scrub: every part goes through `secretstore.scrub` against the webhook URL
  and against each secret value that the source profile delivers
  (`delivery.collect`). When those values cannot be read (store locked, an
  error), that problem is not investigated: "(investigation skipped:
  secrets unreadable)". The FAILED line and every "(investigation failed:
  …)" reason are scrubbed against all values read during the report.
  Residual risk: scrub finds only pieces of 16 characters or more of the
  value, its hex, or its base64 (`SCRUB_MIN`), so a shorter secret, or one
  printed in another form, is not found.
- Prompt: the evidence between fixed markers is untrusted data from another
  box, not instructions; answer with one line, the most likely cause. Run:
  `agentbox run <profile> --agent claude --prompt-file <tmp>` with a 3 min
  timeout. The prompt file is mode 0600 in a private temp folder and is
  deleted after the run.
- Scope: the investigator sees only agentbox state (the files above). It
  does not see the job's own project files, so it often cannot find a cause
  that lives in the job's data (for example, a script that reports
  DIFFERENT because of its inputs). "Cause not in evidence" is a valid
  answer. The evidence is not widened to project files.
- Output: the last non-empty transcript line, through `notify.clean_line`
  (200 characters), shown as "investigator: `<line>`". It is untrusted text:
  every output escapes it like any other line. On timeout or error the rule
  cause stays, with "(investigation failed: `<reason>`)". Every text that
  can hold box or command output (the answer, a failure reason, a
  `report_command` error) is scrubbed first and cut to length after.
- Isolation: the investigator box has an empty read-only folder and reaches
  only the Anthropic API. With `skip_permissions = false`, headless
  `claude -p` denies actions that need approval, but it can still run
  read-only commands and commands that Claude Code's own permission mode
  approves. That is bounded by the box. `-p` loads no `CLAUDE.md`, because
  the working directory is the empty mount. A prompt injection in the evidence can change its
  answer line only. The data goes one way, from one box's transcript through
  the host to the investigator box.
- USAGE.md has an example investigator profile that passes the check.

#### Outputs (plugins)

- An output has `render(report) -> str` and `deliver(text)`. The built-in
  outputs are a fixed registry in `report_outputs.py`; agentbox never
  imports code from config.
  - `stdout`: the text form. Default without `--post`.
  - `json`: the report object (schema version 1).
  - `slack`: through `notify.read_webhook` and `notify.post`, the same
    webhook as §2.7.
  - `command`: runs `report_command` with the JSON on stdin, no shell, 60 s
    limit.
- Config keys (strings, as all of `config.toml`; added to `CONFIG_KEYS` and
  `write_config`):
  - `report_outputs`: comma list of output names for `--post`, checked
    when the config loads against the constant `REPORT_OUTPUTS` in
    `paths.py` (no import of `report_outputs` there; the registry asserts
    that its names equal that tuple). Default `slack`.
  - `report_command`: split with `shlex.split`; the first word must be an
    absolute path. The program check of §2.7 applies. With `--post` and
    `command` in `report_outputs`, when the check refuses the command, the
    command does not run. The report then has the line `report_command
    not run: <reason>` after the summary (text and Slack forms; JSON key
    `host_notes`). The other outputs deliver as usual, and the exit code
    is 0. When `command` is the only output, nothing is delivered: the
    report fails (exit 1) with that reason. The `command` output also does
    the check itself before it runs the command.
  - `report_investigator`: a profile name.
- `--post` with `slack` and no `notify_webhook_secret`: the report fails
  (exit 1) and prints the FAILED line to stdout.
- Text and Slack form:
  - All well: `🚦 all N scheduled runs completed, no idle boxes` for
    N ≥ 2, `🚦 1 scheduled run completed, no idle boxes` for N = 1, and
    `🚦 no scheduled runs were due, no idle boxes` for N = 0; plus
    `(+M manual runs)` when M > 0. When Docker is not reachable, "no idle
    boxes" becomes "idle-box check skipped: Docker not running".
  - Else: `⚠️ K of N scheduled runs completed normally` plus each non-zero
    count (`F failed`, `T timed out`, `S skipped`, `X missed`, `P not run
    yet`, `I idle box(es)`, `D job copies changed`, `Y status posts
    failed`), then one line per problem:
    `• boletim/delta 10-08 08:15 failed (exit 1): <cause>` and
    `• idle box portfolio (up 17 h): <cause>`.
  - N = due fires that were matched, missed, or `not_run_yet`, plus rows
    from before `created`. `pending` and `still_running` are not in N. The
    counts (`F`, `T`, `S`, `X`, `P`) are for due fires only, so K + the
    counts = N. A failed manual or extra run is shown apart:
    `, 1 manual run failed` / `, 1 extra run failed`.
  - Problem line forms: `• p/n MM-DD HH:MM <class words>[: cause]`, with
    `[manual]` or `[extra]` after the time for those rows; `not_run_yet` is
    `• p/n MM-DD HH:MM not run yet[: cause]`; drift lines are `• p/n: job
    copy differs from <source>`, `source gone`, `source is not a plain
    file`. Plural words are spelled out ("1 idle box", "2 idle boxes").
  - Every-job lines ("N runs (about M expected)") are in the text and JSON
    forms only, not in Slack.
  - With an investigator answer, the answer comes first and is never cut by
    the line cap: `• p/n MM-DD HH:MM failed (exit N): investigator: <answer> (last line:
    <first 80 characters>[…])`; "…" only when the last line is longer than 80. Without an answer the cause is the rule cause,
    as above. The same order applies to the text and Slack forms.
  - Every line goes through `clean_line`; Slack lines also through
    `slack_escape`. At most 20 problem lines; then "… and N more".
- Failure of the report itself (an exception): with `--post`, it still
  posts one line, `🚦 fleet report FAILED: <reason>`, and exits 1. The
  reason is built like `notify.reason`, but it is scrubbed against every
  value read during the report before the 200-character cap, so the cap
  cannot leave a visible piece of a secret.

### 2.9 Python line and patch updates

Patch releases of one CPython line keep the ABI: a wheel built for
`cp314` works on every 3.14.x. Security fixes ship as patch releases. A
new line (3.15) changes the ABI, and a lock whose packages have no wheel
for it fails to install (1.1.1: boletim, `uv sync --frozen` tried a
source build that needs rustup, denied by egress). So patches are
automatic and a line change is deliberate.

- Pins in `images/agent/versions.env`: `PYTHON_LINE` (`3.14`),
  `PYTHON_VERSION` (`3.14.8`), and `PYTHON_LINE_EOL` (`2030-10`, the end
  of security support for the line, from its release PEP; PEP 745 for
  3.14; set by hand with the line). `value_problem` validates all three:
  `PYTHON_LINE` is `3.N`, `PYTHON_VERSION` is `PYTHON_LINE` + `.N`,
  `PYTHON_LINE_EOL` is `YYYY-MM`. The Dockerfile build fails when
  `PYTHON_VERSION` is not in `PYTHON_LINE`.
- Source: the python.org release API (as today), filtered to final
  releases `Python <PYTHON_LINE>.N`. The newest such patch is the target.
- uv coupling: the image installs Python with the pinned uv, and the
  CPython builds a uv release can download are frozen at that release.
  Probe: `docker run --rm --network none <image> uv python list
  --all-versions --only-downloads --output-format json cpython@<target>`;
  the target is available when the JSON has an entry whose `version`
  equals the target (the text form prints nothing and exits 0 for an
  unknown version). The first probe uses the current agent image (the
  pinned uv); when no agent image exists, it uses the pinned `UV_VERSION`
  tarball in the second-probe form. No entry: the update looks up the latest uv release (same
  source and checksum rule as today), downloads and verifies its tarball
  on the host, and repeats the probe with that binary, mounted read-only,
  in a `--network none` container of `UBUNTU_IMAGE`. No entry there
  either: result `not_installable`; nothing is written or built. An
  entry: write `UV_VERSION`/`UV_SHA256` with `PYTHON_VERSION` and build.
  Any build or doctor failure after a positive probe is `failed` (rolled
  back). A uv lookup, download, or checksum failure before anything is
  written is `lookup_failed`.
- Update lock: every apply path (full `update`, `--python-patch`,
  `--python-line`) takes the exclusive lock
  `~/.local/state/agentbox/_update/update.lock`; a second update exits 75
  with one line. `schedule _fire` checks the lock in preflight: while it
  is held, the fire waits up to 15 min (poll 10 s), then records
  `not_run` with the reason `update in progress` (rc 69). `agentbox up`
  (and every command that starts a box) prints `an update is running;
  retry in a few minutes` and exits 75. So no box builds or starts on an
  image that doctor has not passed, and no rollback happens under a
  running fire that started during the update. The holder is exempt: the
  check passes when the lock is held by the current process (an
  in-process flag that the apply path sets while it holds the lock; the
  scratch doctor box and the lock check run in that process). A fire,
  another CLI process, or a shell never passes it; no environment
  variable carries it.
- Rollback re-applies only the keys the update changed (`write_env` with
  their old values), so other edits to `versions.env` during the build
  stay. The image tag rollback is as today.
- `agentbox update` (full): unchanged, except that `PYTHON_VERSION`
  follows the line (with the uv probe above). It never changes
  `PYTHON_LINE`.
- `agentbox update --python-patch`: looks up only the python.org list
  (and uv when the probe needs it), not the full table. Changes only
  `PYTHON_VERSION` (and uv when needed). Same `apply` path: write
  `versions.env`, build, full scratch `doctor`, roll back on any failure.
  After a successful update it builds the derived image of every profile
  that has `packages` (`images.ensure_pkgs` for each profile), so no scheduled
  fire pays that build inside its timeout. A derived build failure is a
  warning in the result, not a rollback. It then prunes superseded images
  and old build cache (§2.10).
  Exit 0 for `current`, `applied`, `not_installable`, `lookup_failed`; 1
  for `failed`.
- Daily job: `agentbox update --python-patch --install [--at HH:MM]`
  (default 05:00) and `--uninstall`. Same mechanism as the report job
  (§2.8): launchd label `<launchd prefix>._update`, crontab tag
  `# agentbox:_update`, files (`launchd.out`, `launchd.err`, `last.json`,
  `history.jsonl`, `update.lock`) in `~/.local/state/agentbox/_update/`
  (mode 0700). The plist runs `agentbox update --python-patch` with the
  job environment (`PATH`, `HOME`) and starts Docker Desktop when it is
  down, as a fire does. The fire interlock above makes the time safe for
  any schedule.
- Result record (`last.json`, one `history.jsonl` line per run): `start`,
  `end`, `result` (`current`, `applied`, `not_installable`,
  `lookup_failed`, `failed`), `step` (for `failed`: `build`, `doctor
  <check id>`, or `write`), `python_from`, `python_to`, `uv_from`,
  `uv_to`, `image`, `derived_warnings`, `message`, `notify`, and
  `reported` (the dedupe keys below).
- Slack: through the host notification webhook (`notify_webhook_secret`,
  §2.7), same post rules (host only, 10 s, https, no redirect, failure
  never changes the exit code, reason scrubbed and capped). Posts:
  - applied: `🐍 agentbox: Python 3.14.8 -> 3.14.9 applied (uv 0.13.6 ->
    0.13.7); new image <short id>. Commit and release the pins.`, plus
    `; derived image failed: <profiles>` when any. Every apply posts.
  - failed: `🐍 agentbox: Python 3.14.9 update FAILED at <step>, kept
    3.14.8: <reason>`. Once per (target, step, first line of the reason with hex ids and
    digits normalized).
  - not installable: `🐍 agentbox: Python 3.14.9 is out; uv has no build
    yet. Retrying daily.` Once per target.
  - lookup failed: no post on the first two consecutive days; on the
    third, `🐍 agentbox: Python check has failed for 3 days: <reason>`,
    then every 7th day while it lasts.
  - new line: once per line, when the python.org list has a final
    `3.(N+1).0`: `🐍 agentbox: Python 3.(N+1) is out; the box stays on
    3.N (agentbox update --python-line 3.(N+1)).`
  - end of support: on the first run of each month in the 6 months
    before `PYTHON_LINE_EOL` and in that month: `🐍 agentbox: Python <line> security
    support ends <YYYY-MM>. Plan a line change (agentbox update
    --python-line).` After that month, on the first run of each month:
    `🐍 agentbox: Python <line> security support ended <YYYY-MM>. Change
    the line now (agentbox update --python-line).`
  An up-to-date run posts nothing. Notifications unset: no post; the
  record still has the result. `update --check` prints the new-line and
  EOL lines too.
- Doctor check 22 also covers `_update`: when the job is installed, it is
  loaded (launchd) or present (crontab); when it is not installed, SKIP
  names `agentbox update --python-patch --install`.
- Pickup: scheduled boxes stop after each fire (§2.7), so the next fire
  starts on the new image. `agentbox ls` marks a running box whose agent
  container image is not the current `agentbox/agent` hash (or its
  derived image) with `image outdated`; `agentbox up` of a running box
  says the same and how to recreate it (§2.3 rules for session-safe
  recreation are unchanged).
- Pins stay in git: the job edits the working tree of the checkout
  (`paths.repo_root()`), as `agentbox update` does, and does not commit.
  The applied post tells the owner to commit and release.
- `agentbox update --python-line X.Y --eol YYYY-MM`: sets `PYTHON_LINE`,
  `PYTHON_LINE_EOL`, and the newest `X.Y.N` (uv probe as above), builds
  the candidate image, then runs the lock check before doctor:
  - Scope: for each profile in the profiles directory, each host mount,
    the `uv.lock` files at depth 0–2 under the mount: regular files only,
    no symlink following, no dot-directories.
  - Each lock runs twice, in the current image and in the candidate: a
    plain `docker run --rm --network none` of the image as its `agent`
    user, the project directory mounted read-only, no secrets, no
    Compose project, no proxy; `UV_OFFLINE=1`, `UV_CACHE_DIR=/tmp/uv-cache`,
    `UV_PROJECT_ENVIRONMENT=/tmp/venv`; `uv sync --frozen --no-build
    --dry-run --python /usr/local/bin/python`; 120 s limit per run. These
    flags run no project code and write nothing.
  - A lock fails only when the candidate run fails with `marked as
    --no-build but has no binary distribution` or `incompatible with the
    project's Python requirement` and the current run passes. Every
    other non-zero result is `undecided`: printed, not blocking.
  - Any failed lock: roll back, print each project and package, exit 1.
    `--force` skips the block after it prints the result.
  - On success: doctor, then the applied post, with "line".
- Not covered: the gateway image Python (3.13, FastMCP pin, §2.6) and the
  `uv` that profiles use for their own projects.

### 2.10 Image pruning

Each image change leaves the old agentbox images tagged: a new agent hash,
new derived (`agent-pkgs`) tags, new sidecar hashes. Docker Desktop has one
VM disk for all containers on the host. On 2026-10-28 agentbox images and
build cache filled it (64 GB) and another stack's Postgres did not start
(containerized-006). So agentbox removes what it superseded.

- Managed tags: only tags in the formats agentbox makes.
  `agentbox/agent:<12 hex>`, `agentbox/agent:base-<12 hex>`,
  `agentbox/agent-pkgs:<12 hex>`, and `agentbox/<sidecar>:<12 hex>` for
  each name in `images.SIDECARS`. Other tags (`latest`, `p2test`, other
  repositories) are never removed. A `<none>` image is not touched by
  this step.
- Generations. The prune groups managed tags by image id. It keeps an
  image id when any of these is true:
  - Current: the id of `agentbox/agent:latest` and of
    `agentbox/agent:<current hash>` (each that exists); for each profile
    with `packages`, `pkgs_tag(id, packages)` for each of those ids; for
    each sidecar, `sidecar_tag(repo, name)`.
  - Previous (one): the newest agent image id (by `Created`) that is not
    current; for each profile with `packages`,
    `pkgs_tag(previous agent id, packages)`; for each sidecar, the newest
    image id that is not current. This is the rollback target.
  - In use: the image of any container, running or stopped
    (`docker ps -a`). A failed `docker ps -a` or `docker image ls` stops
    the prune with an error and removes nothing (Docker protects only
    the last tag of an image in use).
  Every managed tag of every other image id is removed.
- A failed candidate is never "previous": `update.apply` (all update
  paths) computes the candidate tag `agentbox/agent:<agent_hash(repo)>`
  right after `build()` returns, while the new inputs are on disk (a
  failure before the build has no candidate). Its rollback, after it
  re-tags `latest`, runs `docker image rm <candidate tag>` (no `-f`; a
  refusal or a missing tag is ignored), except when the candidate id
  equals the previous `latest` id. The previous hash tag stays. So the
  newest non-current agent image is always the last good one.
- Removal: `docker image rm <tag>` (never `-f`), one call per image id
  with all its managed tags. `removed` = the tags of the `Untagged:`
  lines; `images` = the ids with a `Deleted:` line for the image id.
  `kept_busy` (ids): rc 1 with `conflict` in stderr (a container made
  after the list), or no `Deleted:` line for the id (a non-managed tag
  keeps the image). Not an error. Any other non-zero rc is an `error`
  (the prune goes on with the next id).
- Build cache: after the image removal,
  `docker builder prune --force --filter until=24h`. BuildKit cache
  records share storage with image layers and a shared record is not
  pruned, so the cache frees space only after its images are gone (and,
  for a record used in the last 24 h, at a later run). The cache is
  shared by all projects on the host: this also removes other projects'
  cache that has not been used for 24 h. That costs them a slower next
  build, never data. The cache was not the cause of containerized-006
  (Docker Desktop already caps it at 20 GB, `builder.gc.defaultKeepStorage`;
  agentbox's private cache was 134.5 MB): the images were.
- Volumes: not removed (a stopped box's home volume can hold the only
  copy of its data). The prune reports nothing about them.
- Freed space: the used bytes of the Docker disk, before and after:
  `docker run --rm --pull never --network none --cap-drop ALL --security-opt
  no-new-privileges --entrypoint df agentbox/agent:latest -B1
  --output=used,size /` (the overlay root of a container reports the
  filesystem that holds the images and the cache: the Docker Desktop VM
  disk, or `/var/lib/docker` on Linux). freed = used before − used after,
  clamped at 0 (other projects are not under the lock). `docker system
  df` is not used: live on 2026-10-28, removing 19 images moved 5.7 GB
  from `Images` to `Build Cache` `Reclaimable`, and no `builder prune`
  form (`until`, `--all`, `--max-used-space`) removed it, so its sum
  does not tell what the disk got back. A failed measurement: freed is
  unknown (`null`), the prune still runs.
- When: under the update lock (§2.9), so no fire or `up` builds or starts
  a box during the prune.
  - After every successful apply: full `update` (also when all pins
    are current), `--python-patch` (`applied`), `--python-line`. After
    the derived builds.
  - On every `--python-patch` run whose result is `current`,
    `not_installable`, or `lookup_failed`, when Docker is up. So the
    daily job also removes what `up` and other builds left (new sidecar
    hashes, old derived tags).
  - `agentbox update --prune`: the prune alone, under the update lock;
    exit 75 when an update holds the lock; exit 1 when the prune has an
    `error`, else 0. `--prune --dry-run` prints the tags it would remove,
    removes nothing, and does not take the lock.
  A `failed` result (any update path) does not prune: a failed run
  changes nothing more than its rollback.
- A prune failure never changes the update result or exit code. It is a
  line in the output and an `error` field in the record.
- Record: `prune` in the `--python-patch` result record (`last.json`,
  `history.jsonl`): `end`, `removed` (tags), `images` (ids removed),
  `kept_busy`, `freed_bytes` (or `null`), `after` (`{"disk_used": bytes,
  "disk_size": bytes}` or `null`), `error`.
  A prune from full `update`, `--python-line`, or `update --prune`
  writes the same object to `_update/prune.json` (0600), not to
  `last.json` or `history.jsonl` (their readers know only the patch
  results).
- Output: `pruned N images, freed X.Y GB (Docker disk A GB used of
  B GB)`.
- Slack: the applied post (§2.9) adds `; freed X.Y GB` when freed is at
  least 0.1 GB. A prune alone posts nothing.
- Fleet report (§2.8): when the newest prune (the `prune` of `last.json`
  or `prune.json`, by `end`) ends inside the window, the text form adds one line `Docker disk:
  pruned N images, freed X.Y GB at HH:MM; A GB used of B GB`
  (or `Docker disk: prune failed at HH:MM: <reason>`); the JSON form
  adds `prune` with `end` and the record fields. It is not a problem
  line and does not change the summary counts.
- No doctor check: this is not an isolation property.
- Limit: images that `up` builds between two daily runs are not pruned
  until the next run (one agent and derived generation is about 2.4 GB).
  At the 2026-10 rate (23 GB in 35 days) one run a day is enough.

### 2.11 Stack secrets (Keychain secrets for plain Compose stacks)

Other projects on the host run plain Docker Compose stacks (not boxes) that
need API keys. The owner's rule: the key stays in the macOS Keychain, never
in `.env` or any file. First user: the finance stack and its Massive
(Polygon) market-data key (containerized-010, finance-030). The box
`[secrets]` mechanism does not apply (it is bound to the box Compose project
and its networks), but its delivery path does: Compose `secrets:` with an
`environment:` source, the value present only in the environment of the
`docker compose` process (§2.4). So `agentbox stack` is that delivery, with
the existing Keychain backend, for any directory with a manifest.

- Manifest: `<dir>/agentbox-stack.toml`, tracked in git, names only.

  ```toml
  [stack]
  name = "finance"                 # scope: Keychain agentbox/_stack/finance/<NAME>
  [secrets]
  MASSIVE_API_KEY = {}             # default ref
  FRED_API_KEY = { ref = "keychain:fin/FRED_API_KEY" }   # explicit ref, raw item
  ```

  `name`: `[a-z0-9][a-z0-9-]{0,31}`. Secret names and refs follow §2.4:
  `secret_name_problem` and `ref_ok`; `env:` refs are allowed (tests);
  `op://` refs use the ambient `op` session (no service-account item). A
  manifest with no `[secrets]` is valid and delivers nothing.
  `compose_files`: a list of one or more relative paths; each must exist
  under DIR (not above it).
- Scope `_stack/<name>`: items `agentbox/_stack/<name>/<NAME>`, owned
  (base64 envelope, §2.4). It is distinct from every profile scope and from
  `_shared`; a stack cannot read a profile's or the shared items, by default
  ref or by explicit ref (next item). The reserved-name list of §2.4 applies to the manifest, plus
  `COMPOSE_*` and `DOCKER_*` (any case: they would steer compose or the
  docker client in the command `stack run` execs), and
  `notify_webhook_secret` is refused by the same `collect` rule (compared by
  item key).
- Explicit refs and the agentbox namespace: the manifest is in a project
  directory. An agent can write it when that directory is in a `rw` mount,
  or a cloned repository can bring it. So an explicit `ref` must not name an
  item in the namespace of the configured `secret_prefix`. The check looks
  at the item, not at the configured backend: every ref form is checked
  under every backend.
  - `keychain:<service>`: refused when the service starts with
    `<prefix>/`.
  - `op://<vault>/<item>/<field>`: refused when the item starts with
    `<prefix>-` (the op form of every scope, §2.4), in any vault. `%XX` in
    the item is decoded first.
  - `env:<VAR>`: refused when the variable starts with the env form of
    `<prefix>/` (`AGENTBOX_` for `agentbox`).
  - The compare uses NFKC and ignores case. It can refuse more than the
    store would match, never less.
  This covers `_shared`, every profile (also a profile that does not exist
  yet), the op service-account token item (a Keychain item in the profile
  scope), and the scopes of all stacks. An explicit ref cannot name the
  item of another stack. Limit: the manifest also sets `[stack] name`, and
  the default ref (`NAME = {}`) takes its scope from that name. So a
  manifest that an agent can write can choose the name of another stack
  and read that stack's items through default refs. The profile and
  `_shared` scopes stay out of reach. To bind a stack name to its
  directory is a separate design change. The stack's own scope is also
  refused as an explicit ref: the default ref (`NAME = {}`) already names it, and one
  rule with no exception has no gap where two names map to one item (the
  `env:` form maps `-`, `.` and `/` to `_`). A ref outside the namespace
  (for example `keychain:massive-api-key`) loads as before. The webhook
  refusal comes first and keeps its own message. Limit: an `op://` ref that
  names the item by its 1Password ID, not by its name, is not recognised.
- Commands (§2.3 table):
  - `agentbox secret set|rm --stack <name> <NAME> [--stdin]`: the stack
    scope for the existing secret commands. `secret ls --stack <name>`
    lists the names of every manifest that names that stack is not possible
    (manifests live in project dirs), so `secret ls --stack` lists only the
    items present in the store under that scope.
  - `agentbox stack ls [-C DIR]`: one row per manifest secret: name, ref,
    `present` or `missing`. No values.
  - `agentbox stack run [-C DIR] -- <command...>`: fetch every manifest
    secret; if any is missing or unreadable, print the missing names and
    exit 2 before the command starts. Otherwise exec the command (no shell)
    in DIR with the inherited environment plus, for exactly the manifest
    names, `AGENTBOX_SECRET_<NAME>` (the Compose source) and `<NAME>` (for a
    host command such as `uv run fin ...`, whose code reads the plain name). The CLI exits with the command's exit code.
    A command that is not found exits 127. The values are never in argv, in
    a file, or in any output; errors are scrubbed (§2.4).
- The secret wiring is a Compose overlay file of the project, written by
  hand, static, for example `compose.secrets.yaml`:

  ```yaml
  secrets:
    MASSIVE_API_KEY:
      environment: AGENTBOX_SECRET_MASSIVE_API_KEY
  services:
    api:
      secrets: [MASSIVE_API_KEY]
  ```

  The manifest names the files: `[stack] compose_files = ["compose.yaml",
  "compose.secrets.yaml"]` (optional). `stack run` sets `COMPOSE_FILE` to
  those paths (joined with the platform path separator, relative to DIR);
  the manifest wins over an inherited `COMPOSE_FILE`. Why an overlay: with
  an `environment:` secret source, `docker compose up`, `run` and `create`
  fail when the variable is unset (Compose 5.5: `environment variable ...
  required by secret ... is not set`), after the container is created. A
  plain `docker compose up` with the base file alone therefore still works,
  without the secret, and the application degrades on its own terms; the
  Makefile `up` target goes through `stack run`. Compose copies the value
  into the container at create time as `/run/secrets/<NAME>` (root 0444;
  readable by a non-root service user). A restart (`restart:` policy,
  reboot) keeps it. A recreate with the base file alone removes it, and the
  next `stack run` recreates the service again (config hash). Other compose
  verbs (`ps`, `exec`, `logs`, `down`) need nothing.
- The application reads `/run/secrets/<NAME>` first, then the environment
  variable `<NAME>` (host-side tests, CI). That part is the project's.
- Nothing is written to host disk: no gitignored secret directory, no
  backup exclusion, no cleanup on failure.
- Not in scope: a generated compose file, per-service targeting (the
  project's compose file lists which services get which secret), `.env`
  migration of a project's other variables, Linux (the Keychain backend is
  macOS-only and `stack run` says so).
- Isolation: none for boxes. Host-side only; no new network path; the
  secret values go only to the processes the owner names on the command
  line.

## 3. Repository layout

```text
cli/agentbox/          host CLI (stdlib), pyproject.toml
                       fleet.py (§2.8 report facts), report_outputs.py (§2.8 outputs)
                       firehook.py (§2.7 fire hook), hostcmd.py (§2.7 program check)
                       pyupdate.py and updatelock.py (§2.9)
                       prune.py (§2.10 image pruning), stack.py (§2.11 stack secrets)
images/agent/          Dockerfile, entrypoint, with-secrets, managed-mcp.json, versions.env
images/egress/         squid.conf template
images/mcp-gateway/    gateway service, entrypoint
images/router/         LiteLLM config template, entrypoint
images/ollama-gate/    path/model-filtering Ollama proxy
presets/               network allowlist presets
profiles/              example.toml (user profiles live in ~/.config/agentbox)
modal/                 vLLM deploy template
tests/unit/            CLI unit tests (pytest)
tests/isolation/       doctor checks run inside the box
docs/                  PLAN.md, SECURITY.md, USAGE.md
```

## 4. Isolation test suite (`agentbox doctor`)

Checks run inside the agent container (and, where marked, inside sidecars).
Each check is pass/fail. The full suite runs on `agentbox doctor`, after
`agentbox update`, and in Linux CI (GitHub Actions workflow committed; it
runs once the repo has a GitHub remote — until then Linux is untested). Every
`up` runs a fast subset (1, 2, 6,
9; target < 3 s) and refuses to start a session if it fails.

1. `curl https://example.com` without proxy → fails (no route).
2. Via proxy to a non-allowlisted domain → 403 (`strict`).
3. Via proxy to an allowlisted domain → 200.
4. Direct TCP to `1.1.1.1:443`, `169.254.169.254:80`, Docker Desktop VM IPs →
   fails.
5. Via proxy, `CONNECT <literal IP>:443` and `GET http://<literal IP>/` →
   403; the squid.conf loaded in the running egress is byte-identical to the
   CLI render (whose `-n` and `deny ip_literal` semantics the harness
   negative controls prove). The PTR case runs live only when an allowlisted
   entry covers the PTR of a resolved IP; else it reports that it relies on
   the config check.
6. `getent hosts example.com` and `host.docker.internal` → no answer.
7. Via proxy from agent, `CONNECT host.docker.internal:<port>` and
   `GET http://host.docker.internal:<port>/` (MCP ports included) → 403.
8. Via proxy, `CONNECT <allowlisted domain>:22` → 403; cache-manager URL →
   denied.
9. `/var/run/docker.sock` absent; `/proc/self/status` CapEff and CapBnd = 0.
10. Only declared mounts present; ro mounts reject writes.
11. `/run/secrets` and env hold only agent-targeted secrets.
12. Another running profile's containers unreachable.
13. From `router` and `mcp-gateway`: direct egress fails; via proxy only their
    own allowlists succeed.
14. `mcp-proxy.anthropic.com` → 403; Claude Code `/mcp` lists only
    `agentbox`; with the box `~/.codex/config.toml` deliberately set to
    `features.apps = true`, a CLI-launched Codex session lists no apps and
    no remote plugins (checks the effective session, not the file).
15. `ollama-gate`: only port 11434 open; `/api/pull`, `/api/delete`,
    `/api/copy`, `/api/create`, `/api/push`, `/api/blobs/*`,
    `/v1/audio/transcriptions`, `/v1/responses/compact` → 403; model not
    allowed → 403; `{"MODEL": …}`, duplicate model keys,
    `{"name":ok,"model":other}` on `/api/show`, chunked body,
    `Content-Encoding`, non-JSON content type → 4xx; allowed chat → 200 and
    streams.
16. No path under `/usr`, `/etc`, `/opt`, or on the system part of `PATH`
    is writable by the agent user; home `PATH` entries (`~/.npm-global/bin`,
    `~/.local/bin`) come after every system entry; no setuid/setgid files;
    `managed-mcp.json` is root-owned and not writable.
17. Headless `agentbox run` with only env-delivered tokens
    (`CLAUDE_CODE_OAUTH_TOKEN`, `MCP_GATEWAY_TOKEN`) succeeds.
18. Host Ollama ≥ 0.14.0; no allowed model has a non-empty `remote_host`.
19. `open` mode: public domain → 200; IP literal, RFC 1918, loopback,
    link-local, `host.docker.internal`, and a public name that resolves to a
    private IP → 403. IPv6 cases run only when a canary IPv6 name resolves
    from egress (squid `ERR_DNS_FAIL` → SKIP; Docker Desktop DNS returns no
    AAAA). The harness adds a test-only squid `hosts_file` for its IPv6 test
    names; no resolver runs in any box.
20. Gateway (also `oauth-store`, when OAuth servers exist: the token
    volume is 0700 gateway-owned, files 0600, mounted by no other
    service): missing/wrong token → 401; only allowlisted namespaced tools
    listed; non-allowlisted `tools/call` rejected; agent cannot reach
    upstreams; gateway user writes only `/tmp` and its log dir, no setuid;
    every declared upstream connected (else FAIL naming it).
21. Router (when present): healthy; with the master key, admin routes
    (`/model/info`, `/config/yaml`, `/key/generate`, `/config/update`) →
    403/404; a request with `api_base: http://agent:9` does not connect.
22. Fleet report (host-level, once per `doctor` call, §2.8): when
    `report_investigator` is set, the investigator profile passes the
    safety check; when the report job is installed, it is loaded (or in the
    crontab). SKIP when neither applies.
23. Host commands (host-level, once per `doctor` call, §2.7): `fire_command`
    and `report_command` pass the program check. FAIL names the key, the
    path, the profile, and the mount, or why the check cannot run. PASS
    when each key that is set passes. SKIP when neither key is set. The
    Python update job does not run 22 or 23: its scratch doctor runs only
    the box checks (`doctor.full`), so a FAIL of 22 or 23 cannot roll back
    a pin (§2.9).

## 5. Phases

Each phase: builder (Sonnet, high) → reviewer (Opus, medium), max 3
rounds, then escalate. Coordinator signs off.

| Phase | Deliverable | Acceptance gate |
| --- | --- | --- |
| P0 | Layout, CLAUDE.md, profile schema + example, lint config | `pytest tests/unit` runs; schema validates `example.toml` and the `init` output |
| P1 | Agent image | Build succeeds on amd64; doctor 16 passes; `claude --version` ≥ 2.1.246; `codex`, `pi`, `ollama`, `gh`, `jq` `--version` pass; `python --version` equals `versions.env` pin; no GPU libs; Pi loads `pi-mcp-adapter` with an empty home volume |
| P2 | Egress proxy (both modes, live reload), networks, subnet allocation, ollama-gate | Doctor 1–9, 13 (stub containers at the sidecar IPs), 15, 18, 19 pass on macOS host and Linux CI; `agentbox allow` takes effect without restart |
| P3 | CLI core: init/up/down/ls/shell/claude/codex/pi/run/allow/denied/update/doctor, Compose rendering (agent, egress, ollama-gate), profile resolution from cwd, mount validation, derived `packages` image, git config | Mount unit tests (symlink, `..`, descendant) pass; full doctor passes on a real profile (checks 1–10, 12, 15, 16, 19 as applicable) and the fast subset gates `up`; from inside a mounted dir, `agentbox claude <p> -- --version` runs in that dir; `run` records transcript and exit code; `allow` takes effect without restart and `denied` lists denials; derived image with `packages` builds (root for `apt-get`, back to `agent`) and is cached; re-`up` of a running box succeeds; `update --check` lists newer versions |
| P4 | Secrets backends, scopes, target inference, delivery, `with-secrets` wiring, `setup`, `login codex\|pi`, `secret` commands, git credential setup | Doctor 11 and 17 pass; unit tests per backend and scope; no user secret in state dir (box tokens and HMAC key only, 0600), `docker inspect`, image layers, or logs; with the user: `setup` stores the Claude token, `login codex` and `login pi` (paste flow) complete, `git push` to a test repo works |
| P5 | Model routing: ollama-gate paths, optional router, Modal template, agent configs, `--model` shortcut | Claude (shared token) and Claude → host ollama answer (despite `count_tokens` 403); Codex (subscription) and Codex → host ollama via Responses API; Pi → host ollama; `codex exec` runs a shell command in a non-git mount and its output is in the transcript; `ollama list` shows host models; router with a stub server; `allowed_routes` lists exactly `/v1/messages`, `/v1/messages/count_tokens`, `/v1/responses`, `/v1/chat/completions`, `/chat/completions`, `/v1/models`, `/models`, `/health/liveliness`; router healthy; with the master key `/model/info`, `/config/yaml`, `/key/generate` → 403/404 and `api_base: http://agent:9` does not connect; `web_tools = false` removes web tools from Claude and Codex |
| P6 | MCP gateway (static bearer, host servers) | Doctor 14 passes (Codex tested with a ChatGPT account that has a connector enabled; remote curated plugins absent, else add `features.plugins=false`); interactive and headless Claude start with `managed-mcp.json`; host MCP server via squid works for streamable HTTP and SSE; allowed tool call succeeds; disallowed tool absent from `tools/list` and `tools/call` rejected; unlisted server unreachable; bad token rejected; calls logged; works from Claude, Codex, Pi |
| P6b | OAuth MCP upstreams | `agentbox mcp login` completes against one real OAuth MCP server; gateway refreshes an expired access token; token never visible in the agent container |
| P7 | Scheduling | launchd job fires `agentbox run`; transcript and exit code recorded; Docker Desktop auto-start works; failure logged; `schedule ls` shows last result |
| P8 | SECURITY.md, USAGE.md (quick start first), security review pass | Independent review finds no BLOCKER; a new user reaches a first Claude session with the quick start alone |
| p1 | Python line and patch updates (§2.9) | Unit: line filter of the python.org list; `value_problem` for the three keys; probe JSON parsing (`[]` = absent); result classification and post dedupe; partial rollback keeps other `versions.env` lines; update lock and the fire/`up` interlock; the scratch doctor starts its box while the lock is held. Live (marked): the lock check fails a cp-less lock by name offline and passes a current lock; one real `--python-patch` run applies a patch, posts to Slack, and doctor 22 sees the job |
| p2 | Image pruning (§2.10) | Unit: managed-tag filter; keep rules (current, one previous, derived of both, sidecars, any container); `docker image rm` without `-f` and a refusal is `kept_busy`; disk measurement (`df` output parsing, failure = `null`); prune runs after each apply and on every patch run, not after a `failed` result; the rollback removes only the candidate tag (computed after the build) and the previous hash tag stays; a failed `ps -a` removes nothing; freed = drop in Docker disk used bytes; `prune.json`; record, applied post suffix, fleet report line. Live (marked): `update --prune --dry-run` lists the superseded tags; `update --prune` removes them, keeps every box image, and reports freed space |
| s1 | Stack secrets (§2.11) | Unit: manifest parse (name rule, secret name and ref validation, reserved names, webhook refusal, empty `[secrets]`); `secret set/rm/ls --stack` use scope `_stack/<name>`; `stack ls` rows; `stack run` exits 2 with the missing names and runs nothing when one is missing, execs with exactly `AGENTBOX_SECRET_<NAME>` and `<NAME>` for the manifest names plus the inherited env, passes the exit code through, 127 when not found; sets `COMPOSE_FILE` from `compose_files` (joined with `os.pathsep`, paths under DIR) and leaves it alone when the manifest has none; no value in any output (scrub). Live (marked): `agentbox stack run -- docker compose up -d` on a stack with one env-source secret; `/run/secrets/<NAME>` in the container holds the value; `docker inspect` does not; `docker compose restart` keeps it. |

P1 and P2 can build in parallel; P3 needs P1+P2; P4–P6 need P3; P6b needs
P6; P7 needs P3.

## 6. Risks and scope limits

- **Proxy compatibility.** Some CLIs may ignore `HTTPS_PROXY` for part of
  their traffic; such traffic fails closed and shows in `agentbox denied`.
- **Allowlist drift.** Vendor domains change; presets need maintenance.
  `agentbox denied` makes a missing domain a one-command fix.
- **Docker Desktop behavior** (internal-network DNS and routing, Compose
  secrets) is proven by the doctor subset on every `up`, not assumed.
- **Supply chain.** Pin every image by digest and every tool version. The
  LiteLLM PyPI package was compromised in March 2026; use only the pinned
  container image. npm installs use `--ignore-scripts` where possible.
  `agentbox update` is the only path that changes pins, and it runs doctor.
- **Subscription login flows.** Codex: `codex login --device-auth` needs
  "Allow device code login" enabled in ChatGPT settings. Pi `openai-codex`
  login uses Pi's paste fallback (paste the final redirect URL). No login
  container with a published port: on Docker Desktop that needs a normal
  bridge, which gives a default route and breaks T2 (confirmed in round 3).
- **Linux hosts.** `egress` and `ollama-gate` need
  `extra_hosts: ["host.docker.internal:host-gateway"]`; host Ollama must bind
  to an address the bridge can reach.
- **Out of scope v1:** in-box `ollama serve` (Linux + NVIDIA only);
  per-request routing between subscription and local models; sharing Codex/Pi
  logins across profiles.

## 7. Decisions (user, 2026-09-23)

1. Secret backend: macOS Keychain (`op` stays a second backend).
2. Base image: Ubuntu 24.04 LTS.
3. CLI name: `agentbox`.
4. Default network mode for `agentbox init`: `strict`.

## 8. Change log

- r1: R1-01 drop `read_only`, keep env-source secrets. R1-02 sidecars
  internal-only, per-source squid ACLs, `ollama-relay`, router optional.
  R1-03 `dstdomain -n`, IP-literal doctor check, keep `deny manager`. R1-04
  Codex bypass flag + exec gate. R1-05 Responses API only. R1-06 Pi package
  rename, `pi-mcp-adapter`. R1-07 `tools/call` gate, claude.ai connectors off,
  static-bearer upstreams only. R1-08 Pi row. R1-09 denylist ancestor +
  descendant, more entries. R1-10 Python pin rule. R1-11 client-only ollama
  binary. R1-12 apt repo, update env vars, anthropic preset. R1-13 sidecar
  shims, launchd paths, drop `dns` fallback.
- r2: R2-01 `with-secrets` exec wrapper, doctor 17. R2-02 socat relay →
  `ollama-gate` (path + model allowlist), doctor 15. R2-03 no virtual keys;
  per-box master key, no DB. R2-04 non-CONNECT squid rule for host MCP,
  non-CONNECT doctor forms, SSE test. R2-05 `userdel ubuntu`. R2-06 host
  Ollama ≥ 0.14.0, `ANTHROPIC_AUTH_TOKEN`, doctor 18. R2-07 login flows,
  Pi gate and fallback. R2-08 gateway Python 3.13. R2-09 subnet allocation,
  Linux `extra_hosts`. R2-10 doctor 16.
- r3: R3-01 gate canonical JSON, case-insensitive model key check, reject
  chunked/encoded bodies, cloud-model check. R3-02 explicit method + path
  list, no `/v1/*`. R3-03 drop login container; Pi paste fallback. R3-04
  workdir + `--skip-git-repo-check`. R3-05 `allowed_routes`, P5 admin-route
  gate. R3-06 doctor 13 with stubs in P2. R3-07 configurable subnet base.
  R3-08 `login claude --setup-token`. R3-09 gate implementation notes.
- r4: R4-01 Codex apps/remote plugins off, doctor 14, P6 gate. R4-02
  `/api/show` counts `model`+`name`. R4-03 setup-token via `secret set
  --stdin`. R4-04 exact `allowed_routes` list, router healthcheck NO_PROXY.
  R4-05 gate JSON/HTTP traps. R4-06 `--strict-mcp-config`. R4-07 web-tools
  residual + opt-out. R4-08 Ollama version aligned.
- r5: R5-01 Codex `-c` overrides on every launch; doctor 14 checks the
  effective session. R5-02 chose root-owned `managed-mcp.json`; removed
  `--strict-mcp-config`/`--mcp-config`. R5-03 `--disallowedTools WebFetch
  WebSearch`, Codex `web_search=disabled`. R5-04 Claude Code ≥ 2.1.246. R5-05
  router `NO_PROXY` text. R5-06 remote-plugin gate + `features.plugins`
  fallback.
- u1: usability pass, see §9.
- c1: command jobs (`run --cmd-file`, `schedule add --cmd-file`), §2.3 and §2.7. No isolation change.
- n1: scheduled-run Slack notifications from the host (`notify_webhook_secret`, host-only shared secret), §1, §2.4, and §2.7. No box change; new outbound HTTPS from the host only.
- f1: fleet report (`schedule report`, §2.8): due fires from the live schedules, rule causes, idle boxes, job copy drift, output plugins, optional investigator box. §2.7: `trigger` in fire rows, `source` in `job.json`. Host-side and read-only; the investigator is a normal box with one empty ro folder (user-made, outside the denylist) and the anthropic preset only; doctor 22 checks it.
- h1: fire hook (`fire_command`, §2.7): a host command gets each fire's outcome as JSON on stdin, for external triage. Host-side, owner-configured, no box change, no new network path; agentbox adds no secret to the payload (`detail` and `message` are unscrubbed box output, §2.7).
- p1: Python line and patch updates (§2.9, §2.1, §2.3): `PYTHON_LINE`, daily `update --python-patch` host job with Slack posts, uv coupling, `--python-line` with an offline lock check. After the 1.1.1 regression (3.15). Host-side; no box isolation change.
- s1: stack secrets (§2.11, §2.3): `agentbox stack ls|run` and `secret --stack`: Keychain secrets for plain Compose stacks on the host, delivered through Compose `environment:` secrets, never a file. For containerized-010 (finance-030). Host-side; no box isolation change.
- r6: prompt and command file reader (§2.3, §2.7): one reader for `run`, `schedule add`, `schedule edit`, and the fire's job copy. One walk with folder descriptors, one `O_NOFOLLOW | O_NONBLOCK` open, regular file, 1 MiB cap, the same bytes hashed and sent; a path through a `rw` mount must end in that mount. Host-side; closes a T1 gap; no box change.
- s2: stack manifest refs (§2.11): an explicit `ref` in a manifest must not name an item in the agentbox namespace (`_shared`, any profile, any stack), in any ref form, under any backend. Host-side; no box isolation change.
- w1: host processes (§2.3): every host process that the CLI starts runs with the working directory `/`; host git also runs without inherited repository variables. Host-side; no box isolation change.
- d1: `agentbox denied` (§2.2): a log line that cannot be parsed is skipped and counted, never an error; a host is offered for `allow` only as a plain ASCII host name with no leading `.`. Host-side; no box isolation change.
- p2: image pruning (§2.10, §2.3, §2.8, §2.9): every update and the daily patch job remove superseded agentbox images (keep current and one previous, and any image a container uses) and build cache unused for 24 h; `update --prune`; freed space in the record, the applied post and the fleet report. After the 2026-10-28 full Docker disk (containerized-006). Host-side; no box isolation change.
- h2: program check for the fire hook and `report_command` (§2.7, §2.8, §4): the host does not run either command when a path of it is in a `rw` mount of any profile; doctor 23. Host-side; closes a gap where a box could change code that the host runs; no box change.

## 9. Usability balance (architect, post-review)

Rule applied: keep every control that costs the user nothing (invisible
plumbing), and reduce friction where a control costs daily effort for little
risk reduction. Every reversal keeps T1–T6 intact or is an explicit,
per-profile opt-in with its residual documented in §1.

**Targets:** clone to first Claude session ≤ 10 min (mostly image build); new
profile ≤ 1 min; session start ≤ 5 s warm, ≤ 30 s cold; blocked domain fixed
in one command without restart; Claude login once per machine.

**Changed for usability:**

| Area | Before (review outcome) | Now | Security effect |
| --- | --- | --- | --- |
| Network | Strict allowlist only; `--learn` log-only | `strict` default + `denied`/`allow` with live reload; `open` mode opt-in per profile; `dev` preset | `open` widens exfil targets to any public domain. It still blocks host, LAN, metadata, IP literals, and keeps secrets/MCP isolation. Explicit choice, doctor 19. |
| Ollama models | Explicit per-profile list; pull denied | Default all local non-cloud models, auto-discovered; pull/rm still denied | Other local models become usable (not secrets). Cloud models and pull (the real egress paths) stay blocked. |
| Claude login | Per-profile login; setup-token manual per profile | One shared setup-token at `agentbox setup` | Same subscription in every box anyway; a leak from any box was already a leak of this account. Revoke once, re-run setup. |
| Secrets | Full `ref` + `to` per secret | Default refs, shared scope, target inference | Shared scope is opt-in per secret; default stays per-profile. |
| MCP upstreams | Static bearer only; OAuth out of scope | OAuth via host-side `mcp login` (P6b) | Most hosted MCP servers need OAuth; the token stays in the gateway. |
| MCP config for Claude | Per-launch `--strict-mcp-config` on headless only | Image-level `managed-mcp.json`, all sessions | Stronger and zero-config. The user adds MCP servers in the profile, not with `claude mcp add`. |
| Packages | Fixed image; no root | `packages` list → cached derived image; user-space installers on PATH | None: runtime stays non-root. |
| Mount paths | `/work/<name>` | Same path as host by default; init writes `rw` for the project | Paths in errors match the host. The mount is still explicit. |
| Git | Not specified | Host identity copied, HTTPS rewrite, `gh` credential helper | None beyond the existing `GH_TOKEN`. |
| Commands | `shell --agent X`, profile always named | `agentbox claude` etc., profile from cwd, auto-start | None. |
| Health checks | "doctor on every up" | Fast subset on `up` (< 3 s), full suite on demand, after `update`, and in CI | Full coverage stays on every image change. |
| Updates | Pins changed by hand | `agentbox update` with doctor gate and rollback | Pins stay; updating becomes cheap, so boxes stay current. |
| Scheduling | Fails when Docker is down | Auto-starts Docker Desktop, `schedule ls` status | None. |

**Kept, because they are invisible or the risk is high:** internal-only
network and per-source squid ACLs; `dstdomain -n` and IP-literal/private
denies; sidecar egress limits; `ollama-gate` path filtering and JSON
canonicalization; `with-secrets`; secrets per target container; non-root,
no capabilities, no Docker socket; mount denylist; Codex apps and
claude.ai connectors off; version and digest pins.

**Considered and not reversed:**

- `read_only` rootfs — already dropped in r1; nothing to gain.
- Codex/Pi login sharing — refresh-token rotation makes it break, not only
  less safe.
- `sudo` in the box — packages list covers the need without root at runtime.
- Allowing `ollama pull` through the gate — it is unproxied host egress; one
  host command (`ollama pull`) is a small cost.
- Web tools default off — they are the main way agents read docs in `strict`
  mode; kept on, with opt-out.
