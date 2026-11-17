# agentbox usage

This guide starts with the quick start. The quick start takes you to a first
sandboxed Claude Code session. The task sections after it are a reference.

## Quick start

Before you start, make sure that you have:

- macOS with Docker Desktop running, or Linux with Docker Engine (read
  [Linux host notes](#linux-host-notes) first).
- `uv` on the host.
- Claude Code on the host, for the one-time `claude setup-token` step.
- A clone of this repository.

1. Go to the repository root.

   ```sh
   cd /path/to/agentbox
   ```

2. Install the CLI. The install is editable: the CLI reads `images/`,
   `presets/`, and `tests/isolation/` from this clone. Do not move or delete
   the clone.

   ```sh
   uv tool install -e ./cli
   ```

3. Make a Claude token. The command opens a browser and prints a token that
   starts with `sk-ant-oat01-`. Copy the token.

   ```sh
   claude setup-token
   ```

4. Run the first-time setup. It checks Docker, builds the images (the first
   build takes several minutes), writes `~/.config/agentbox/config.toml`,
   asks for the token (paste it; the input is hidden), checks host Ollama,
   and runs the full self-test on a scratch profile.

   ```sh
   agentbox setup
   ```

5. Create a profile for your project. The name has lowercase letters, digits,
   and `-` (at most 31 characters). The mount must exist.

   ```sh
   agentbox init myproject --mount ~/Projects/myproject
   ```

6. Start Claude Code in the box. Go into the mounted directory and give the
   command without a profile name. The CLI finds the profile whose mount
   contains the current directory.

   ```sh
   cd ~/Projects/myproject
   agentbox claude
   ```

   From another directory, name the profile: `agentbox claude myproject`.
   Then the session starts in the first mount.

   The first session starts the box and runs four fast isolation checks. If
   a check fails, no session starts. The box stays up after you quit the
   agent.

7. Before you trust the box, run the full self-test. All lines must show
   PASS or SKIP.

   ```sh
   agentbox doctor myproject
   ```

To stop the box:

```sh
agentbox down myproject
```

If a step fails, read [Troubleshooting](#troubleshooting).

## Commands

| Command | What it does |
| --- | --- |
| `agentbox setup [--skip-token] [--token-stdin] [--skip-doctor]` | First run. |
| `agentbox init <name> --mount <dir> [--agents a,b] [--open] [--allow-dotpath]` | Write a new profile. |
| `agentbox validate <file> [--name N]` | Check a profile file and print it resolved. |
| `agentbox claude\|codex\|pi [profile] [--model M] [-- args]` | Interactive agent session. |
| `agentbox shell [profile] [-- cmd]` | Bash (or a command) in the box. |
| `agentbox run <profile> --agent A --prompt-file F [--model M] [--timeout T]` | Headless agent run. |
| `agentbox run <profile> --cmd-file F [--timeout T]` | Headless command job: a shell script, no agent. |
| `agentbox login <profile> codex\|pi` | Subscription login in the box. |
| `agentbox secret set\|rm\|ls --stack <name> [NAME]` | Secrets of a plain Compose stack (read [Secrets for a plain Compose stack](#secrets-for-a-plain-compose-stack)). |
| `agentbox stack ls [-C DIR]` | List the manifest secrets of a stack: name, ref, `present` or `missing`. |
| `agentbox stack run [-C DIR] -- <command...>` | Run a command with the stack secrets in its environment only. |
| `agentbox up [profile] [--accept-mount-change]` | Start the box and keep it up. |
| `agentbox down [profile]` | Stop the box. The home volume stays. |
| `agentbox down -v [profile]` | Full reset: also remove the home volume and the gateway OAuth volume. You must log in to Codex and Pi again (and `mcp login` again if a provider rotated its refresh token). |
| `agentbox ls` | Profiles, running or stopped, mode, mounts. A running box with an old agent image shows `image outdated`. |
| `agentbox allow [profile] <domain>` | Add a domain to the allowlist; live reload. |
| `agentbox denied [profile] [--since S] [--json]` | Recent denied requests. |
| `agentbox secret set\|rm [--shared \| profile] NAME` | Store or delete a secret. |
| `agentbox secret ls [--shared \| profile]` | Secret names and status, never values. |
| `agentbox mcp login\|status\|logout` | OAuth for MCP servers. |
| `agentbox schedule add\|ls\|rm\|edit\|run-now` | Scheduled headless runs (agent or command job). |
| `agentbox schedule report [--since S] [--json] [--post] [--no-investigate]` | Fleet report: what was due, what ran, idle boxes (read [Fleet report](#fleet-report)). |
| `agentbox schedule report --install [--at HH:MM]` / `--uninstall` | Install or remove the daily report job. |
| `agentbox doctor [profile]` | Full isolation self-test. |
| `agentbox update [--check]` | Update tool versions, rebuild, self-test. Python stays in its line. |
| `agentbox update --python-patch [--install [--at HH:MM] \| --uninstall]` | Python patch update only. The daily host job runs it (read [Python updates](#python-updates)). |
| `agentbox update --python-line X.Y --eol YYYY-MM [--force]` | Move Python to another line, after the lock check. |
| `agentbox update --prune [--dry-run]` | Remove superseded agentbox images and old build cache (read [Image pruning](#image-pruning)). |

Where `[profile]` is optional, the CLI uses the profile whose mount contains
the current directory. If no profile or more than one profile matches, the
CLI stops and lists the profiles. `run`, `login`, `mcp login`, `mcp logout`,
and all `schedule` commands except `ls` need the profile name.

Put `--` after all agentbox options. The CLI gives the words after `--` to
the agent. Example: `agentbox claude myproject -- --version`. Only `shell`,
`claude`, `codex`, and `pi` accept `--`.

Files and directories:

| Path | Content |
| --- | --- |
| `~/.config/agentbox/profiles/<name>.toml` | Profiles. |
| `~/.config/agentbox/config.toml` | Host settings (below). |
| `~/.local/state/agentbox/<name>/` | Generated config, logs, runs, schedules (0700). |
| `<state>/logs/egress/egress.log` | Proxy access log. |
| `<state>/logs/gate/` | ollama-gate log. |
| `<state>/logs/mcp/calls.jsonl` | MCP gateway call log. |
| `<state>/runs/<time>-<agent>/` | Headless run records (`<time>-cmd` for a command job). |
| `<state>/schedules/<job>/` | Scheduled job files and logs. |
| `~/.local/state/agentbox/_report/` | Fleet report job logs and `last.json` (0700). |

The environment variables `AGENTBOX_CONFIG_HOME`, `AGENTBOX_STATE_HOME`, and
`AGENTBOX_REPO` change these roots.

### Host settings (`config.toml`)

All values are TOML strings. An unknown key is an error.

| Key | Default | Rule |
| --- | --- | --- |
| `secret_backend` | `"keychain"` | `keychain`, `op`, or `env` (tests only). |
| `op_vault` | none | Required when `secret_backend = "op"`. |
| `secret_prefix` | `"agentbox"` | First part of default secret names. |
| `subnet_base` | `10.213.0.0/16` | A private `/16`. Change it if a VPN uses the range. |
| `runs_keep` | `"200"` | Run records kept per profile, a whole number ≥ 1. |
| `notify_webhook_secret` | none | Name of a shared secret that holds a Slack `https://` webhook URL. Scheduled runs post their status there (read [Notifications](#notifications)). Unset: no posts. |
| `report_outputs` | `"slack"` | Comma list of outputs for `schedule report --post`: `stdout`, `json`, `slack`, `command`. Any other name is an error. `command` needs `report_command`. |
| `report_command` | none | The program for the `command` output. A command line, split like a shell would split it, but run without a shell. The first word must be an absolute path. |
| `fire_command` | none | The program that receives each scheduled fire's result as JSON on stdin (read [Fire hook](#fire-hook)). A command line, split like a shell would split it, but run without a shell. The first word must be an absolute path. Unset: no hook. |
| `report_investigator` | none | Name of a profile that explains failed runs in the fleet report (read [Investigator](#investigator)). Unset: off. |

## Profiles

`agentbox init` writes a working profile. Edit it with a text editor. The
CLI reads the file again at each command. Check a file with
`agentbox validate <file>`. The CLI reports all problems at once, each with
its key path.

The profile has six top-level tables: `[box]`, `[[mount]]`, `[network]`,
`[secrets]`, `[models]`, and `[mcp]`. An unknown key in a known table is an
error. Strings must not contain control characters.

### `[box]`

| Key | Type | Default | Rule |
| --- | --- | --- | --- |
| `agents` | list of strings | all three | `claude`, `codex`, `pi`; no duplicates; not empty. |
| `resources.cpus` | number | 4 | Finite, > 0. |
| `resources.memory` | string | `"8g"` | Number + `k`, `m`, or `g`; at least `64m`. |
| `packages` | list of strings | `[]` | apt package names (`[a-z0-9][a-z0-9+.-]*`). |
| `web_tools` | boolean | `true` | `false` turns off provider web tools. |
| `skip_permissions` | boolean | `true` | `false` keeps Claude Code permission prompts. |

With `packages`, the CLI builds a derived image at `up` and caches it by the
package list. The box still runs as the non-root user `agent`.

`web_tools = false` adds `--disallowedTools WebFetch WebSearch` to Claude
Code and `-c web_search=disabled` to Codex.

Launch flags that the CLI always sets (source: `cli/agentbox/launch.py`):

- Claude Code: `--dangerously-skip-permissions` (unless
  `skip_permissions = false`).
- Codex: `-c features.apps=false -c features.remote_plugin=false
  -c apps._default.enabled=false`, the gateway entry as `-c` overrides, and
  `--dangerously-bypass-approvals-and-sandbox`. `codex exec` also gets
  `--skip-git-repo-check`.
- Pi: default mode.

### `[[mount]]`

At least one mount is required.

| Key | Type | Default | Rule |
| --- | --- | --- | --- |
| `host` | string | required | Absolute, or starts with `~/`. Must exist. |
| `path` | string | host realpath | Absolute container path. |
| `mode` | string | `"ro"` | `ro` or `rw`. `init` writes `rw` for its mount. |
| `allow_dotpath` | boolean | `false` | Needed for a dot-path under `$HOME`. |

Container path rules: no `..`, `:`, `,`, or newline. Not `/`, `/home`, a
path that starts with `/lib`, or a path under `/usr`, `/etc`, `/bin`,
`/sbin`, `/opt`, `/proc`, `/sys`, `/dev`, `/run`, `/var`, `/tmp`,
`/home/agent`, `/root`, or `/boot`. Two mounts cannot use the same path.

## Mounts

Use `ro` for data that the agent must only read. Use `rw` only for the
project that the agent must change. The container path is the host realpath
by default, so paths in errors and transcripts match the host.

The CLI refuses a mount when its realpath is, contains, or is inside one of
these paths (on macOS the compare ignores letter case):

- `/etc`, `/private`, `/var`, `/System`, `/Library`, `/tmp`, `/run`,
  `/proc`, `/sys`, `/dev`, `/boot`, `/root`, `/snap`, and the Docker socket.
  On Linux, `/tmp` and `/run/user/<uid>` hold live ssh-agent, gpg-agent,
  and rootless Docker sockets.
- `/`, `/Users`, `/home`, and `$HOME` (only the path itself;
  subdirectories are permitted).
- In `$HOME`: `Library`, `.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`,
  `.config`, `.cache`, `.local`, `.claude`, `.codex`, `.pi`, `.netrc`,
  `.npmrc`, `.pypirc`, `.gitconfig`.

Any other path under `$HOME` with a part that starts with `.` needs
`allow_dotpath = true` on that mount (`init --allow-dotpath`).

A `rw` mount must not be, contain, or be inside:

- `/usr`, `/opt`, or `/Applications`.
- The directory of the host `docker` or `git` command (as found on `PATH`,
  and its realpath).
- The agentbox repository that the CLI runs from. The CLI is an editable
  install, so an agent that can write the repository can change code that
  runs on the host.
- The host Python interpreter, its prefix or venv, the installed `agentbox`
  command, or a `PYTHONPATH` entry. The reason is the same.

A `ro` mount of these paths is permitted. For example, you can mount
`~/Projects` read-only when it holds the agentbox repository.

At the first `up`, the CLI records the realpath of each mount in
`<state>/mounts.json`. If a later `up` finds a different realpath, it stops.
An agent in a `rw` mount can change a symlink that a mount path goes
through. Make sure that the change is yours, then run:

```sh
agentbox up myproject --accept-mount-change
```

The CLI always refuses a mount that is equal to or inside another `rw`
mount of the same profile, also through a symlink. The agent could replace
a directory on that path with a symlink before Docker mounts it. Mount a
directory outside the `rw` mount instead.

### Host config detection

Host tools that you run in a `rw` mount (git, direnv, VS Code) can run
files that the agent planted there. The CLI watches the most common of
these files. It only warns; it never blocks a session or run.

When it runs:

- Before each session (`claude`, `codex`, `pi`, `shell`, `login`) and each
  headless run, after the box is up, the CLI takes a snapshot.
- When the session or run ends, the CLI scans again and reports every
  change.
- Changes between sessions are not compared. For example, a process that
  the agent left running in a pinned box can change files after the
  session ended; the next session starts with a new snapshot.

What it scans, in each `rw` mount:

- Repositories at the mount root, the repository that encloses the mount,
  and repositories one directory level below the root (at most 200
  subdirectories).
- In `.git/config`, these keys: `core.fsmonitor`, `core.hooksPath`,
  `core.sshCommand`, `core.pager`, `core.editor`, `core.askPass`,
  `core.gitProxy`, `sequence.editor`, `gpg.program` and
  `gpg.<format>.program`, `diff.external`, `diff.<driver>.textconv` and
  `.command`, `pager.*`, `merge.<driver>.driver`, `difftool.<tool>.cmd`,
  `mergetool.<tool>.cmd`, `remote.<name>.uploadpack` and `.receivepack`,
  `alias.*` values that start with `!`, `filter.*`, `credential.helper`,
  `include.path`, and `includeIf.*.path`.
- Files in `.git/hooks` that do not end in `.sample` (at most 200).
- A `.git/commondir` file.
- A `.git` that is a file (worktree or submodule `gitdir:`) or a symlink.
- Lines in `.git/config` that the parser cannot classify (git can read
  them differently), and a `.git/config` that is not UTF-8. A leading
  UTF-8 BOM is accepted, as git accepts it.
- `.envrc`, `.vscode/tasks.json`, `.vscode/settings.json`, and
  `.vscode/launch.json` at the mount root and in the repositories one
  level below.

The warning goes to the terminal when the session or run ends:

```text
agentbox: WARNING: host-executed config changed in a rw mount during this session:
  /Users/me/Projects/myproject: .git/config [core.fsmonitor]: added: 1a2b3c4d5e6f /tmp/x.sh
  /Users/me/Projects/myproject: .git/hooks/pre-commit: added: sha256:0123456789abcdef
Review before you run host tools there: `cat .git/config`, `ls -la .git/hooks`, `cat .git/commondir`, `cat .envrc`, `ls -la .vscode`. Do not run host git (or direnv, VS Code tasks) in that directory until you have reviewed it.
```

Each change line is `<mount>: <item>: added: …`, `removed`, or
`changed: <old> -> <new>`. For a headless run, the changes are also in the
run's `meta.json` (`host_config_changes`). For a scheduled job,
`schedule ls` shows each one as `WARNING host config changed: …`.

Limits:

- The parser is tolerant, not identical to git. Lines it cannot classify
  are reported as `(unparsed lines)` when they change.
- Each scan has a 1-second budget. If it runs out, or a cap is hit, the CLI
  prints `agentbox: note: host config scan incomplete (time or file-count
  cap)`, and the run meta records `host_config_scan: scan incomplete`.
- The CLI reads at most 256 KiB of each file. A `.git/config` that is
  already larger at session start can hide a key past that point.
- It does not scan repositories two or more levels below the mount root,
  or the files that `include.path` names (only the path itself).
- The agent controls the mount, so it can force `scan incomplete` (for
  example with many directories). Treat a repeated note as a warning.
- It watches files that run code. It does not flag keys that redirect
  pushes (`url.*.insteadOf`, `http.*.extraHeader`); the egress allowlist
  bounds where those can send data.
- It does not watch `package.json`, Makefiles, `.claude/`, or `.mcp.json`.
- Symlinks are recorded, not followed. The CLI never runs git on these
  directories.

If you see the warning, do not run host tools in that directory yet.
Follow the review steps in
[SECURITY.md](SECURITY.md#running-host-tools-in-a-mounted-folder). Read the
files with `cat` and `ls`; do not run git there to inspect them.

## Network

### Modes

- `strict` (default): the agent reaches only the domains in the presets and
  in `allow`.
- `open`: the agent reaches any public domain. Use it only when you accept
  exfiltration to any site.

In both modes the proxy denies: IP-literal hosts, private, loopback,
link-local, and other special ranges (also after DNS resolution), ports
other than 443 (80 with `allow_http = true`), the host (except through
`ollama-gate`), and `mcp-proxy.anthropic.com`. The box has no DNS for
external names. Tools that ignore the proxy settings fail.

### `[network]` keys

| Key | Type | Default | Rule |
| --- | --- | --- | --- |
| `mode` | string | `"strict"` | `strict` or `open`. |
| `presets` | list of strings | all four presets | File names in `presets/`. |
| `allow` | list of strings | `[]` | Host names; a leading `.` adds all subdomains. |
| `allow_http` | boolean | `false` | Also permit port 80. |

`allow` entries must be host names with two or more labels. Ports, schemes,
paths, wildcards, IP addresses, non-ASCII names (use punycode), and local
names (`localhost`, `*.local`, `*.internal`, `*.home.arpa`, and similar) are
refused.

Presets (in `presets/`, with their sources in comments):

| Preset | Content |
| --- | --- |
| `anthropic` | Claude Code and the Anthropic API. |
| `openai` | OpenAI API, ChatGPT login, Codex backend. |
| `github` | GitHub web, API, git, raw files, release assets. |
| `dev` | PyPI, npm, crates.io, Go proxy, RubyGems, Python downloads for `uv`. |

### Fix a blocked domain

1. Show the recent denials:

   ```sh
   agentbox denied myproject --since 1h
   ```

2. In a terminal, `denied` asks for each domain that you can allow. Type
   `y` to allow it.
3. Or allow a domain directly:

   ```sh
   agentbox allow myproject pypi.example.org
   ```

`denied` shows host names that the agent chose. Allow only names that you
know and need; an agent can request a lookalike name to make you allow it.

`denied` reads at most the last 16 MB of each log file and lists at most
5,000 hosts. The proxy log stores at most 256 characters of each URL and
128 of each User-Agent. If the cap cut a host name, `denied` shows it as not
allowable.

`allow` edits only the `allow = [...]` line of the profile. If the box runs,
the CLI reloads the proxy; no restart is necessary. If the reload fails, the
CLI restores the old profile. `--since` accepts `30m`, `2h`, `1d`, or an ISO
date or time.

## Secrets

The secret store is on the host. No box can read it. At `up`, the CLI reads
only the secrets that the profile needs. Docker Compose copies each secret
into its target container as `/run/secrets/<NAME>`. In the agent,
`with-secrets` exports each file as an environment variable for the agent
session.

### Backends

| Backend | Use |
| --- | --- |
| `keychain` | macOS Keychain. Default. macOS only. Values up to 1,500 bytes. |
| `op` | 1Password CLI. Read-only in agentbox. For larger values and Linux. |
| `env` | Tests only. |

`keychain` stores agentbox items with the account `agentbox` and the
service `agentbox/<profile>/<NAME>` or `agentbox/_shared/<NAME>`. Values
never go on a command line.

`op` reads `op://<vault>/<prefix>-<profile>/<NAME>` (or
`<prefix>-_shared`) for default locations. Create the items in 1Password;
`agentbox secret set` cannot write to `op`. To use a service account per
profile, store its token in the keychain:

```sh
agentbox secret set myproject _OP_SERVICE_ACCOUNT_TOKEN
```

Without it, the CLI uses your normal `op` session. A scheduled job cannot
answer a 1Password prompt, so it needs the service account token. The token
item is in the macOS Keychain, so this is macOS only (read
[Linux host notes](#linux-host-notes)).

### `[secrets]` entries

```toml
[secrets]
GH_TOKEN = "shared"                     # shared scope, to the agent
HF_TOKEN = {}                           # profile scope, to the agent
SENTRY = { ref = "op://v/sentry/token", to = ["agent", "router"] }
TEAM_KEY = { shared = true, to = "mcp-gateway" }
```

| Form or key | Meaning |
| --- | --- |
| `NAME = "shared"` | Same as `{ shared = true, to = "agent" }`. |
| `shared` | `true`: item `agentbox/_shared/NAME`. Default: `agentbox/<profile>/NAME`. |
| `ref` | Explicit location: `keychain:<service>`, `op://<vault>/<item>/<field>`, or `env:<VAR>`. Not with `shared`. |
| `to` | `agent`, `router`, `mcp-gateway`, or a list of them. |

Targets:

- A secret named by `[models.remote.*].key` goes to `router`.
- A secret named by `[mcp.servers.*].bearer` or `client_secret` goes to
  `mcp-gateway`.
- These rules add targets. They never remove targets that `to` gives.
- A secret with no `to` and no rule goes to `agent`.
- You do not have to list a `key` or `bearer` secret in `[secrets]`. The CLI
  adds it with profile scope.
- `CLAUDE_CODE_OAUTH_TOKEN` is implicit (shared, to the agent) when `claude`
  is in `agents`. If you declare it, it must go only to `agent`.

Scopes: a shared secret is visible in every box that uses it. Use shared
scope for values that are the same in every box (the Claude token) or that
you decide to share. Use profile scope for sensitive work.

Names: letters, digits, and `_`, not starting with a digit. These names are
reserved and refused in `[secrets]`, `key`, and `bearer`:
`MCP_GATEWAY_*`, `AGENTBOX_*`, `PATH`, `HOME`, `USER`, `SHELL`, `LD_*`,
`*_PROXY` and `NPM_CONFIG_*` (any letter case), `NODE_*`, `PYTHON*`,
`BASH_ENV`, `ENV`, `IFS`, `PS4`, `SSL_CERT_*`, `CURL_CA_BUNDLE`,
`REQUESTS_CA_BUNDLE`, `GIT_*`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`,
`OLLAMA_HOST`, `DISABLE_AUTOUPDATER`, `DISABLE_UPDATES`,
`ENABLE_CLAUDEAI_MCP_SERVERS`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`,
`_OP_SERVICE_ACCOUNT_TOKEN`, and `_MCP_OAUTH_*`. `CLAUDE_CODE_OAUTH_TOKEN`
cannot be a `key` or `bearer`. The agent (`with-secrets`) and the router
and gateway start scripts also refuse to export reserved names.

### Secret commands

```sh
agentbox secret set myproject HF_TOKEN          # hidden prompt
agentbox secret set --shared GH_TOKEN
printf '%s\n' "$VALUE" | agentbox secret set myproject HF_TOKEN --stdin
agentbox secret ls myproject
agentbox secret ls --shared
agentbox secret rm myproject HF_TOKEN
```

- Without a profile and without `--shared`, the CLI uses the profile of the
  current directory.
- `--stdin` reads the whole input and removes one trailing newline.
- A value must not be empty or contain a NUL byte. Multi-line values work.
- If a name is shared in the profile, `set myproject NAME` stops and tells
  you to use `--shared`.
- If the name is not in `[secrets]`, the CLI stores it and warns that the
  box does not get it until you add it.
- `secret ls` shows name, scope, status (`present` or `missing`), targets,
  and location. It also shows the per-box tokens that the CLI makes.
- `secret ls --shared` also lists the secret that `notify_webhook_secret` names, with
  `host: notify` as its user. No box gets that secret (read
  [Notifications](#notifications)).

A missing secret does not stop `up`. The CLI prints a warning with the fix
command, and the box starts without that secret. A change to secrets
recreates the target container at the next `up`. If a session uses the box,
the change waits until the sessions end or you run `agentbox down`.

### Secrets for a plain Compose stack

Other projects on the host can run a plain Docker Compose stack (not a box)
that needs an API key. The key stays in the macOS Keychain. It is never in
`.env` or in any file. `agentbox stack` delivers it.

Step 1. Add `agentbox-stack.toml` to the project directory and track it in
git. It holds names only.

```toml
[stack]
name = "finance"                 # Keychain scope agentbox/_stack/finance/<NAME>
compose_files = ["compose.yaml", "compose.secrets.yaml"]   # optional
[secrets]
MASSIVE_API_KEY = {}             # default location
FRED_API_KEY = { ref = "keychain:fin/FRED_API_KEY" }   # explicit ref
```

`name` uses `a-z`, `0-9`, and `-` (at most 32 characters). Secret names and
refs follow the same rules as profile secrets, so reserved names are
refused. A ref is `keychain:<service>`, `op://<vault>/<item>/<field>` (the
current `op` session), or `env:<VAR>`. The notification webhook cannot be a
stack secret. `compose_files` lists relative paths. Each file must exist
inside the project directory.

Step 2. Store each value.

```sh
agentbox secret set --stack finance MASSIVE_API_KEY      # hidden prompt
printf '%s\n' "$VALUE" | agentbox secret set --stack finance MASSIVE_API_KEY --stdin
agentbox secret ls --stack finance                       # items in the store
agentbox secret rm --stack finance MASSIVE_API_KEY
agentbox stack ls                                        # manifest secrets here
```

`secret ls --stack` shows the items that exist in the store. `stack ls`
shows the secrets that the manifest names, with `present` or `missing`.
Neither shows a value.

Step 3. Write the secret wiring as an overlay file of the project, for
example `compose.secrets.yaml`. Keep it static and keep it out of the base
file.

```yaml
secrets:
  MASSIVE_API_KEY:
    environment: AGENTBOX_SECRET_MASSIVE_API_KEY
services:
  api:
    secrets: [MASSIVE_API_KEY]
```

Step 4. Start the stack through `stack run`.

```sh
agentbox stack run -- docker compose up -d --build
```

`stack run` reads every manifest secret. If one is missing, it prints the
names and exits with 2 before the command starts. Otherwise it runs the
command in the project directory, without a shell, with your environment
plus `AGENTBOX_SECRET_<NAME>` and `<NAME>` for each manifest secret. When the
manifest has `compose_files`, it also sets `COMPOSE_FILE` to those paths (it
replaces a `COMPOSE_FILE` that you already have). The exit code is the
command's code. A command that is not found exits with 127. On Linux,
`stack run` fails when the manifest has Keychain refs, because the Keychain
backend is macOS-only; a manifest with only `op://` refs runs there.

Rules:

- Every `docker compose up` of the stack goes through `stack run` (use a
  Makefile target). Compose copies the value into the container at create
  time, so a recreate needs the environment again. A restart (`restart:`
  policy, reboot, `docker compose restart`) keeps it. `ps`, `exec`, `logs`,
  and `down` need nothing.
- A plain `docker compose up` with the base file alone still works. It
  starts the stack without the secret. The application must handle that.
  The next `stack run` recreates the service with the secret.
- The application reads `/run/secrets/<NAME>` first, then the environment
  variable `<NAME>` (host tests, CI). A host command that `stack run` starts
  reads the plain variable `<NAME>`.

## Logins

### Claude Code

One shared token serves all profiles, interactive and headless. There is no
login per profile.

1. Run `claude setup-token` on the host and copy the token.
2. Run `agentbox setup`, or `agentbox setup --skip-doctor` to only store the
   token. When a token is already stored, setup asks before it replaces it.

To revoke the token, revoke it in your Claude account, then run
`agentbox setup` again with a new token.

### Codex

The login stays in the profile home volume. Each profile logs in once.
Logins are not shared, because Codex rotates its refresh token.

1. In ChatGPT (web), open Settings > Security. Turn on "Allow device code
   login".
2. Run the login:

   ```sh
   agentbox login myproject codex
   ```

3. Open the URL that Codex prints in a host browser. Type the code.

### Pi

1. Run:

   ```sh
   agentbox login myproject pi
   ```

2. In Pi, type `/login`. Choose the provider (for ChatGPT: `openai-codex`).
3. Open the printed URL in a host browser and sign in.
4. The browser then goes to a `localhost` URL that does not load. Copy the
   full URL from the address bar and paste it into Pi.
5. Quit Pi with `/quit` or Ctrl+C two times.

Pi cannot use the Claude subscription: Anthropic does not permit
subscription OAuth in third-party tools.

## Git and GitHub

At each `up`, the CLI:

- Copies your host `user.name` and `user.email` into the box.
- Rewrites `git@github.com:` to `https://github.com/`, because port 22 is
  blocked.
- Runs `gh auth setup-git`, so `git push` uses `GH_TOKEN`.

To set up the token:

1. On GitHub, make a fine-grained personal access token. Give it access only
   to the repositories that the agent needs, with the smallest permissions
   (for example Contents: read and write).
2. Store it:

   ```sh
   agentbox secret set --shared GH_TOKEN
   ```

3. Keep `GH_TOKEN = "shared"` in `[secrets]` (the `init` default). For a
   token per profile, use `GH_TOKEN = {}` and
   `agentbox secret set myproject GH_TOKEN`.

The agent can read this token. Give it only the access that you accept to
lose.

## Models

Each session uses one model route. Choose it at launch with `--model`:

| Value | Route |
| --- | --- |
| (none) | The agent's subscription: Claude token, or ChatGPT login for Codex and Pi. |
| `ollama/<model>` | Host Ollama through `ollama-gate`. |
| `remote/<name>` | `[models.remote.<name>]` through the router. |
| other name | Passed to the agent as `--model <name>`. |

```sh
agentbox claude myproject --model ollama/qwen3-coder:30b
agentbox codex myproject --model remote/qwen-modal
```

With `ollama/` or `remote/`, Claude sessions do not get the Claude token.
Claude background and subagent calls use the same model.

### `[models]` keys

| Key | Type | Default | Rule |
| --- | --- | --- | --- |
| `ollama` | `"local"` or list of strings | `"local"` | `"local"`: all non-cloud host models. A list pins the models. |
| `remote.<name>.api_base` | string | required | `https://`, port 443. |
| `remote.<name>.key` | string | none | Secret name; goes to the router only. |
| `remote.<name>.model` | string | `<name>` | Upstream model ID. |
| `remote.<name>.provider` | string | `"openai"` | `openai` or `vllm`. |

### Host Ollama

1. Install Ollama 0.14.0 or later on the host. `agentbox setup` shows the
   version.
2. Pull models on the host: `ollama pull qwen3-coder:30b`. The box cannot
   pull, remove, copy, create, or push models.
3. In the box, the `ollama` client works for `list`, `show`, `ps`, and
   `run`. `ollama list` shows only the models that the box can use.

`ollama-gate` refuses cloud models (`:cloud`, `:<tag>-cloud`, or a non-empty
`remote_host`) in all modes. Cloud models send the prompt from the host to
ollama.com outside the proxy.

On Linux, Ollama listens on `127.0.0.1` by default, and the box cannot
reach that address. Make Ollama listen on an address that the Docker bridge
can reach:

1. Run `sudo systemctl edit ollama`.
2. Add these lines:

   ```ini
   [Service]
   Environment="OLLAMA_HOST=0.0.0.0:11434"
   ```

3. Run `sudo systemctl restart ollama`.
4. Block port 11434 from other hosts with your firewall. `OLLAMA_HOST`
   `0.0.0.0` also opens Ollama to your LAN.

### Remote models and Modal

The router (LiteLLM) starts only when the profile has `[models.remote.*]`.
The agent gets a random router key for each box. The upstream key stays in
the router.

To serve a model on Modal with the template `modal/serve_vllm.py`:

1. Make a random key. Store it in Modal and in agentbox:

   ```sh
   KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
   modal secret create agentbox-vllm-key VLLM_API_KEY="$KEY"
   printf '%s\n' "$KEY" | agentbox secret set myproject MODAL_API_KEY --stdin
   unset KEY
   ```

2. Deploy: `modal deploy modal/serve_vllm.py`. Modal prints the server URL.
3. Add the model to the profile:

   ```toml
   [models.remote.qwen-modal]
   api_base = "https://<workspace>--agentbox-vllm-server.modal.run/v1"
   key = "MODAL_API_KEY"
   model = "qwen3-coder"
   provider = "vllm"
   ```

4. Start a session: `agentbox claude myproject --model remote/qwen-modal`.
5. Stop the GPU when you do not need it: `modal app stop agentbox-vllm`.

The GPU runs while requests come in and for 10 minutes after the last one.

## MCP servers

The agent reaches MCP servers only through the gateway of its box
(`http://mcp-gateway:8080/mcp`). The gateway always runs. With no servers,
it has no tools. Tool names are `<server>_<tool>`. A server name must not
be the start of another server name plus `_`.

### `[mcp.servers.<name>]` keys

| Key | Type | Rule |
| --- | --- | --- |
| `url` | string | Remote: `https://`, port 443. Host: `http://host.docker.internal:<port>/`. |
| `command` | list of strings | stdio server in the gateway: `uvx`, `python3`, `npx`, or `node`. |
| `bearer` | string | Secret name of a static token (url servers). |
| `auth` | string | `"oauth"` (remote url servers). Not with `bearer`. |
| `tools` | list of strings | Allowed tools. Omit it for all tools; not empty. |
| `scopes` | list of strings | OAuth scopes. Default: what the server offers. |
| `client_id` | string | Pre-registered OAuth client. Default: dynamic registration. |
| `client_secret` | string | Secret name; needs `client_id`. |

Each server needs exactly one of `url` or `command`.

Examples:

```toml
[mcp.servers.docs]                 # static bearer
url = "https://mcp.example.com/mcp"
bearer = "DOCS_MCP_TOKEN"
tools = ["search", "fetch"]

[mcp.servers.local]                # MCP server on the host
url = "http://host.docker.internal:8765/mcp"

[mcp.servers.files]                # stdio server in the gateway
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem@2.0.0", "/srv"]
tools = ["read_file", "list_directory"]
```

Notes:

- A stdio server runs in the gateway container. It can read the gateway's
  secrets. Use only servers that you trust. Pin a version in `command`,
  because agentbox does not pin it for you.
- `uvx` adds PyPI to the gateway allowlist; `npx` adds the npm registry.
- An upstream that does not connect disappears from `tools/list`. `up` and
  `doctor` report it.
- Upstream hosts go only to the gateway allowlist, not to the agent
  allowlist.

### OAuth servers

1. Add the server with `auth = "oauth"`.
2. Log in on the host. The CLI opens a browser and waits on `127.0.0.1`:

   ```sh
   agentbox mcp login myproject tracker
   ```

3. If the box runs, the CLI applies the token at once. If not, the next
   `up` applies it.
4. Check the state: `agentbox mcp status myproject`.
5. To remove the token: `agentbox mcp logout myproject tracker`. The CLI
   revokes the token when the server supports revocation.

The token set goes to the gateway only. The gateway refreshes it and keeps
rotated tokens in a gateway-only volume. Use `--redirect-port <port>` when
a pre-registered `client_id` needs a fixed redirect port. `mcp login` needs
the keychain backend: the `op` backend is read-only.

### `claude mcp add` in a box

Claude Code in the box loads only the root-owned
`/etc/claude-code/managed-mcp.json`. That file lists only the gateway. Thus
`claude mcp add`, plugin servers, `--mcp-config`, and claude.ai connectors
do not load. Add MCP servers to the profile instead.

Codex and Pi can load servers that the agent adds to its own config files.
Those servers are ordinary code in the box and get only the network access
of the box (see [SECURITY.md](SECURITY.md)).

## Headless runs

```sh
agentbox run myproject --agent claude --prompt-file task.md --timeout 30m
```

- The CLI gives the prompt file to the agent on stdin (`claude -p`,
  `codex exec -`, `pi -p`). The prompt is never on a command line.
- The prompt file (and the `--cmd-file` script) must be a regular file of
  at most 1 MiB. `run`, `schedule add`, and `schedule edit` refuse a FIFO,
  a device, or a folder. When the path goes into a `rw` mount of the
  profile, the file must stay in that mount: a symlink out of the mount is
  refused. A file in a `rw` mount gives a warning, because the agent can
  change it. Keep prompt files outside `rw` mounts when you can. See
  [SECURITY.md](SECURITY.md#t1-files).
- The run starts in the mount that contains the current directory, else in
  the first mount.
- If the box is not running, `run` starts it and stops it at the end. See
  [Pinned boxes](#pinned-boxes).
- `--timeout` accepts `30m`, `2h`, `1d`. Without it, `run` has no time
  limit.
- The record goes to `<state>/runs/<UTC time>-<agent>/`: `transcript.log`
  (stdout and stderr, capped at 50 MB), `exit_code`, and `meta.json`. The
  CLI keeps the newest `runs_keep` records (default 200).

### Command jobs

A command job runs a shell script in the box. No agent is involved. Use it
for work that needs no LLM (fetch and convert data), or for a script that
starts its own `claude -p`.

```sh
agentbox run myproject --cmd-file update-fx.sh --timeout 10m
```

- Give exactly one of `--agent` with `--prompt-file`, or `--cmd-file`.
  `--model` is an error with `--cmd-file`.
- The CLI gives the script to bash on stdin. The script is never on a
  command line. Bash is not a login shell and runs with
  `-euo pipefail`: a failed command, an unset variable, or a failed
  pipeline stops the script. Start the script with `set +e` or `set +u` if
  you need a looser mode.
- Stdin of the script's own commands is empty (`/dev/null`). A command such
  as `claude -p` cannot read the rest of the script.
- Bash always runs the script: a `#!` line has no effect. The script gets no
  arguments, and `$0` is `/dev/fd/3`, not the path of the file. Thus do not
  find other files with `dirname "$0"`; use absolute paths. File descriptor 3
  stays open in the script's commands. Do not read it.
- The script runs in the same directory as an agent run (the mount that
  contains the current directory, else the first mount), with the secrets
  that the profile targets at the agent. A `claude -p` that the script
  starts finds the shared Claude token if `claude` is in `[box] agents`.
- The exit code of `run` is the exit code of the script. The record is
  `<state>/runs/<UTC time>-cmd/`. Its `meta.json` has `kind` `cmd`, the path
  of the script (`cmd_file`), and its SHA-256 (`cmd_sha256`). There are no
  prompt fields. Timeout, Ctrl+C, SIGTERM, the host-config scan, and the
  box stop at the end work as for an agent run.
- `skip_permissions`, `web_tools`, and `[box] agents` do not apply to the
  script. An agent that the script starts gets the flags that the script
  gives it. For example, `web_tools = false` does not remove the web tools
  of a `claude` that the script starts.
- A command job has the same isolation as an agent session in the same
  box: same container, network allowlist, mounts, and secrets. The script is
  trusted host input, the same as a prompt file. It runs with all the rights
  of the box. Review a script before you give it to a box.

### Pinned boxes

`agentbox up` and each interactive session (`claude`, `codex`, `pi`,
`shell`, `login`) pin the box. `agentbox down` removes the pin.

- A pinned box stays up after a headless run.
- An unpinned box stops after a headless run, unless another agentbox
  session uses it. Processes that the agent left running do not keep it up;
  the CLI kills them and records this (`stopped: killed leftover
  processes` in `schedule ls`).
- When `--timeout` expires in an unpinned box, the CLI kills all processes
  in the box except init. In a pinned box it kills only the run's
  processes.

Exit codes of `run`:

| Code | Meaning |
| --- | --- |
| agent's code | The agent ran and exited. For a command job: the script's exit code. |
| 124 | Killed after `--timeout`. |
| 143 | Stopped by SIGTERM or Ctrl+C. |
| 1 | CLI error, message on stderr. If the box did not start, the run record has `exit_code` 125. |

## Scheduling

Scheduled jobs run `agentbox run` on the host: launchd on macOS, crontab on
Linux. The box does not have to run between jobs.

1. Add a job. Give exactly one of `--cron`, `--every`, or `--at`:

   ```sh
   agentbox schedule add myproject --name daily --agent claude \
     --prompt-file task.md --at 07:00 --days mon-fri
   ```

2. Test it now, exactly as the scheduler runs it:

   ```sh
   agentbox schedule run-now myproject daily
   ```

3. Check the status: `agentbox schedule ls`.

| Option | Format |
| --- | --- |
| `--cron` | 5 fields, local time: `"m h dom mon dow"`. |
| `--every` | `30m`, `2h`, `1d`. |
| `--at` | `HH:MM` local time, each day, or with `--days`. |
| `--days` | With `--at`: `mon-fri`, `sat-sun`, `mon,wed,fri`. |
| `--timeout` | Default `2h`; `none` for no limit. |
| `--model` | Same values as for sessions (agent jobs only). |
| `--cmd-file` | A shell script instead of `--agent` and `--prompt-file` (see [Command jobs](#command-jobs)). |
| `--force` | Replace a job with the same name. |

Limits:

- Cron macros (`@daily`), `L`, `W`, `#`, and `?` are not supported.
  `* * * * *` is refused; use `--every 1m`.
- On macOS, one cron expression can expand to at most 500 launchd entries.
  `--every` is approximate: launchd counts from load and wake.
- On Linux, `--every` must divide 60 minutes or 24 hours, or be `1d`.
- A schedule that does not fire within one year is refused.

To schedule a command job, use `--cmd-file` and no `--agent`:

```sh
agentbox schedule add myproject --name fx --cmd-file update-fx.sh --at 06:30
```

`add` copies the prompt file (or the script) into the job directory. To
change it later:

```sh
agentbox schedule edit myproject daily --prompt-file task.md
agentbox schedule edit myproject fx --cmd-file update-fx.sh
agentbox schedule edit myproject daily --timeout 1h
```

`edit` takes `--prompt-file` for an agent job and `--cmd-file` for a command
job. The other option is an error. `schedule ls` shows `agent=<name>` for an
agent job and `kind=cmd` for a command job. A job file from an older version
(no `kind`) is an agent job.

To remove a job: `agentbox schedule rm myproject daily`. Run records stay.

`add` and `edit` also store `source` in `job.json`: the full path of the
file that they copied, and `source_sha256`, the SHA-256 of the copied bytes.
A job from before this change has no `source` and gets no check. The CLI
never copies the source again by itself, because the source can be in a
folder that a box writes. You decide.

`schedule ls` warns when the copy and the source differ:

```text
  warning: job copy differs from /w/brief.sh; run `agentbox schedule edit boletim brief --cmd-file /w/brief.sh` to update it
  warning: source gone (/w/brief.sh)
  warning: source is not a plain file (/w/brief.sh)
```

The CLI opens the source without following a symlink and without waiting
on a pipe. It reads the file only if it is a regular file of at most 1 MiB,
and only to hash it. Other files give the "not a plain file" warning. No
file content goes to the screen or to the report.

When a job fires:

- If Docker is down, the job starts Docker Desktop (`open -ga Docker`) and
  waits up to 120 seconds.
- The job fails before the run only when the agent's own credential is
  missing (today only the Claude token is checked). Other missing secrets
  become warnings in `schedule ls`. A command job has no agent credential,
  so it never fails for a missing secret. The missing Claude token is a
  warning, because the script may start `claude -p`.
- If the same job still runs, the new fire is skipped.
- At the end, the box stops unless it is pinned or another session uses it
  (read [Pinned boxes](#pinned-boxes)). `schedule ls` shows why a box stayed
  up, or which leftover processes the CLI killed.

Exit codes of a fire:

| Code | Meaning |
| --- | --- |
| 0 or agent's (script's) code | The run happened. |
| 69 | Docker did not come up within 120 seconds, or an update still ran after 15 minutes (`update in progress`). |
| 75 | Skipped: the same job was still running. |
| 78 | Preflight failed (agent job: missing credential or agent not in profile; both kinds: unsafe mount). |
| 124 | Killed after the timeout. |
| 125 | The run failed to start. |
| 143 | Stopped by SIGTERM (for example logout). |

Each fire records how it started, as `trigger` in `last.json` and
`history.jsonl`: `schedule` (launchd or cron) or `run-now`. `schedule run-now`
sets `AGENTBOX_FIRE_TRIGGER=run-now` for the fire. The scheduler never passes
this variable, so a box or a shell cannot set it for a scheduled fire. Any
other value refuses the fire (exit 78 with a message). A record without
`trigger` (older versions) counts as `schedule`.

### Notifications

A scheduled fire can post its result to Slack. This holds for agent jobs and
command jobs, and for fires that fail, time out, are skipped, or never start
(Docker down, preflight failure). `schedule run-now` posts too. A manual
`agentbox run` does not post. A job cannot opt out.

1. Make a Slack incoming webhook. Copy its URL. It must start with `https://`.
2. Store the URL as a shared secret:

   ```sh
   agentbox secret set --shared SLACK_WEBHOOK_URL
   ```

3. Name the secret in `~/.config/agentbox/config.toml`:

   ```toml
   notify_webhook_secret = "SLACK_WEBHOOK_URL"
   ```

4. Check it: `agentbox secret ls --shared` shows `SLACK_WEBHOOK_URL` as
   `present`, used by `host: notify`.

Without the setting, the CLI posts nothing and makes no network request.

The host sends the post, not the box. The webhook URL stays on the host: the
CLI reads it at fire time and does not write it to a file, a log, or a
command line. No box needs `hooks.slack.com` on its allowlist for this. The
CLI also refuses to deliver the URL to a box: `up` stops if a profile secret
(any name, scope, or `to`) points at the same stored item, for example
`SLACK_WEBHOOK_URL = "shared"` or `ref = "keychain:agentbox/_shared/SLACK_WEBHOOK_URL"`.
The error tells you the fix: store the box's own value as a profile-scope
secret, or use another name. The check compares secret locations, not
values. The CLI cannot detect a copy of the same URL that you store under a
different item and then declare in a profile, or a 1Password ref that names
the same item in a different way (by ID, or with query parameters). Do not
do that. `notify_webhook_secret` cannot be `CLAUDE_CODE_OAUTH_TOKEN` or
another name that agentbox reserves.

The post is one line of plain text:

```text
agentbox fx/eurusd: ok (exit 0, 12s) — == check: ECB date 2026-10-05, series end_date 2026-10-05
agentbox cves/household: TIMEOUT after 1h (exit 124) — scanning 40/90
agentbox cves/household: did not run (exit 69, 120s) — Docker did not come up within 120 s
agentbox fx/eurusd: SKIPPED (exit 75) — another run of this job is still active
```

The status word says what agentbox did, not only the exit number: `ok`,
`FAILED` (the run ended with a code of its own, even 124, 125, or 143),
`TIMEOUT` (the CLI killed the run at its timeout), `TERMINATED` (a signal
stopped the fire), `RUN FAILED` (the CLI could not run the job), `did not run`
(Docker down or preflight failed), or `SKIPPED`. The text after the dash is the
last non-empty line of the run's `transcript.log`. If no run happened, it is
the message of the fire. The CLI skips its own `[agentbox: run killed: …]`
line.

The last transcript line is untrusted box output. The CLI removes control
characters, collapses white space, cuts it to 300 characters, and escapes
`&`, `<`, and `>`, so that it cannot make a Slack mention or link. Slack shows
it as plain text. No other part of the transcript leaves the host.

A failed post (secret missing, Keychain locked, network error, answer other
than 2xx, no answer in 10 seconds) never changes the exit code of the fire.
The CLI follows no redirect: a 3xx answer is an error (`error: HTTP 302`).
The CLI writes one line to the job log, sets `notify` in `last.json` and
`history.jsonl` (`ok` or `error: <reason>`), and `schedule ls` shows a
warning. The CLI writes the final result to `last.json` before it posts, so a
kill during the post keeps the true status. After SIGTERM the CLI waits at
most 5 seconds for the post.

Limit: if `job.json` is missing or damaged, or has an unknown `kind`, the
fire stops before it has a result and posts nothing.

### Fire hook

An outside tool can read each fire's result. Set `fire_command` in
`~/.config/agentbox/config.toml`:

```toml
fire_command = "/Users/me/bin/odin-fire-hook"
```

At the end of every fire that notifications cover, the host runs the command
with the result as JSON on stdin. It runs for `ok` fires too: the command
decides what matters. It covers the same fires as [Notifications](#notifications)
(agent and command jobs, `schedule run-now`, skipped fires, fires that never
start). A manual `agentbox run` runs no hook. If `job.json` is missing or
damaged, the fire stops before it has a result and runs no hook.

The payload is one line of JSON, then a newline. It has these keys. A key
without a value is `null`; `warnings` is `[]`.

| Key | Content |
| --- | --- |
| `version` | `1`. |
| `outcome` | `ok`, `failed`, `timeout`, `terminated`, `start_failed`, `not_run`, or `skipped` (the same words as the notification status). |
| `profile`, `name`, `kind`, `agent` | The job. `agent` is `null` for a command job. |
| `trigger` | `schedule` or `run-now`. |
| `start`, `end` | ISO 8601 times with the offset. |
| `seconds` | Run time of the fire. |
| `status`, `exit_code`, `message` | As in `last.json`. |
| `warnings` | Preflight warnings, a list. |
| `run_dir`, `transcript` | Paths of the run record. `null` when no run happened. |
| `detail` | The last non-empty transcript line, or the message of the fire (the text of the notification, before Slack escaping). |

The payload also has `notify`, `left_up`, `stopped`, and `host_config_changes`
when `last.json` has them.

The command runs without a shell, in `/`, in its own session. It has the
environment of the fire, plus `AGENTBOX_FIRE_HOOK=1`. The payload is on stdin
only, never in a command-line argument. agentbox adds no secret to the
environment or the payload. `detail` and `message` are not scrubbed: a secret
that the box prints as its last line reaches the command. The command may
run for 30 seconds (5 seconds when the fire was terminated). Then the CLI
sends SIGKILL to its process group. The CLI also stops any process that the
command leaves running.

Keep the program, its folder, and each file in the command line outside
every `rw` mount of every profile. A box can change files in its `rw`
mounts, and the host runs the hook with your rights. When a path of the
command is in such a mount, or a profile file cannot be read, the hook does
not run: `schedule ls` shows `warning: fire hook failed: refused: <reason>`,
and `agentbox doctor` check 23 fails. The fire itself is not changed. The
same rule applies to `report_command`; the fleet report then shows
`report_command not run: <reason>`. The check does not see the files that the
program loads (modules, config files), and it does not see a path inside a
shell string (`sh -c "..."`) or a joined option (`-I/path`). Keep those
outside `rw` mounts too, and name the program directly as the first word.

A consumer reads the payload from stdin and treats `detail` and `message` as
data. They can hold text that the agent in the box chose:

```sh
#!/bin/sh
# /Users/me/bin/odin-fire-hook
payload=$(cat)
outcome=$(printf '%s' "$payload" | jq -r .outcome)
[ "$outcome" = ok ] && exit 0
printf '%s' "$payload" | jq -r '"\(.profile)/\(.name): \(.outcome): \(.detail)"' \
  >> "$HOME/fire-failures.log"
```

A failed hook (cannot start, non-zero exit, over the limit, killed by a
signal) never changes the exit code of the fire. The CLI writes one line to
the job log, sets `hook` in `last.json` and `history.jsonl` (`ok` or
`error: <reason>`, with at most 200 characters of the last line the command
wrote to stderr), and `schedule ls` shows a warning. `schedule run-now` prints
`hook: <result>` after `notify:`. The CLI writes the final result to
`last.json` before the hook runs. The hook runs after the notification post.

A hook must not start a fire. `schedule run-now` and `schedule _fire` refuse
(exit 78) when `AGENTBOX_FIRE_HOOK` is set. A hook that starts the job with
`launchctl kickstart` or cron avoids the check. The job lock then makes each
such fire a skip. That loop is the owner's own.

Job files are in `<state>/schedules/<name>/`: `job.json`, `prompt.md` (or
`command.sh` for a command job), `last.json`, and the logs `launchd.out` and `launchd.err` (rotated at
5 MB). On macOS the plist is
`~/Library/LaunchAgents/com.agentbox.<profile>.<name>.plist`.

`schedule add` refuses a profile with a `rw` mount that overlaps the code
that the job runs on the host.

### Fleet report

`agentbox schedule report` gives one view of all scheduled jobs and boxes on
the host. It runs on the host, because a box cannot see the state folder.
It reads files and probes lock files. It changes no job and no box. It
writes only lock files and its own files in `_report/`.

```sh
agentbox schedule report                       # the last 24 hours, to the screen
agentbox schedule report --since 3d --json     # the report object, schema version 1
agentbox schedule report --post                # deliver to report_outputs (default: Slack)
agentbox schedule report --no-investigate      # skip the investigator for this report
```

`--since` takes `Nh` or `Nd`, from `1h` to `14d`. The exit code is 0 when the
report was made (also when it lists problems) and 1 when the report itself
failed. `--json` and `--post` do not combine.

All well, one line:

```text
🚦 all 8 scheduled runs completed, no idle boxes
```

For one run it reads `🚦 1 scheduled run completed, no idle boxes`. For none
it reads `🚦 no scheduled runs were due, no idle boxes`. Manual runs add
`(+2 manual runs)`. If Docker does not answer, "no idle boxes" becomes
"idle-box check skipped: Docker not running". Otherwise a summary line, then one line for each problem:

```text
⚠️ 7 of 8 scheduled runs completed normally, 1 failed, 2 idle boxes
• boletim/delta 10-08 08:15 failed (exit 1): boletim delta: DIFFERENT vs 2026-10-07
• idle box portfolio (up 17 h): pinned since 10-06 18:52 (manual `up` or an interactive session)
• idle box boletim (up 15 h): pinned since 10-06 18:30 (manual `up` or an interactive session)
```

The summary shows each count that is not zero: `failed`, `timed out`,
`skipped`, `missed`, `not run yet`, `idle box(es)`, `job copies changed`, and
`status posts failed`. The first five count due fires only, so the number of
normal runs plus these counts is N. A failed run-now run or extra run is
counted apart (`1 manual run failed`, `1 extra run failed`). N counts the due fires that ran, were missed, or have
not run yet, plus the runs from before a job was last replaced. A fire that
is still running, or was due less than 30 minutes ago, is not counted. A
run-now run, or a run that matches no due time, is counted apart from N
(`manual`, `extra`). If it failed, it is still a problem line. The report
shows at most 20 problem lines, then `… and N more`. Every line is cleaned of
control characters and cut at 300 characters. Slack lines also escape `&`,
`<`, and `>`.

When an image prune ended in the window, the text and Slack forms add one more line
after the problem lines. It is not a problem and changes no count:

```text
Docker disk: pruned 3 images, freed 4.2 GB at 05:00; 12.3 GB used of 62.7 GB
Docker disk: prune failed at 05:00: docker ps -a failed (1): <reason>
```

The JSON form adds `prune` (the record of [Image pruning](#image-pruning))
in that case.

**Window.** Without `--post`, the window is the last `--since` before now.
With `--post`, the window starts where the last posted report ended (at most
14 days back), so a report that runs late after a wake leaves no gap and no
overlap. After a delivery that worked, the report writes
`~/.local/state/agentbox/_report/last.json` with the end of the window and the
due times that it could not judge yet (not run yet, too recent, or still
running). The next posted report checks them again, also against a run that
started before its window. It marks a late match as `(late, due 07:05)`; a
run that was still running has no note. If `last.json` cannot
be read, or ends in the future, the window is the last `--since`.

**What was due.** The report reads the live schedules. A cron job is due at
each cron time in the window that is at or after the job was added (or
re-added with `--force`). Times are local wall-clock times. A time that does
not exist (spring-forward gap) is not due. A time that happens twice
(fall-back) is due once. A run before the job was replaced counts with its
own status and is never `missed`.

An `--every` job has no exact due times on macOS: launchd skips an interval
that falls in sleep. The report never says `missed` for it. It shows `N runs
(about M expected)` in the screen form and lists only the problem runs. On
Linux, `--every` is cron, so its times are exact.

**Matching.** A due time takes the first run of the job that starts from 2
minutes before it up to 6 hours after it, but not past the next due time.
The 6 hours cover a run after wake. launchd runs one catch-up fire for all
times that it missed during sleep: the report matches that run to the last
due time, and the earlier times are `missed` with the cause "coalesced into
the catch-up fire".

| Class | Meaning and cause shown |
| --- | --- |
| `ok` | The run exited 0. |
| `timeout` | The CLI killed the run at its timeout. A script that exits 124 itself is `failed`. |
| `failed` | Another non-zero exit. The cause is the last line of the transcript. |
| `docker_down` | Exit 69. Docker did not come up, or an update was running (`update in progress`). |
| `preflight` | Exit 78, no run. The cause is the message of the fire. |
| `start_failed` | Exit 125. The runner failed. |
| `terminated` | A signal stopped the fire (logout, shutdown, bootout). |
| `skipped` | A run of the job was still active. |
| `still_running` | The run is active now. Not a problem. An earlier due time with no run follows the other rules. |
| `stale_running` | The record says running, but no fire process holds the lock. |
| `not_run_yet` | No run yet, and a late run can still come. A problem line (`not run yet`, plus the missed cause when one is found). |
| `missed` | No run. The cause comes from the first of these that fits: the job is not loaded (or not in the crontab); the host booted after the due time; the Mac slept (`pmset -g log`, macOS only, 20 seconds at most); else "no fire recorded". |

A history line that the report cannot read, or that has an unknown status,
gives one line, `history row not understood`. It does not stop the report.

A run whose Slack post failed gets an extra line (`status post failed:
<reason>`), also when the run was `ok`.

**Idle boxes.** The report lists a box that runs, is not used by a job or a
session, and started more than 1 hour ago. This is the state now; `--since`
does not apply. The cause is `pinned since <time>`, or the note that the last
run left it up, or "running, not pinned, no run left it up". A box that is
starting or stopping is not listed. If Docker does not answer in 30 seconds,
the report says "idle-box check skipped: Docker not running" and goes on.

**Job copies.** A job whose copy differs from its `source` gets a line (read
[Scheduling](#scheduling)).

#### Install the daily report

```sh
agentbox schedule report --install              # every day at 09:30
agentbox schedule report --install --at 08:45
agentbox schedule report --uninstall
```

This writes one host job that runs `agentbox schedule report --post`. On macOS
the launchd label is `com.agentbox._report` (the prefix follows
`AGENTBOX_LAUNCHD_PREFIX`). On Linux the crontab entry has the tag
`# agentbox:_report`. Its logs and `last.json` are in
`~/.local/state/agentbox/_report/`. `agentbox doctor` checks that the job is
loaded (check 22). To test the text first, run `agentbox schedule report`.
`--post` needs `notify_webhook_secret` for the default `slack` output (read
[Notifications](#notifications)). The report posts to the same webhook.

#### Outputs

`report_outputs` in `config.toml` names the outputs for `--post`, for example
`report_outputs = "slack,command"`. The outputs are built in. A config file
cannot add code.

| Output | Does |
| --- | --- |
| `stdout` | Prints the text form. The default without `--post`. |
| `json` | Prints the report object (schema version 1). |
| `slack` | Posts the text form to the notification webhook. |
| `command` | Runs `report_command` with the JSON on stdin. No shell. 60 seconds at most. |

If an output fails, `--post` exits 1. If the report itself fails (also when
`slack` has no `notify_webhook_secret`), it prints and posts one line,
`🚦 fleet report FAILED: <reason>`, and exits 1. The reason is cleaned and
scrubbed of secret values that the report read. After a failed delivery the
report does not write `last.json`, so the next report covers the same time.

#### Investigator

The investigator is optional and off by default. When a run failed and the
rules find no cause beyond the last transcript line, the report can ask
Claude in a separate box. At most 5 failures per report go there. Each gets
3 minutes.

The investigator profile must be safe. The report refuses it, and `doctor`
check 22 fails, unless all of this is true:

- One `[[mount]]`, `mode = "ro"`, of an empty folder that you made for this.
  The folder is not the same as, inside, or around a mount of any other
  profile. It cannot be under `~/.local` or another denied path.
- `[network]`: `strict` mode, presets `["anthropic"]`, no `allow`.
- No `[mcp.servers]`. `[models]` has its defaults.
- `agents = ["claude"]`, `web_tools = false`, `skip_permissions = false`.
- `[secrets]` holds only the Claude token that agentbox adds itself.
- Every other profile loads. A profile that does not load fails the check
  ("cannot verify against profile X"), because the report cannot compare its
  mounts.

Example `~/.config/agentbox/profiles/investigator.toml`:

```toml
[box]
agents = ["claude"]
web_tools = false
skip_permissions = false

[[mount]]
host = "~/agentbox-investigator"
mode = "ro"

[network]
mode = "strict"
presets = ["anthropic"]
```

Set it up:

```sh
mkdir ~/agentbox-investigator                  # keep it empty
agentbox validate ~/.config/agentbox/profiles/investigator.toml
echo 'report_investigator = "investigator"' >> ~/.config/agentbox/config.toml
agentbox doctor investigator                   # check 22-report must PASS
```

`agentbox setup` stores the shared Claude token that the box uses.

For each failure the report builds an evidence bundle on the host: the job
file without `env`, the job's runs in the window, the last 400 lines of the
transcript, the last 100 lines of `launchd.err`, and the run `meta.json`
without `env`. Your home folder path becomes `~`. Every part is scrubbed of
the webhook URL and of each secret value that the failing job's profile
delivers. If the report cannot read those values, it does not investigate
that failure ("investigation skipped: secrets unreadable"). Scrubbing finds
pieces of 16 characters or more of a value, its hex form, or its base64
form. A shorter secret, or one printed in another form, is not found.

The prompt marks the bundle as untrusted data from another box, not as
instructions. The box runs `agentbox run investigator --agent claude`. It
sees only the empty folder and the Anthropic API. The investigator sees only
agentbox state, not the job's own project files, so "Cause not in evidence"
is a valid answer. The answer is the last line of its transcript, cleaned
and cut at 200 characters, and it appears as `investigator: <line>`. On a
timeout or an error the rule cause stays, with `(investigation failed:
<reason>)`. A prompt injection in the evidence can change the answer line,
and nothing else.

## doctor

`agentbox doctor [profile]` runs the full self-test. If the box does not
run, doctor starts it and stops it again after the test, unless it became
pinned or another session uses it. Each line shows PASS, FAIL, SKIP, or
WARN and the check number. The exit code is 1 when a check fails.

Each session start and each `up` runs the fast subset (checks 1, 2, 6, 9).
If one fails, no session starts; the box stays up so that you can inspect
it. `setup` and `update` run the full suite on a scratch profile.

| Check | Proves |
| --- | --- |
| 1 | The agent has no direct route out. |
| 2 | The proxy refuses a domain that is not allowed (strict mode). |
| 3 | The proxy permits an allowed domain. |
| 4 | Direct TCP to public, metadata, and VM addresses fails. |
| 5 | IP-literal requests are refused; the running proxy config equals the CLI render. |
| 6 | External names and `host.docker.internal` do not resolve in the box. |
| 7 | The proxy refuses the host, also on MCP ports. |
| 8 | Ports other than 443 and the proxy manager are refused. |
| 9 | No Docker socket; no capabilities. |
| 10 | Only declared mounts are present; `ro` mounts refuse writes. |
| 11 | The box holds only agent-targeted secrets; the files are root-owned. |
| 12 | Other running profiles are unreachable (SKIP if none runs). |
| 13 | Router and gateway have no direct egress and only their own allowlists. |
| 14 | Connector proxy denied; Claude, Codex, and Pi see only the gateway. |
| 15 | `ollama-gate` refuses management paths and request tricks. |
| 16 | The agent cannot write system paths; no setuid files; home `PATH` entries come last. |
| 17 | Headless Claude works with the env token (`17 env`, `17 live`). |
| 18 | Host Ollama is 0.14.0 or later; no allowed cloud model. |
| 19 | Open-mode denials (IP, private ranges, host); IPv6 when available. |
| 20 | Gateway: token required, tool policy, no upstream access for the agent, all upstreams connected, OAuth store private. |
| 21 | Router: admin routes refused, no `api_base` override (SKIP without router). |
| 22 | Fleet report and Python update job (`22-report`, host-level, once per `doctor` call): the investigator profile passes the safety check; the report job and the Python update job are loaded when installed. SKIP when none is set or installed; the text names `agentbox update --python-patch --install`. |

`14 codex-apps-live` is always SKIP: check `/apps` in a Codex session by
hand. Doctor results can be faked by an agent process that stays running in
the box; read [SECURITY.md](SECURITY.md).

## update

```sh
agentbox update --check     # show current and latest versions only
agentbox update
```

`update` looks up the latest versions of the agent image pins in
`images/agent/versions.env` (Ubuntu base, Claude Code, gh, Node.js, Codex,
Pi, pi-mcp-adapter, Ollama, uv, Python). Then it writes the new pins,
rebuilds the agent image, and runs the full doctor on a scratch profile. If
a step fails, it restores the old pins and the previous image. Each
looked-up value must have the correct form (version, SHA-256, or image
digest); a lookup that fails or returns a bad value leaves that pin
unchanged. Key fingerprints (`CLAUDE_KEY_FPR`,
`GH_KEY_FPRS`) change only by hand.

`update` keeps Python in its line (`PYTHON_LINE` in `versions.env`): it moves
`PYTHON_VERSION` to the newest `3.N.x` release of that line, and only when
the pinned or the latest `uv` can install it. It never changes `PYTHON_LINE`.
Read [Python updates](#python-updates).

`update` does not change these pins. Change them by hand:

- `SQUID_IMAGE` in `images/egress/Dockerfile`.
- `LITELLM_IMAGE` in `images/router/Dockerfile`.
- `PYTHON_IMAGE` in `images/ollama-gate/Dockerfile` and
  `images/mcp-gateway/Dockerfile`.
- `UV_IMAGE`, `NODE_VERSION`, and `NODE_SHA256` in
  `images/mcp-gateway/Dockerfile`.
- `images/mcp-gateway/requirements.lock` (`images/mcp-gateway/lock.sh`).
- `VLLM_IMAGE` and `MODEL_REVISION` in `modal/serve_vllm.py`.

### Python updates

A patch release of Python (3.14.8 to 3.14.9) keeps the ABI: a wheel built for
`cp314` works on every 3.14.x. A new line (3.15) changes the ABI. A project
whose `uv.lock` has no wheel for the new line fails to install. So patch
releases come in automatically, and a change of line is your decision.

`versions.env` holds three pins: `PYTHON_LINE` (`3.14`), `PYTHON_VERSION`
(`3.14.8`), and `PYTHON_LINE_EOL` (`2030-10`, the end of security support for
the line, from its PEP). The image build fails when `PYTHON_VERSION` is not
in `PYTHON_LINE`.

#### Daily patch job

```sh
agentbox update --python-patch --install            # every day at 05:00
agentbox update --python-patch --install --at 06:15
agentbox update --python-patch --uninstall
agentbox update --python-patch                      # run it now
```

This writes one host job that runs `agentbox update --python-patch`. On
macOS the launchd label is `com.agentbox._update` (the prefix follows
`AGENTBOX_LAUNCHD_PREFIX`). On Linux the crontab entry has the tag
`# agentbox:_update`. The job starts Docker Desktop when it is down. Its
logs, `last.json`, and `history.jsonl` are in
`~/.local/state/agentbox/_update/`. `agentbox doctor` checks that the job is
loaded (check 22).

The run looks up the newest final release of your line on python.org. If it
is newer than `PYTHON_VERSION`, the run asks `uv` whether it can install that
release (no network in the probe). If the pinned `uv` cannot, the run looks up
the latest `uv`, checks its checksum, and asks again. Then it writes the new
pins, builds the image, and runs the full doctor on a scratch profile. If a
step fails, it restores only the pins that it changed and the previous image.
After a good update it builds the derived image of every profile that has
`packages`, so no scheduled run pays that build. It then removes the images
that the update superseded and the old build cache (read
[Image pruning](#image-pruning)).

The job edits the working tree of the checkout. It does not commit. Commit
and release the pins yourself.

An update locks out boxes: while it runs, `agentbox up` (and every command
that starts a box) says `an update is running; retry in a few minutes` and
exits 75, and a scheduled run waits up to 15 minutes (before the preflight and again if the update starts later), then records exit 69
with `update in progress`. A second `agentbox update` exits 75 too.

A box that was running before the update keeps its old image.
`agentbox ls` and `agentbox up` mark it with `image outdated`. Run
`agentbox down <profile>`, then `agentbox up <profile>` to recreate it.
Scheduled boxes stop after each run, so the next run uses the new image.

Results (`last.json`, one line per run in `history.jsonl`): `current`,
`applied`, `not_installable` (`uv` has no build yet; retried each day),
`lookup_failed`, and `failed` (rolled back; exit 1). The other results exit 0.
Every result except `failed` also runs the image prune when Docker is up.
Its result is the `prune` field of the record. A prune that fails does not
change the result or the exit code.

#### What Slack gets

The job posts through the notification webhook (`notify_webhook_secret`, read
[Notifications](#notifications)). A run that finds nothing new posts nothing.
Without the setting, nothing is posted, and the record still has the result.

| Event | Post | How often |
| --- | --- | --- |
| Applied | `🐍 agentbox: Python 3.14.8 -> 3.14.9 applied (uv 0.13.6 -> 0.13.7); new image <id>. Commit and release the pins.` | Every time. The uv part shows when `uv` changed. `; derived image failed: <profiles>` shows when a derived build failed. `; freed 4.2 GB` shows when the prune freed 0.1 GB or more. |
| Failed | `🐍 agentbox: Python 3.14.9 update FAILED at <step>, kept 3.14.8: <reason>` | Once for each target, step, and reason (hex ids and digits do not count). A failed `--python-line` run posts it too. |
| Not installable | `🐍 agentbox: Python 3.14.9 is out; uv has no build yet. Retrying daily.` | Once for each target. |
| Lookup failed | `🐍 agentbox: Python check has failed for 3 days: <reason>` | Not on days 1 and 2. On day 3, then every 7th day. |
| New line | `🐍 agentbox: Python 3.15 is out; the box stays on 3.14 (agentbox update --python-line 3.15).` | Once for each line. |
| End of support | `🐍 agentbox: Python 3.14 security support ends 2030-10. Plan a line change (agentbox update --python-line).` | The first run of each month, in the 6 months before `PYTHON_LINE_EOL` and in that month. |
| After end of support | `🐍 agentbox: Python 3.14 security support ended 2030-10. Change the line now (agentbox update --python-line).` | The first run of each month after the end month, while the line stays. |

A post that fails is tried again on the next run. `agentbox update --check`
prints the new-line and end-of-support lines too.

#### Change the line

```sh
agentbox update --python-line 3.15 --eol 2031-10
```

`--eol` is the end of security support from the PEP of the new line. The
command sets `PYTHON_LINE`, `PYTHON_LINE_EOL`, and the newest `3.15.x`
(it stops with nothing written if `uv` has no build of it). It builds the
candidate image and runs the **lock check** before the doctor.

The lock check looks for `uv.lock` files at depth 0 to 2 under every host
mount of every profile (regular files only; no symlink is followed; no
directory that starts with a dot). It runs each lock twice, once in the
current image and once in the candidate, in a plain container with no
network, the project folder read-only, no secrets, and the flags
`uv sync --frozen --no-build --dry-run`. These flags run no project code and
write nothing. A lock fails only when the candidate fails with "marked as
`--no-build` but has no binary distribution" (or "incompatible with the
project's Python requirement") and the current image passes. Every other
failure is `undecided`: the command prints it and goes on.

If a lock fails, the command rolls back, prints each project and package, and
exits 1 and posts the failure. `--force` prints the same and goes on. After the
doctor passes, the command posts the applied line, with "line".

The gateway image Python (3.13) and the `uv` that your projects use are not
part of this.

## Image pruning

Each image change leaves the old agentbox images on the disk: a new agent
image, new derived images (`agentbox/agent-pkgs`), and new sidecar images
(`egress`, `ollama-gate`, `mcp-gateway`, `router`). Docker Desktop has one
disk for all containers on the host. When agentbox images fill it, other
stacks stop. So agentbox removes what it superseded.

```sh
agentbox update --prune --dry-run   # list the tags it would remove; remove nothing
agentbox update --prune             # remove them, then the old build cache
```

A prune runs by itself:

- After every good `agentbox update`, `--python-patch` update, and
  `--python-line` update. The `--python-patch` and `--python-line` updates
  build the derived images first. An `update` that finds all pins current
  also prunes.
- On every `--python-patch` run that ends `current`, `not_installable`, or
  `lookup_failed`, when Docker is up. So the daily job also removes the
  images that `up` and other builds left.
- Never after a `failed` update. A failed update rolls back, and it removes
  its own new image tag (the previous image keeps its tag).

What the prune removes:

- Only tags that agentbox makes: `agentbox/agent:<12 hex>`,
  `agentbox/agent:base-<12 hex>`, `agentbox/agent-pkgs:<12 hex>`, and
  `agentbox/<sidecar>:<12 hex>`. It never removes `latest`, other tags, other
  repositories, or an image with no name.
- It keeps the current images, one previous generation (the way back), the
  derived images of both, and every image that any container uses, running
  or stopped. Everything else loses all its agentbox tags with
  `docker image rm` (never `-f`). Docker refuses to delete an image that a
  container uses, or an image with a tag from another project. Those images
  are kept and not an error.
- It then runs `docker builder prune --force --filter until=24h`. The build
  cache is shared by all projects on the host, so this also removes cache of
  other projects that was not used for 24 hours. That makes their next build
  slower. It never removes data.
- Volumes stay. A stopped box can hold the only copy of its data in its home
  volume.

If `docker ps -a` or `docker image ls` fails, the prune stops with an error
and removes nothing.

The output is `pruned 3 images, freed 4.2 GB (Docker disk 12.3 GB used of
62.7 GB)`. Freed space is the drop in the used bytes of the Docker disk. The
prune measures it with `df` in a throwaway container of the agent image (no
network, no capabilities), before and after. `freed unknown` means that a
measurement failed. Other projects write to the same disk, so the number can
be too low, never below 0. Docker can keep the space of a removed image as
build cache for 24 hours. Then that image counts 0 until a later prune.
`--dry-run` measures nothing.

The result is in the `prune` field of the record for a `--python-patch` run
(`last.json` and `history.jsonl`). The other prunes write it to
`~/.local/state/agentbox/_update/prune.json` (mode 0600). The fields are
`end`, `removed` (tags), `images` (ids), `kept_busy` (ids that Docker kept),
`freed_bytes` (or `null`), `after` (`disk_used` and `disk_size` in bytes, or
`null`), and `error`. The [fleet report](#fleet-report) shows the newest prune as a
`Docker disk:` line.

`agentbox update --prune` takes the update lock and exits 75 when an update
runs. It exits 1 when the prune has an error. `--dry-run` takes no lock.
`--prune` does not combine with `--check`, `--python-patch`, `--python-line`,
or `--install`.

Limit: the images that `agentbox up` builds between two daily runs stay until
the next run. One agent image with its derived images is about 2.4 GB.

## Troubleshooting

| Symptom (CLI message) | Cause | Fix |
| --- | --- | --- |
| `agentbox claude` shows the Claude Code login picker | Claude Code first-run onboarding is not marked done in the box (boxes from before 0.1.1a1). The shared token itself works (`doctor` 17 live PASS). | Press Ctrl-C. Run `agentbox up <profile>` with 0.1.1a1 or later: it marks onboarding done. Do not log in inside the box. |
| `/plugin` or `claude plugin marketplace add` in the box: `blocked by enterprise policy. No external marketplaces are allowed.` | Intended. The image policy `/etc/claude-code/managed-settings.json` sets `strictKnownMarketplaces: []` and turns off the official marketplace auto-install, so Claude Code makes no plugin fetches (to `downloads.claude.ai` or `github.com`). | None. Plugins are not supported in the box. Use MCP servers through the gateway. |
| `Docker is not running` | Docker Desktop is stopped. | Start Docker, then run the command again. |
| `... is not an agentbox repo (no images/agent/build.sh)` | The CLI is not an editable install of a clone. | `uv tool install -e ./cli` in the clone, or set `AGENTBOX_REPO`. |
| `no profile mounts <dir>; name one explicitly` | The current directory is in no mount. | Give the profile name, or `cd` into a mount. |
| `several profiles mount <dir>` | Two profiles mount this directory. | Give the profile name. |
| `host path does not exist (Docker would create it as root)` | The mount path is missing. | Create the directory, or fix `host`. |
| `... is, contains, or is inside the denied path ...` | The mount hits the denylist. | Mount a narrower directory. |
| `a dot-path under $HOME; set allow_dotpath = true` | The path has a `.` part under `$HOME`. | Add `allow_dotpath = true` if you mean it. |
| `... inside the agentbox repo ...` or `... overlaps ...` (rw) | A `rw` mount covers host code. | Use `mode = "ro"` or another directory. |
| `... (system software or the docker/git the host runs) ...` | `rw` mount of `/usr`, `/opt`, `/Applications`, or a tool directory. | Use `mode = "ro"`. |
| `mount ... is inside the rw mount ...` | Nested mounts. | Mount a directory outside the `rw` mount. |
| `WARNING: host-executed config changed in a rw mount` | The agent changed files that host tools run. | Review them (see [Host config detection](#host-config-detection)) before you run host tools there. |
| `host config scan incomplete` | Time or file-count cap hit. | Review the mount by hand. |
| `the keychain secret backend is macOS-only` | Linux with the default backend. | Set `secret_backend = "op"` and `op_vault`. |
| `mount target changed since the last up` | A symlink in the mount path changed. | Check it, then `agentbox up <p> --accept-mount-change`. |
| `fast isolation checks failed, so no session starts` | Checks 1, 2, 6, or 9 failed. | `agentbox doctor <p>`; fix the cause; `agentbox up <p>`. |
| `CLAUDE_CODE_OAUTH_TOKEN is not set` | No shared Claude token. | `claude setup-token`, then `agentbox setup`. |
| `the token must start with sk-ant-oat01-` | Wrong value pasted. | Paste the output of `claude setup-token`. |
| `secret NAME (...) is missing, so it is not delivered` | The secret is not stored. | Run the command in the message. |
| `the value is N bytes; the keychain backend holds at most 1500` | Value too large. | Use an `op://` ref. |
| `stdin is not a terminal: use --stdin` | The value comes from a pipe. | Add `--stdin`. |
| `NAME is shared in profile P: use --shared NAME` | Wrong scope. | `agentbox secret set --shared NAME`. |
| `NAME is a reserved name` | The name is on the reserved list. | Use another name. |
| `secret change applies after sessions end` | A session uses the box. | End the sessions or `agentbox down <p>`. |
| Tool fails with a proxy 403, or a download hangs | Domain not allowed. | `agentbox denied <p>`, then `agentbox allow`. |
| `reload failed, profile and allowlist restored` | Squid refused the new config. | Read the message; fix the entry. |
| `login is interactive: run it in a terminal` | `login` without a TTY. | Run it in a terminal. |
| Codex device login refused | "Allow device code login" is off. | Turn it on in ChatGPT Settings > Security. |
| `--model ...: not in [models] ollama of P` | The model is not in the pinned list. | Add it, or use `ollama = "local"`. |
| `--model ...: cloud models are never allowed` | Cloud models bypass the proxy. | Use a local model. |
| `--model remote/...: no [models.remote.X]` | Missing remote model. | Add `[models.remote.X]`. |
| `host Ollama: not running` / gate checks SKIP | Ollama is stopped or not reachable. | Start Ollama; on Linux set `OLLAMA_HOST`. |
| `remote MCP servers must use https://` / `port 443` | Unsupported URL. | Use https on port 443. |
| `host MCP servers must use http://host.docker.internal:<port>/` | Host server URL uses `localhost`. | Use `host.docker.internal`. |
| `is not in the mcp-gateway image` | stdio launcher not supported. | Use `uvx`, `python3`, `npx`, or `node`. |
| `MCP server S is not logged in` | No OAuth token set. | `agentbox mcp login <p> S`. |
| `the op backend is read-only ... mcp login cannot store` | `op` default backend. | Use `keychain` for that profile. |
| `20 upstreams` FAIL: `not connected` | Upstream down, wrong token, or blocked. | Check the server, the secret, and `agentbox denied`. |
| `schedule ... exists; use --force` | Same job name. | Add `--force`, or choose another name. |
| `never fires within a year` | Impossible date fields. | Fix `--cron`. |
| `needs N launchd calendar entries (limit 500)` | Cron expression too wide. | Use fewer values or `--every`. |
| `schedule ls` shows exit 69 | Docker did not start in 120 s, or the message is `update in progress`. | Start Docker, or wait for the update; then `schedule run-now`. |
| `schedule ls` shows exit 78 | Preflight failed. | Run the fix in `message:`. |
| Box stays up after `run` (`left up: ...`) | Pinned box or a leftover process. | `agentbox down <p>`. |
| `another agentbox up/down holds ... up.lock` | A parallel `up` or `down` hangs. | Wait, or stop the other command. |
| `an update is running; retry in a few minutes` (exit 75) | `agentbox update` holds the update lock. No box starts during an update. | Wait for the update, then run the command again. |
| `another update is running; retry in a few minutes` (exit 75) | A second `agentbox update` started. | Wait for the first one. |
| `no free subnet index` / subnet overlap | 254 profiles, or a VPN route. | Remove old state, or set `subnet_base`. |

## Linux host notes

Linux is a secondary target. CI tests it on `ubuntu-latest`. Interactive
use on Linux is not tested.

- Install Docker Engine and the Compose v2 plugin. Your user must be able
  to run `docker`.
- The CLI adds `host.docker.internal:host-gateway` to `egress` and
  `ollama-gate`.
- Host Ollama must listen on an address that the Docker bridge can reach.
  Read [Host Ollama](#host-ollama).
- A host MCP server must also listen on an address that the bridge can
  reach, not only on `127.0.0.1`.
- The Keychain backend is macOS only. `agentbox setup` stops on Linux until
  `config.toml` sets another backend. Do these steps:
  1. Install the 1Password CLI (`op`) and sign in.
  2. Write `~/.config/agentbox/config.toml`:

     ```toml
     secret_backend = "op"
     op_vault = "agentbox"
     ```

  3. In 1Password, create the item `agentbox-_shared` in that vault with
     the field `CLAUDE_CODE_OAUTH_TOKEN` (the output of
     `claude setup-token`). Create other secrets the same way:
     item `agentbox-<profile>` or `agentbox-_shared`, field `<NAME>`.
  4. Run `agentbox setup --skip-token`.
- agentbox does not write to 1Password (the `op` backend is read-only), so
  `secret set` and `secret rm` do not work. `mcp login` does not work
  either: it must store the token set, and today only the keychain can.
- The per-profile 1Password service account token is a keychain item, so
  it is not available on Linux. The CLI uses your `op` session. A scheduled
  job cannot answer a 1Password prompt.
- Scheduling uses your crontab. Each job line has a tag; `schedule rm`
  removes it.
- If a VPN uses `10.213.0.0/16`, set another private `/16` as
  `subnet_base`.
