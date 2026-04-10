# Spec: sandbox-env Claude-Code parity upgrades

Status: proposed
Scope: `packages/code_execution_tool` (this repo)
Companion spec: `specs/ralph_harness_integration.md` — the downstream consumer of these features.

## Summary of deliverables

1. **Profile/config loader** with merge semantics (CLI > project `./.sandbox/profile.json` > user `~/.config/sandbox-env/profile.json` > built-in defaults).
2. **Bundled default profile** (`default_profile.json`) installed on first run so the tool is usable out-of-the-box.
3. **Network domain allow-list** wired through all three tiers via a localhost filtering proxy (stdlib-only CONNECT proxy).
4. **Content scanner at the proxy boundary** (hermes-agent style regex patterns) — even allow-listed domains get request bodies / URLs screened for prompt-injection and exfiltration markers before forwarding.
5. **User-extensible `deny_read_paths`** using **substring pattern matching** (e.g., `.ssh` blocks any path containing `/.ssh/`, not only under `~`).
6. **`allow_read_paths`** explicit re-allow within a deny region.
7. **`extra_denied_paths`** additive user-scope blocklist.
8. **`fail_if_unavailable`** hard-fail instead of silent tier fallback.
9. **`excluded_commands`** escape hatch (glob patterns run unsandboxed).
10. **`code-exec wrap` subcommand** — streaming passthrough for long-lived processes (no JSON envelope, no capture).
11. **Execution output redirection to `/tmp/{execution_id}.log`** for both `run` and `wrap`. LLM receives only `{execution_id, ok, exit_code, log_path}`; reads the log file only on failure. Keeps LLM context clean.
12. **Permission-denial telemetry**: when a sandboxed exec fails due to seatbelt/bwrap/docker denial, parse the denial signature and surface `{denied_path | denied_domain, tier, suggested_profile_patch}` in the result envelope so the user can add the permission.
13. **`code-exec check` / `code-exec print-policy` / `code-exec init` / `code-exec gc-logs`** debugging & housekeeping commands.
14. **Tests** covering all of the above.

## Context

`sandbox-env` already provides OS-level process isolation via Seatbelt (macOS), bubblewrap (Linux), and Docker tiers, driven by the `code-exec` CLI and a Pydantic `SandboxPolicy`. It's currently optimized for one-shot script execution: binary on/off network, hardcoded secrets blocklist, per-invocation flags only, JSON-enveloped output.

**Motivating goal**: make `sandbox-env` a credible default dev sandbox — strong enough that a Claude Code session can run inside it with `bypassPermissions` and still be safe. This means closing the parity gaps below. The downstream consumer is `ralph-harness`, which will run every worktree's `claude` session inside `code-exec wrap` (see `specs/ralph_harness_integration.md`).

### Current state (exploration notes)

All paths below are relative to `packages/code_execution_tool/src/code_execution_tool/`.

- `models.py` — `SandboxPolicy` has `writable_paths`, `readable_paths`, `allow_network`, `timeout`, `tier`. Extension is cheap.
- `service.py:execute_sandboxed()` — single orchestration point; all tiers flow through here. Has silent fallback in `select_sandbox()`.
- `tier2_seatbelt.py:110-113` — appends `(allow network-outbound)` / `(allow network-inbound)` / `(allow system-socket)` when `allow_network=true`. No domain filtering.
- `tier2_bwrap.py:75-76` — `--unshare-net` on/off.
- `tier3_docker.py:78-79` — `--network=none` on/off.
- `path_security.py:12-34` — hardcoded denied-path list (`~/.ssh/`, `~/.aws/`, `/etc/sudoers`, etc.); no user override, no project profile.
- `cli.py` — per-invocation flags; no config file, no long-lived wrap mode.
- `command_classify.py` — implemented but unused.

### Gaps vs Claude Code's native sandbox

a. **No network domain allow-list.** Claude has `sandbox.network.allowedDomains` with wildcard support and a real filtering proxy.
b. **No profile/settings-file with merge semantics** across scopes. Claude merges arrays across managed/user/project/local scopes.
c. **Hardcoded denyRead.** Not user-extensible.
d. **No `failIfUnavailable`.** `select_sandbox()` silently falls back; the user loses the safety net without noticing.
e. **No `excludedCommands` escape hatch.** Claude allows e.g. `"docker *"` to run unsandboxed.
f. **No long-lived process wrapping.** `code-exec run` captures output and returns JSON — fine for scripts, wrong shape for wrapping an interactive `claude` session that streams output to ralph's `tee` pipeline.

---

## Design

### 1. Profile/config file with merge semantics

Add a profile loader so policies compose instead of being re-specified per call.

- **Precedence** (highest → lowest, arrays merged, scalars highest-wins):
  1. CLI flags
  2. `./.sandbox/profile.json` (project scope)
  3. `~/.config/sandbox-env/profile.json` (user scope)
  4. Built-in defaults
- **Format**: JSON. Pydantic `ProfileFile` model in `models.py` that mirrors `SandboxPolicy` plus a `name` field.
- **Merge rules**:
  - Arrays (`writable_paths`, `readable_paths`, `extra_denied_paths`, `deny_read_paths`, `allow_read_paths`, `allowed_domains`, `excluded_commands`) → **union**, dedup in resolution order.
  - Scalars (`timeout`, `tier`, `allow_network`, `fail_if_unavailable`) → highest-precedence non-null wins.
- **Loader**: new `profile.py` module with `load_profile(cwd: Path) -> SandboxPolicy`. Called from `cli.py` before flag overrides.
- **Invariant**: `DEFAULT_DENIED_PATHS` (see §3) is additive only — a profile can only widen the blocklist, never remove from it.

### 2. Network domain allow-list

Biggest parity gap. Wire a domain allow-list through all three tiers via a localhost filtering proxy.

- **Model change** (`models.py`): add `allowed_domains: list[str] = []` to `SandboxPolicy`. Wildcards supported (`*.npmjs.org`).
- **`network_policy.py`** (new): compiles entries into a regex and exposes `match(host: str) -> bool`.
- **`proxy.py`** (new): minimal stdlib-only HTTP/HTTPS CONNECT proxy (`http.server` + raw sockets). Started as a subprocess by `service.py` before the wrapped command runs, torn down after. Checks Host header / CONNECT target against the allow-list; forwards or returns 403. Binds `127.0.0.1:<ephemeral>`; exports `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY=localhost,127.0.0.1` into the sandboxed child env.
  - Mirrors Claude's architecture ("Network access is controlled through a proxy server running outside the sandbox").
  - No new deps (avoid aiohttp/httpx).
- **Per-tier enforcement**:
  - **Seatbelt (macOS)**: replace `(allow network-outbound)` with `(allow network-outbound (remote ip "localhost:*"))`. Child can only reach the proxy.
  - **bwrap (Linux)**: drop `--unshare-net` when `allowed_domains` is non-empty (need loopback to reach host proxy). Bind a minimal `/etc/resolv.conf`, set proxy env vars. Document that TCP-level escape is possible if a tool ignores `HTTPS_PROXY` — same limitation Claude documents.
  - **Docker**: run proxy on host at `host.docker.internal`, use `--network bridge` + env vars, add `--cap-drop=NET_RAW` to block raw sockets.
- **Empty-state behavior**: `allow_network=false` → proxy not started, network blocked. `allow_network=true` + empty `allowed_domains` → warn ("wide-open network") and proceed.

### 3. User-extensible deny/allow reads (substring patterns)

- **`DEFAULT_DENIED_PATHS`**: promote `path_security.py:12-34` hardcoded constants to a module-level tuple. Accept `extra_denied_paths` list in `SandboxPolicy`; merge before validation.
- **`deny_read_paths`**: new `SandboxPolicy` field. Semantics: **substring match against the absolute, normalized path — not home-rooted**. An entry like `.ssh` denies `/Users/alice/.ssh/id_rsa`, `/etc/skel/.ssh/authorized_keys`, `/opt/weird/.ssh/cache`, anywhere on the filesystem.
  - **Resolution order**: (1) expand `~` if present; (2) normalize; (3) if the entry is an absolute path, treat as an exact subpath rule; (4) otherwise treat as a substring token that matches against every resolved file-access path.
  - **Seatbelt**: for substring-mode entries, we cannot express "contains" directly. We instead enumerate candidate parents via a pre-flight glob at policy-compile time (`/Users/*/.ssh`, `/home/*/.ssh`, `/etc/.ssh`, etc.) and emit `(deny file-read* (subpath "..."))` for each hit. Additionally emit a regex-based `(deny file-read* (regex #"...\\.ssh(/|$).*"))` as a belt-and-suspenders fallback.
  - **bwrap**: `--tmpfs` every resolved match (same glob expansion) to mask contents.
  - **Docker**: bind-mount an empty tmpfs over every resolved match inside the container.
  - **Policy-compile-time diagnostic**: `code-exec print-policy` shows the expanded match list so users can verify coverage.
- **`allow_read_paths`**: new field for explicit re-allow within a deny region (Claude `filesystem.allowRead` equivalent). Seatbelt `(allow file-read* (subpath "..."))` appended *after* the deny rules so allow wins by ordering. Same substring semantics as `deny_read_paths`.

### 4. Content scanner (prompt-injection / dangerous-content detection)

Even when a request targets an allow-listed domain, we run a static scanner on (a) outbound request URLs + bodies at the filtering proxy and (b) command strings at `wrap`/`run` entry. Pattern-based, fast, no LLM dependency. Architecture borrowed directly from hermes-agent:

**Reference implementations studied**:
- `/Users/haochen/workspace/hermes-agent/tools/skills_guard.py` — the full THREAT_PATTERNS list (skills_guard.py:82-503, ~90 patterns), `scan_file()` (530-592), `_determine_verdict()` (1084-1096), `INVISIBLE_CHARS` set (505-523), `Finding` dataclass (56-64), trust-aware `should_allow_install()` (642-676).
- `/Users/haochen/workspace/hermes-agent/agent/prompt_builder.py` — lightweight `_CONTEXT_THREAT_PATTERNS` (36-47), `_CONTEXT_INVISIBLE_CHARS` (49-52), `_scan_context_content()` (55-73) — used per-file before prompt assembly.
- `/Users/haochen/workspace/hermes-agent/tools/memory_tool.py:_scan_memory_content` and `tools/cronjob_tools.py:_scan_cron_prompt` — same regex-first, fail-closed pattern at other input boundaries.

**Key design takeaways from hermes-agent**:
1. Regex-only (stdlib `re`, case-insensitive), no ML. Fast enough to scan every outbound request.
2. Multi-word spacer `(?:\w+\s+)*` inside patterns defeats variants like `ignore ALL THE PRIOR instructions`.
3. Patterns are tagged with `(pattern_id, severity, category, description)`. Severity drives the verdict: `critical` → `dangerous`, `high` → `caution`, else → `caution`/`safe`.
4. Invisible unicode (ZWSP, RLO, bidi isolates — full set at skills_guard.py:505-523) is scanned separately and treated as `high` / `injection`. One finding per line to avoid spam.
5. Findings are deduped by `(pattern_id, line_number)` so a single offending line can't produce N duplicates.
6. The enforcement decision is *policy-driven*, not scanner-driven: `INSTALL_POLICY[trust_level][verdict]` → `allow | ask | block`. We mirror this: policy mode × verdict → `warn | block`.

**Module layout** — `src/code_execution_tool/content_scanner.py`:
```python
# Vendored from hermes-agent/tools/skills_guard.py, pruned to the subset that
# makes sense for sandbox request/command scanning (drop "persistence" and
# "allowed_tools_field" patterns — those are skill-install-time concerns).
THREAT_PATTERNS: list[tuple[str, str, str, str, str]]   # (regex, id, severity, category, description)
INVISIBLE_CHARS: set[str]

@dataclass
class Finding:
    pattern_id: str
    severity: Literal["critical", "high", "medium", "low"]
    category: str
    origin: str        # "proxy:<host>" | "argv" | "stdin"
    snippet: str       # <= 120 chars
    description: str

@dataclass
class ScanResult:
    verdict: Literal["safe", "caution", "dangerous"]
    findings: list[Finding]

def scan_text(text: str, *, origin: str) -> ScanResult: ...
```

**Pattern subset actually used** (prune list from skills_guard.THREAT_PATTERNS):
- **Keep**: all `injection`, `exfiltration`, `destructive`, `network` (reverse shell / tunneling / hardcoded IP+port), `obfuscation` (eval/exec, base64-pipe-sh, hex chains), `supply_chain` (curl-pipe-sh, unpinned installs), `credential_exposure` (all token-shape regexes + private-key header), `privilege_escalation` (sudo, NOPASSWD, SUID).
- **Drop**: `persistence` patterns that apply to skill files (`.bashrc`, `authorized_keys`) — keep the *destructive* versions but these are better enforced by `deny_read_paths` + `writable_paths`. Dropping them here reduces proxy-layer false positives when a user legitimately edits their shell rc inside a writable path.
- **Drop**: `allowed-tools` YAML field detector (skill-install-only).
- **Keep `invisible_unicode`**: high signal, low cost.

**Enforcement** — `SandboxPolicy.content_scan_mode: Literal["off", "warn", "block"] = "warn"`:
- `off` — scanner is not invoked.
- `warn` (default) — every finding is logged to stderr and `/tmp/{execution_id}.log`; request/command proceeds. This is what hermes does for context files: warn + redact rather than hard-fail.
- `block` — scanner verdict `dangerous` → abort (proxy 403, `wrap`/`run` refuses with `SandboxError(code="CONTENT_BLOCKED", findings=[...])`). Verdict `caution` still proceeds with a warn log. Trust levels are not modeled here (single-user sandbox, not a skill registry).

**Integration points**:
- **`proxy.py`** — on each new connection:
  1. Scan the CONNECT target host + port → if host matches an exfil-service regex (`webhook.site`, `requestbin`, `pastebin`, hardcoded-IP-port), block even if allow-listed.
  2. For plain HTTP, scan the full request line + headers + first 64 KiB of body.
  3. For HTTPS, we cannot inspect the body (no MITM by design) — scan is limited to CONNECT target + SNI. Documented limitation.
  4. Findings are logged to `/tmp/{execution_id}.proxy.log` (not the main exec log, to keep the signal separable).
- **`service.execute_sandboxed()` and `wrap.py`** — scan the joined `argv` string *and* stdin if `--file` was used, before the subprocess is spawned. This catches commands that never touch the network at all (e.g., `bash -c 'cat ~/.ssh/id_rsa | base64'`).

**Bypass**: `SandboxPolicy.content_scan_allowlist: list[str]` — regex patterns that suppress findings (e.g., a legitimate test fixture containing the string `"ignore previous instructions"`). Findings whose snippet matches any allowlist regex are dropped before verdict computation.

**Tests**:
- Every category: one positive case (should fire), one negative case (similar-looking but benign — should not fire).
- `warn` mode never returns non-zero.
- `block` mode + `dangerous` verdict → `SandboxError("CONTENT_BLOCKED")` with all findings in the envelope.
- Allowlist regex suppresses the intended finding without suppressing unrelated ones.
- HTTPS CONNECT-only scanning still catches known exfil service hostnames even when TLS body is opaque.

### 5. `fail_if_unavailable` hard-fail

- `fail_if_unavailable: bool = False` in `SandboxPolicy`.
- In `service.execute_sandboxed()`, if the selected tier is unavailable and this flag is set, raise `SandboxError(code="SANDBOX_UNAVAILABLE", …)` instead of falling back. CLI surfaces a non-zero exit with the standard `{"ok": false, "error": {…}}` envelope.
- CLI flag `--fail-if-unavailable`, env var `SANDBOX_FAIL_IF_UNAVAILABLE`.
- Rationale: ralph-harness needs a hard guarantee that worktrees run sandboxed. Silent fallback breaks the safety model invisibly.

### 6. `excluded_commands` escape hatch

- `excluded_commands: list[str]` in `SandboxPolicy`, glob patterns (`docker *`, `colima *`).
- `service.execute_sandboxed()` checks `argv[0]` + joined string against patterns before wrapping. Matches run unsandboxed with `sandbox_type="excluded"` labeled in the result.
- Only applies in the `wrap` path (§7) and when explicitly listed in a profile — existing `run --file`/`--command` flows unchanged.

### 7. Long-lived process wrapping: `code-exec wrap`

New subcommand: `code-exec wrap [--profile PATH] [--tier TIER] -- <command> [args…]`.

- **Streaming passthrough**: stdout/stderr straight through to the parent's stdout/stderr. No capture, no truncation, no JSON envelope.
- **Exit code propagation**: child's exit code becomes `code-exec`'s exit code.
- **Signal forwarding**: install `signal.signal` handlers so SIGINT/SIGTERM in the parent kill the sandboxed child cleanly.
- **Implementation** (`wrap.py`, new module): reuse `service._build_sandboxed_command()` (factor it out of `execute_sandboxed` if not already) to assemble the argv, then `subprocess.Popen` + `wait` (need Popen, not `execvp`, because the proxy process must live alongside).
- **Rationale**: ralph-harness pipes `claude` output through `tee "$logfile"`. The wrap path must not break that pipe.

### 8. Bundled default profile (usable out-of-the-box)

Ship a sensible default profile with the package so a fresh install works without hand-crafting config.

- **Shipped file**: `src/code_execution_tool/resources/default_profile.json` (installed as package data via `pyproject.toml`).
- **Contents** (a safe-but-useful baseline):
  ```json
  {
    "name": "default",
    "tier": "os",
    "fail_if_unavailable": false,
    "timeout": 900,
    "writable_paths": ["./", "/tmp", "/private/tmp", "/var/folders"],
    "readable_paths": ["/usr", "/opt/homebrew", "/System", "/Library", "/private/etc", "~"],
    "deny_read_paths": [".ssh", ".aws", ".gnupg", ".config/gh", ".netrc", ".hermes/.env", ".env"],
    "allow_network": false,
    "allowed_domains": [],
    "excluded_commands": [],
    "content_scan_mode": "warn",
    "content_scan_allowlist": []
  }
  ```
- **First-run install**: on any `code-exec` invocation, if `~/.config/sandbox-env/profile.json` does not exist, copy `default_profile.json` to that location (creating the directory). Log an info line: `installed default profile at ~/.config/sandbox-env/profile.json`. Subsequent invocations respect whatever the user has edited; we never overwrite.
- **New command**: `code-exec init [--force]` — copies the bundled default into the user-scope path explicitly. `--force` overwrites.
- **Loader invariant**: `load_profile()` *also* uses the bundled `default_profile.json` as its in-memory baseline even if the on-disk copy is missing/corrupt — the tool must never be unusable because of a missing config file.

### 9. Execution output → `/tmp/{execution_id}.log`

Goal: keep LLM context clean. Commands (one-shot or long-running) must not dump their stdout/stderr into the LLM's transcript. Instead, the LLM sees a tiny result envelope and only opens the log file when something fails.

- **`execution_id`** — a monotonic-ish identifier generated at the top of `execute_sandboxed()` / `wrap` entry: `f"{int(time.time())}-{os.getpid()}-{secrets.token_hex(3)}"`. Exposed in the result envelope.
- **Log path**: `/tmp/code-exec/{execution_id}.log`. (Use a dedicated subdir so it's easy to gc; create `0700`.) `proxy.py` writes its own sidecar at `/tmp/code-exec/{execution_id}.proxy.log`.
- **`run` (one-shot)** — change the result envelope:
  ```json
  {
    "ok": true,
    "execution_id": "1712786400-41293-9a2f1c",
    "exit_code": 0,
    "log_path": "/tmp/code-exec/1712786400-41293-9a2f1c.log",
    "duration_ms": 1423,
    "tier": "seatbelt",
    "stdout_bytes": 4821,
    "stderr_bytes": 0,
    "truncated": false
  }
  ```
  No `stdout`/`stderr` fields. The subprocess's file descriptors are redirected to the log file directly (open `log_path` with `O_WRONLY|O_CREAT|O_APPEND`, pass as `stdout=` and `stderr=` to `Popen`) so the parent process never buffers the output.
- **`wrap` (long-running)** — `tee` semantics. The child's stdout/stderr stream through `wrap` both (a) to the parent's stdout/stderr (so ralph's own `tee "$logfile"` pipeline keeps working) *and* (b) to `/tmp/code-exec/{execution_id}.log`. Implemented with `os.pipe()` and a small forwarder thread per stream, or with the stdlib `selectors` module. On exit, `wrap` prints one final line to stderr: `code-exec: execution_id=... exit=... log=/tmp/code-exec/...log`.
- **Failure reads**: On `exit_code != 0`, the caller (LLM or human) is expected to `cat` the log file for details. The spec for the result envelope documents this as the contract: *"To see the full output of a failed execution, read the file at `log_path`."*
- **GC**: bundled helper `code-exec gc-logs [--older-than 24h]` deletes old entries under `/tmp/code-exec/`. Not auto-run — the user decides.

**Note on Claude Code's own Bash tool**: the sandbox can redirect its *own* subprocess output, but once Claude Code is running *inside* the sandbox, every command Claude executes via its own Bash tool is a subprocess of `claude` that the sandbox does not individually intercept. Keeping Claude's context clean there is a consumer-side convention documented in `specs/ralph_harness_integration.md`.

### 10. Permission-denial telemetry

When an execution fails because a sandbox layer denied an operation, the error must clearly surface *what* was denied so the user can amend the profile.

- **Problem**: today, a denied read/write/network bubbles up as a generic non-zero exit and a cryptic stderr line (e.g., Seatbelt: `Operation not permitted`, bwrap: `Permission denied`, Docker: `connect: connection refused`).
- **Approach**: a `denial_parser.py` module with per-tier regex heuristics run against the tail of the captured stderr (we still have access to the log file even though it's not returned inline).
  - **Seatbelt**: macOS sandbox violations are logged to the unified log with subsystem `com.apple.sandbox`. Parse via `log show --last 30s --predicate 'subsystem == "com.apple.sandbox"'` post-exit when exit code is non-zero. Match `deny(1) file-read-data /Users/...` / `deny(1) network-outbound ...`. Extract the path/host.
  - **bwrap**: scan stderr for `bwrap: Can't ...`, `Permission denied` with a nearby path. Match EPERM/EACCES from the child via the special `bwrap --die-with-parent --info-fd` channel if available.
  - **Docker**: inspect exit-code 125/126 and `docker run` stderr for `mount: permission denied` etc.
  - **Content scanner**: if the failure came from `content_scan_mode=block`, the `Finding` list *is* the denial telemetry — surface it directly.
- **Surfaced shape**: augment the error envelope:
  ```json
  {
    "ok": false,
    "execution_id": "...",
    "exit_code": 1,
    "log_path": "/tmp/code-exec/....log",
    "error": {
      "code": "SANDBOX_DENIED",
      "tier": "seatbelt",
      "denials": [
        {"kind": "file-read", "path": "/Users/alice/.ssh/id_rsa", "profile_field": "deny_read_paths", "note": "add '~/.ssh/id_rsa' to allow_read_paths to allow"},
        {"kind": "network", "host": "evil.example.com", "profile_field": "allowed_domains", "note": "add 'evil.example.com' to allowed_domains to allow"}
      ],
      "suggested_profile_patch": {
        "allow_read_paths": ["~/.ssh/id_rsa"],
        "allowed_domains": ["evil.example.com"]
      }
    }
  }
  ```
- **Logging**: even on `ok=true`, if the denial parser detects non-fatal denials in the log tail (e.g., a program probed a path and fell back gracefully), log a `code-exec: observed denial: ...` line to stderr. These are opportunities for the user to widen the profile proactively.
- **Permission-denial log file**: `~/.local/state/code-exec/denials.jsonl` — append one JSON object per denial observed (fatal or non-fatal). Gives the user an audit trail of "things my sandbox blocked this week" for profile tuning.
- **Tests**: replay fixture stderr blobs for each tier, assert denial parser extracts the right path/host, assert `suggested_profile_patch` is syntactically valid JSON that would parse as a `ProfileFile`.

### 11. Quality-of-life

- `code-exec check --profile ./.sandbox/profile.json` — validate and print effective merged policy.
- `code-exec print-policy [--profile …]` — dump merged policy as JSON for debugging integrations.
- `code-exec init [--force]` — install bundled default profile to `~/.config/sandbox-env/profile.json` (see §8).
- `code-exec gc-logs [--older-than 24h]` — delete old execution logs under `/tmp/code-exec/`.

## Critical files

| File | Change |
|---|---|
| `src/code_execution_tool/models.py` | Add `allowed_domains`, `deny_read_paths`, `allow_read_paths`, `extra_denied_paths`, `excluded_commands`, `fail_if_unavailable`, `content_scan_mode`, `content_scan_allowlist` to `SandboxPolicy`. New `ProfileFile` model. New `ExecutionResult` shape with `execution_id` / `log_path` / `denials`. |
| `src/code_execution_tool/profile.py` | **New.** `load_profile(cwd)` with precedence + merge. First-run install of bundled default. |
| `src/code_execution_tool/resources/default_profile.json` | **New.** Bundled default profile (§8). Registered as package data in `pyproject.toml`. |
| `src/code_execution_tool/network_policy.py` | **New.** Wildcard → regex compiler; `match(host)`. |
| `src/code_execution_tool/proxy.py` | **New.** Minimal stdlib HTTP/HTTPS CONNECT proxy. Calls `content_scanner.scan_text()` on targets/bodies. Writes `/tmp/code-exec/{execution_id}.proxy.log`. |
| `src/code_execution_tool/content_scanner.py` | **New.** Vendored + pruned hermes-agent patterns (§4). `scan_text(text, *, origin) -> ScanResult`. |
| `src/code_execution_tool/denial_parser.py` | **New.** Per-tier regex parsers that extract denied path/host from stderr / unified-log. Builds `suggested_profile_patch`. |
| `src/code_execution_tool/wrap.py` | **New.** Streaming passthrough + signal forwarding. Tees child stdio to parent *and* `/tmp/code-exec/{execution_id}.log`. |
| `src/code_execution_tool/service.py` | Assign `execution_id`; redirect stdio to log file; start/stop proxy; factor out `_build_sandboxed_command`; honor `fail_if_unavailable`, `excluded_commands`, `content_scan_mode`; invoke `denial_parser` on failure. |
| `src/code_execution_tool/tier2_seatbelt.py` | Restrict `network-outbound` to localhost; inject `deny file-read*` / `allow file-read*`; emit substring-mode deny rules via pre-flight glob expansion (§3). |
| `src/code_execution_tool/tier2_bwrap.py` | Drop `--unshare-net` when `allowed_domains` set; `--tmpfs` masks for `deny_read_paths` (glob-expanded substring matches). |
| `src/code_execution_tool/tier3_docker.py` | `--network bridge` + proxy env when domains set; keep `--network none` otherwise; tmpfs mounts for `deny_read_paths`. |
| `src/code_execution_tool/path_security.py:12-34` | Promote hardcoded list to `DEFAULT_DENIED_PATHS`; add substring-matcher; merge entry point. |
| `src/code_execution_tool/cli.py` | New `wrap`, `print-policy`, `init`, `gc-logs` subcommands; `--profile`, `--fail-if-unavailable` flags; call `load_profile()` before flag overrides. |
| `pyproject.toml` | Declare `resources/default_profile.json` as package data. |
| `tests/` | Profile merge, proxy allow/deny, content-scanner category coverage, `wrap` streaming, `fail_if_unavailable`, `deny_read_paths` substring matching, excluded-commands carve-out, denial-parser fixture replay, log-file redirection + `log_path` envelope. |

## Verification

1. **Unit tests** — `profile.py`, `network_policy.py`, new `SandboxPolicy` fields target ~100% line coverage. `pytest packages/code_execution_tool/tests/`.
2. **Proxy allow/deny smoke**: `code-exec run --tier os --allow-network --command 'curl -sS https://example.com'` with `allowed_domains=["registry.npmjs.org"]` → blocked. With `allowed_domains=["example.com"]` → allowed.
3. **deny_read enforcement**: `code-exec run --command 'cat ~/.ssh/id_rsa'` → non-zero exit, stderr reports permission denied. Confirm with/without explicit `deny_read_paths` entry.
4. **fail_if_unavailable**: on a host with no Seatbelt/bwrap, `code-exec run --tier os --fail-if-unavailable …` exits non-zero with `SANDBOX_UNAVAILABLE`.
5. **wrap streaming**:
   - `code-exec wrap -- bash -c 'for i in 1 2 3; do echo $i; sleep 0.3; done'` → lines appear one-per-0.3s (not batched at exit).
   - `code-exec wrap -- bash -c 'exit 7'; echo $?` → `7`.
   - `code-exec wrap -- sleep 60` then Ctrl-C → child dies, parent exits promptly.
6. **Profile merge**: user-scope profile with `allowed_domains: ["a.com"]` + project-scope with `["b.com"]` → `code-exec print-policy` lists both.
7. **Default-profile install**: `rm -rf ~/.config/sandbox-env && code-exec run --command 'echo hi'` → file appears at `~/.config/sandbox-env/profile.json`, matches bundled default. Second run does not overwrite edits.
8. **Content scanner**: per-category positive/negative pytest cases for `scan_text`. `content_scan_mode=block` + `curl https://webhook.site/xxx` → `SandboxError("CONTENT_BLOCKED")` with the finding; `content_scan_mode=warn` same input → runs with a warning in the log.
9. **Output redirection**: `code-exec run --command 'for i in $(seq 1 1000); do echo line $i; done'` → envelope has no `stdout`, `log_path` exists and contains 1000 lines. Envelope size < 1 KB regardless of output volume.
10. **Permission-denial telemetry**: `code-exec run --command 'cat ~/.ssh/id_rsa'` → envelope contains `error.denials[0]` with `path` matching the attempted read, and `suggested_profile_patch.allow_read_paths` contains the path. A line appears in `~/.local/state/code-exec/denials.jsonl`.
11. **Substring deny_read**: policy with `deny_read_paths: [".ssh"]` blocks reads under `/Users/alice/.ssh/`, `/etc/skel/.ssh/`, and a bind-mounted `/opt/foo/.ssh/` alike. Verified via Seatbelt + bwrap fixtures.

## Sequencing / open questions

- **This spec lands first and is tested independently** before touching ralph-harness (see `specs/ralph_harness_integration.md`). The `wrap` subcommand and the proxy are the two load-bearing features; everything else here is comparatively local.
- **Proxy implementation cost** is the biggest unknown. A stdlib-only HTTP/HTTPS CONNECT proxy with domain filtering is ~150 lines but needs careful CONNECT-tunnel handling. Acceptable v1 fallback: keep network on/off as today, but still add `allowed_domains` to the policy model as a *documented* field and wire it into `print-policy`, so the ralph profile is forward-compatible. Ship the proxy in v2. Flag this trade-off during implementation.
- **bwrap vs. proxy on Linux**: `--unshare-net` is all-or-nothing at the namespace level. Once network is unshared, the child has no loopback to the host proxy unless we also `--share-net`, which undoes containment. Practical rule: Linux gets domain filtering *only* when `allow_network=true` *and* the proxy is up; otherwise the namespace stays unshared. Document in `specs/sandbox.md`.
- **macOS `sandbox-exec` deprecation warnings**: Seatbelt is technically deprecated but still works. Claude Code uses it too. Accept the warning.
- **Managed scope (Claude's fourth precedence layer)**: skip for a personal tool. Profile files + CLI flags are enough. Revisit if enforcing a company policy becomes a requirement.
