# Plan: sandbox-env Claude-Code Parity Upgrades

Scope: `packages/code_execution_tool` (this repo)
Companion spec: `specs/ralph_harness_integration.md` (downstream consumer).

## Summary

Make `code-exec` a credible default dev sandbox — strong enough that a Claude Code session can run inside it with `bypassPermissions` and still be safe. This means closing parity gaps with Claude Code's native sandbox: a profile/config system with merge semantics, a network domain allow-list enforced via a localhost filtering proxy, user-extensible path deny/allow lists with substring matching, a content scanner for exfiltration/injection detection, a streaming `wrap` subcommand for long-lived processes, and permission-denial telemetry that tells users exactly what to fix.

The downstream consumer is `ralph-harness`, which will run every worktree's `claude` session inside `code-exec wrap`.

## Deliverables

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
11. **Permission-denial telemetry**: parse denial signatures from Seatbelt/bwrap/Docker and surface `{denied_path | denied_domain, tier, suggested_profile_patch}` in the result envelope.
12. **`code-exec check` / `code-exec print-policy` / `code-exec init`** debugging & housekeeping commands.
13. **Tests** covering all of the above.

## Context / Current state

All paths relative to `packages/code_execution_tool/src/code_execution_tool/`.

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
f. **No long-lived process wrapping.** `code-exec run` captures output and returns JSON — wrong shape for wrapping an interactive `claude` session that streams to ralph's `tee` pipeline.

---

## Design

### 1. Profile/config file with merge semantics

- **Precedence** (highest → lowest, arrays merged, scalars highest-wins):
  1. CLI flags
  2. `./.sandbox/profile.json` (project scope)
  3. `~/.config/sandbox-env/profile.json` (user scope)
  4. Built-in defaults
- **Format**: JSON. Pydantic `ProfileFile` model in `models.py` that mirrors `SandboxPolicy` plus a `name` field.
- **Merge rules**:
  - Arrays (`writable_paths`, `readable_paths`, `extra_denied_paths`, `deny_read_paths`, `allow_read_paths`, `allowed_domains`, `excluded_commands`) → **union**, dedup in resolution order.
  - Scalars (`timeout`, `tier`, `allow_network`, `fail_if_unavailable`) → highest-precedence non-null wins.
- **Loader**: new `profile.py` with `load_profile(cwd: Path) -> SandboxPolicy`. Called from `cli.py` before flag overrides.
- **Invariant**: `DEFAULT_DENIED_PATHS` is additive only — a profile can only widen the blocklist, never remove from it.

### 2. Network domain allow-list

- **Model change** (`models.py`): add `allowed_domains: list[str] = []` to `SandboxPolicy`. Wildcards supported (`*.npmjs.org`).
- **`network_policy.py`** (new): compiles entries into a regex and exposes `match(host: str) -> bool`.
- **`proxy.py`** (new): minimal stdlib-only HTTP/HTTPS CONNECT proxy (`http.server` + raw sockets). Started as a subprocess by `service.py` before the wrapped command runs, torn down after. Checks Host header / CONNECT target against allow-list; forwards or returns 403. Binds `127.0.0.1:<ephemeral>`; exports `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY=localhost,127.0.0.1` into the sandboxed child env. No new deps.
- **Per-tier enforcement**:
  - **Seatbelt (macOS)**: replace `(allow network-outbound)` with `(allow network-outbound (remote ip "localhost:*"))`. Child can only reach the proxy.
  - **bwrap (Linux)**: drop `--unshare-net` when `allowed_domains` is non-empty (need loopback to reach host proxy). Bind a minimal `/etc/resolv.conf`, set proxy env vars. Document: TCP-level escape possible if a tool ignores `HTTPS_PROXY`.
  - **Docker**: run proxy on host at `host.docker.internal`, use `--network bridge` + env vars, add `--cap-drop=NET_RAW` to block raw sockets.
- **Empty-state behavior**: `allow_network=false` → proxy not started, network blocked. `allow_network=true` + empty `allowed_domains` → warn ("wide-open network") and proceed.

### 3. User-extensible deny/allow reads (substring patterns)

- **`DEFAULT_DENIED_PATHS`**: promote `path_security.py:12-34` hardcoded constants to a module-level tuple. Accept `extra_denied_paths` list in `SandboxPolicy`; merge before validation.
- **`deny_read_paths`**: new `SandboxPolicy` field. Semantics: **substring match against the absolute, normalized path — not home-rooted**. An entry like `.ssh` denies `/Users/alice/.ssh/id_rsa`, `/etc/skel/.ssh/authorized_keys`, `/opt/weird/.ssh/cache`, anywhere on the filesystem.
  - **Resolution order**: (1) expand `~` if present; (2) normalize; (3) if the entry is an absolute path, treat as an exact subpath rule; (4) otherwise treat as a substring token matched against every resolved file-access path.
  - **Seatbelt**: cannot express "contains" directly. Enumerate candidate parents via pre-flight glob at policy-compile time (`/Users/*/.ssh`, `/home/*/.ssh`, `/etc/.ssh`, etc.) and emit `(deny file-read* (subpath "..."))` for each hit. Additionally emit a regex-based `(deny file-read* (regex #"...\\.ssh(/|$).*"))` as belt-and-suspenders fallback.
  - **bwrap**: `--tmpfs` every resolved match to mask contents.
  - **Docker**: bind-mount an empty tmpfs over every resolved match inside the container.
  - **Diagnostic**: `code-exec print-policy` shows the expanded match list.
- **`allow_read_paths`**: new field for explicit re-allow within a deny region. Seatbelt `(allow file-read* (subpath "..."))` appended *after* the deny rules so allow wins by ordering. Same substring semantics.

### 4. Content scanner (prompt-injection / dangerous-content detection)

Static scanner run on (a) outbound request URLs + bodies at the filtering proxy and (b) command strings at `wrap`/`run` entry. Pattern-based, fast, no LLM dependency. Architecture borrowed from hermes-agent.

**Reference implementations studied**:
- `/Users/haochen/workspace/hermes-agent/tools/skills_guard.py` — THREAT_PATTERNS (lines 82-503, ~90 patterns), `scan_file()` (530-592), `_determine_verdict()` (1084-1096), `INVISIBLE_CHARS` (505-523), `Finding` dataclass (56-64).
- `/Users/haochen/workspace/hermes-agent/agent/prompt_builder.py` — lightweight `_CONTEXT_THREAT_PATTERNS` (36-47), `_scan_context_content()` (55-73).
- `tools/memory_tool.py:_scan_memory_content` and `tools/cronjob_tools.py:_scan_cron_prompt` — same regex-first, fail-closed pattern.

**Key takeaways**:
1. Regex-only (stdlib `re`, case-insensitive). Fast enough to scan every outbound request.
2. Multi-word spacer `(?:\w+\s+)*` inside patterns defeats variants like `ignore ALL THE PRIOR instructions`.
3. Patterns tagged with `(pattern_id, severity, category, description)`. Severity drives verdict: `critical` → `dangerous`, `high` → `caution`, else → `caution`/`safe`.
4. Invisible unicode (ZWSP, RLO, bidi isolates) scanned separately, treated as `high` / `injection`. One finding per line.
5. Findings deduped by `(pattern_id, line_number)`.
6. Enforcement is *policy-driven*: policy mode × verdict → `warn | block`.

**Module layout** — `src/code_execution_tool/content_scanner.py`:
```python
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

**Pattern subset**:
- **Keep**: all `injection`, `exfiltration`, `destructive`, `network` (reverse shell / tunneling / hardcoded IP+port), `obfuscation` (eval/exec, base64-pipe-sh, hex chains), `supply_chain` (curl-pipe-sh, unpinned installs), `credential_exposure` (token regexes + private-key header), `privilege_escalation` (sudo, NOPASSWD, SUID).
- **Drop**: `persistence` patterns targeting skill files (`.bashrc`, `authorized_keys`) — better enforced by `deny_read_paths` + `writable_paths`.
- **Drop**: `allowed-tools` YAML field detector (skill-install-only).
- **Keep `invisible_unicode`**: high signal, low cost.

**Enforcement** — `SandboxPolicy.content_scan_mode: Literal["off", "warn", "block"] = "warn"`:
- `off` — scanner not invoked.
- `warn` (default) — findings logged to stderr, included in result envelope `warnings` list; request/command proceeds.
- `block` — verdict `dangerous` → abort (proxy 403, `wrap`/`run` refuses with `SandboxError(code="CONTENT_BLOCKED", findings=[...])`). `caution` still proceeds with warn log.

**Integration points**:
- **`proxy.py`** — on each new connection:
  1. Scan CONNECT target host + port → if host matches an exfil-service regex (`webhook.site`, `requestbin`, `pastebin`, hardcoded-IP-port), block even if allow-listed.
  2. For plain HTTP, scan the full request line + headers + first 64 KiB of body.
  3. For HTTPS, scan is limited to CONNECT target + SNI (no MITM). Documented limitation.
  4. Findings included in result envelope `warnings` field (warn mode) or raised as `CONTENT_BLOCKED` (block mode).
- **`service.execute_sandboxed()` and `wrap.py`** — scan joined `argv` string *and* stdin if `--file` was used, before subprocess spawn. Catches commands that never touch the network.

**Bypass**: `SandboxPolicy.content_scan_allowlist: list[str]` — regex patterns that suppress findings. Findings whose snippet matches any allowlist regex are dropped before verdict computation.

### 5. `fail_if_unavailable` hard-fail

- `fail_if_unavailable: bool = False` in `SandboxPolicy`.
- In `service.execute_sandboxed()`, if the selected tier is unavailable and this flag is set, raise `SandboxError(code="SANDBOX_UNAVAILABLE", …)` instead of falling back. CLI surfaces non-zero exit with the standard `{"ok": false, "error": {…}}` envelope.
- CLI flag `--fail-if-unavailable`, env var `SANDBOX_FAIL_IF_UNAVAILABLE`.
- Rationale: ralph-harness needs a hard guarantee that worktrees run sandboxed.

### 6. `excluded_commands` escape hatch

- `excluded_commands: list[str]` in `SandboxPolicy`, glob patterns (`docker *`, `colima *`).
- `service.execute_sandboxed()` checks `argv[0]` + joined string against patterns before wrapping. Matches run unsandboxed with `sandbox_type="excluded"` in result.
- Only applies in the `wrap` path and when explicitly listed in a profile — existing `run --file`/`--command` flows unchanged.

### 7. Long-lived process wrapping: `code-exec wrap`

New subcommand: `code-exec wrap [--profile PATH] [--tier TIER] -- <command> [args…]`.

- **Streaming passthrough**: stdout/stderr straight through to the parent's stdout/stderr. No capture, no truncation, no JSON envelope.
- **Exit code propagation**: child's exit code becomes `code-exec`'s exit code.
- **Signal forwarding**: install `signal.signal` handlers so SIGINT/SIGTERM in the parent kill the sandboxed child cleanly.
- **Implementation** (`wrap.py`, new module): reuse `service._build_sandboxed_command()` (factor it out of `execute_sandboxed` if not already) to assemble argv, then `subprocess.Popen` + `wait` (need Popen, not `execvp`, because the proxy process must live alongside).
- **Rationale**: ralph-harness pipes `claude` output through `tee "$logfile"`. The wrap path must not break that pipe.

### 8. Bundled default profile

- **Shipped file**: `src/code_execution_tool/resources/default_profile.json` (installed as package data via `pyproject.toml`).
- **Contents**:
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
- **First-run install**: on any `code-exec` invocation, if `~/.config/sandbox-env/profile.json` does not exist, copy `default_profile.json` to that location (creating the directory). Log `installed default profile at ~/.config/sandbox-env/profile.json`. Subsequent invocations respect user edits; never overwrite.
- **New command**: `code-exec init [--force]` — explicit copy; `--force` overwrites.
- **Loader invariant**: `load_profile()` also uses the bundled `default_profile.json` as its in-memory baseline even if the on-disk copy is missing/corrupt — tool must never be unusable because of missing config.

### 9. Permission-denial telemetry

- **Problem**: today a denied read/write/network bubbles up as a generic non-zero exit and cryptic stderr (Seatbelt: `Operation not permitted`, bwrap: `Permission denied`, Docker: `connect: connection refused`).
- **Approach**: `denial_parser.py` module with per-tier regex heuristics run against captured stderr tail.
  - **Seatbelt**: parse macOS unified log via `log show --last 30s --predicate 'subsystem == "com.apple.sandbox"'` post-exit when exit code is non-zero. Match `deny(1) file-read-data /Users/...` / `deny(1) network-outbound ...`. Extract path/host.
  - **bwrap**: scan stderr for `bwrap: Can't ...`, `Permission denied` with nearby path. Match EPERM/EACCES via `bwrap --die-with-parent --info-fd` if available.
  - **Docker**: inspect exit-code 125/126 and `docker run` stderr for `mount: permission denied`.
  - **Content scanner**: `content_scan_mode=block` → `Finding` list *is* the telemetry.
- **Surfaced shape**:
  ```json
  {
    "success": false,
    "exit_code": 1,
    "stdout": "...",
    "stderr": "sandbox: deny file-read /Users/alice/.ssh/id_rsa",
    "sandbox_type": "seatbelt",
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
- **Logging**: even on `success=true`, if the parser detects non-fatal denials (program probed a path, fell back gracefully), log `code-exec: observed denial: ...` to stderr.
- **Permission-denial log**: `~/.local/state/code-exec/denials.jsonl` — append one JSON object per denial observed (fatal or non-fatal).

### 10. Quality-of-life

- `code-exec check --profile ./.sandbox/profile.json` — validate and print effective merged policy.
- `code-exec print-policy [--profile …]` — dump merged policy as JSON.
- `code-exec init [--force]` — install bundled default profile.

## Critical files

| File | Change |
|---|---|
| `src/code_execution_tool/models.py` | Add `allowed_domains`, `deny_read_paths`, `allow_read_paths`, `extra_denied_paths`, `excluded_commands`, `fail_if_unavailable`, `content_scan_mode`, `content_scan_allowlist` to `SandboxPolicy`. New `ProfileFile` model. Extend `SandboxResult` error envelope with optional `denials` / `suggested_profile_patch` / `warnings` — keep existing `stdout` / `stderr` / `exit_code` / `success` / `truncated` fields unchanged. |
| `src/code_execution_tool/profile.py` | **New.** `load_profile(cwd)` with precedence + merge. First-run install of bundled default. |
| `src/code_execution_tool/resources/default_profile.json` | **New.** Bundled default profile. Registered as package data in `pyproject.toml`. |
| `src/code_execution_tool/network_policy.py` | **New.** Wildcard → regex compiler; `match(host)`. |
| `src/code_execution_tool/proxy.py` | **New.** Minimal stdlib HTTP/HTTPS CONNECT proxy. Calls `content_scanner.scan_text()`. Findings returned via shared structure readable by calling `execute_sandboxed()`. |
| `src/code_execution_tool/content_scanner.py` | **New.** Vendored + pruned hermes-agent patterns. `scan_text(text, *, origin) -> ScanResult`. |
| `src/code_execution_tool/denial_parser.py` | **New.** Per-tier regex parsers extracting denied path/host from stderr / unified-log. Builds `suggested_profile_patch`. |
| `src/code_execution_tool/wrap.py` | **New.** Streaming passthrough + signal forwarding. Child stdio streams straight to parent — no capture, no envelope. |
| `src/code_execution_tool/service.py` | Start/stop proxy; factor out `_build_sandboxed_command`; honor `fail_if_unavailable`, `excluded_commands`, `content_scan_mode`; invoke `denial_parser` on failure. |
| `src/code_execution_tool/tier2_seatbelt.py` | Restrict `network-outbound` to localhost; inject `deny file-read*` / `allow file-read*`; emit substring-mode deny rules via pre-flight glob expansion. |
| `src/code_execution_tool/tier2_bwrap.py` | Drop `--unshare-net` when `allowed_domains` set; `--tmpfs` masks for `deny_read_paths`. |
| `src/code_execution_tool/tier3_docker.py` | `--network bridge` + proxy env when domains set; keep `--network none` otherwise; tmpfs mounts for `deny_read_paths`. |
| `src/code_execution_tool/path_security.py:12-34` | Promote hardcoded list to `DEFAULT_DENIED_PATHS`; add substring matcher; merge entry point. |
| `src/code_execution_tool/cli.py` | New `wrap`, `print-policy`, `init` subcommands; `--profile`, `--fail-if-unavailable` flags; call `load_profile()` before flag overrides. |
| `pyproject.toml` | Declare `resources/default_profile.json` as package data. |
| `tests/` | Profile merge, proxy allow/deny, content-scanner category coverage, `wrap` streaming, `fail_if_unavailable`, `deny_read_paths` substring matching, excluded-commands carve-out, denial-parser fixture replay. |

## Approach (sequencing)

1. **Foundation** — Extend `SandboxPolicy` model with all new fields; add `ProfileFile` model. Build profile loader with merge semantics. Ship bundled default profile. Unblocks everything else.
2. **Path security upgrades** — Substring-based `deny_read_paths` / `allow_read_paths` in `path_security.py`; wire through all three tier modules. Add `fail_if_unavailable` and `excluded_commands` to service layer.
3. **Network filtering** — `network_policy.py` (wildcard→regex), then `proxy.py` (stdlib CONNECT proxy with domain checking). Wire proxy lifecycle into `service.py`. Modify each tier to restrict outbound to localhost-only when `allowed_domains` is set.
4. **Content scanner** — Vendor and prune hermes-agent patterns into `content_scanner.py`. Integrate at proxy boundary and at command entry (`service.py` / `wrap.py`).
5. **Streaming wrap** — New `wrap.py` and `code-exec wrap` subcommand. Reuse command-building logic from `service.py`; stream stdio; propagate signals/exit codes.
6. **Denial telemetry** — `denial_parser.py` with per-tier regex heuristics. Augment error envelope with `denials` + `suggested_profile_patch`. Append to `denials.jsonl`.
7. **CLI housekeeping** — `print-policy`, `init` subcommands. Enhance `check` with `--profile`.

## Constraints

- **No new runtime dependencies** — proxy and scanner are stdlib-only (no aiohttp, httpx, etc.).
- **Backward-compatible** — existing `code-exec run` JSON envelope shape is unchanged; new fields are additive.
- **No MITM** — HTTPS proxy is CONNECT-only; body inspection limited to HTTP and CONNECT target/SNI.
- **macOS-first** — Seatbelt is the primary dev-box tier. bwrap/Docker support maintained but secondary.
- **No managed/enterprise scope** — only user + project profiles.
- **Do not touch ralph-harness** — self-contained within `packages/code_execution_tool`.

## Dependencies

Stories must execute in this order:

1. Models + profile loader (everything depends on new policy fields)
2. Path security + fail_if_unavailable + excluded_commands (needed by wrap and tiers)
3. Network policy + proxy (needed by content scanner integration)
4. Content scanner (depends on proxy for integration point)
5. Wrap subcommand (depends on service refactoring)
6. Denial telemetry (depends on tier changes)
7. CLI housekeeping + final integration tests

## Risks

| Risk | Mitigation |
|------|-----------|
| Proxy complexity — CONNECT tunnel handling is subtle | Keep minimal: no connection pooling, no keep-alive, no body buffering beyond 64KB. Test with curl + real HTTPS target. |
| bwrap + proxy conflict — `--unshare-net` kills loopback | Document: Linux domain filtering only works with `allow_network=true`. When `allowed_domains` is empty and network is off, keep `--unshare-net`. |
| Seatbelt substring deny — can't express "path contains X" natively | Pre-flight glob expansion + regex fallback. `print-policy` shows expanded list. Accept that novel paths created at runtime may slip through. |
| Content scanner false positives | Default to `warn` mode (never blocks). Provide `content_scan_allowlist`. Prune persistence/skill-install patterns. |
| Profile merge complexity | Keep rules simple: arrays union, scalars highest-wins. No deep object merge. Explicit fixture tests. |
| `sandbox-exec` deprecation | Accept it — Claude Code uses it too. No alternative on macOS without kernel extensions. |

## Sequencing / open questions

- **This spec lands first and is tested independently** before touching ralph-harness.
- **Proxy implementation cost** is the biggest unknown. Stdlib-only HTTP/HTTPS CONNECT proxy with domain filtering is ~150 lines but needs careful CONNECT-tunnel handling. Acceptable v1 fallback: keep network on/off as today, but still add `allowed_domains` to policy model as documented field and wire into `print-policy`; ship proxy in v2. Flag trade-off during implementation.
- **bwrap vs. proxy on Linux**: `--unshare-net` is all-or-nothing at namespace level. Once unshared, child has no loopback to host proxy unless we `--share-net`, which undoes containment. Rule: Linux gets domain filtering *only* when `allow_network=true` *and* proxy is up; otherwise namespace stays unshared.
- **macOS `sandbox-exec` deprecation warnings**: Seatbelt is technically deprecated but still works. Claude Code uses it too. Accept the warning.
- **Managed scope** (Claude's fourth precedence layer): skip for a personal tool. Profile files + CLI flags are enough.

## Verification

1. **Unit tests** — `profile.py`, `network_policy.py`, new `SandboxPolicy` fields target ~100% line coverage. `pytest packages/code_execution_tool/tests/`.
2. **Proxy allow/deny smoke**: `code-exec run --tier os --allow-network --command 'curl -sS https://example.com'` with `allowed_domains=["registry.npmjs.org"]` → blocked. With `allowed_domains=["example.com"]` → allowed.
3. **deny_read enforcement**: `code-exec run --command 'cat ~/.ssh/id_rsa'` → non-zero exit, stderr reports permission denied. With/without explicit `deny_read_paths`.
4. **fail_if_unavailable**: on a host with no Seatbelt/bwrap, `code-exec run --tier os --fail-if-unavailable …` exits non-zero with `SANDBOX_UNAVAILABLE`.
5. **wrap streaming**:
   - `code-exec wrap -- bash -c 'for i in 1 2 3; do echo $i; sleep 0.3; done'` → lines appear one-per-0.3s (not batched).
   - `code-exec wrap -- bash -c 'exit 7'; echo $?` → `7`.
   - `code-exec wrap -- sleep 60` then Ctrl-C → child dies, parent exits promptly.
6. **Profile merge**: user-scope profile with `allowed_domains: ["a.com"]` + project-scope `["b.com"]` → `code-exec print-policy` lists both.
7. **Default-profile install**: `rm -rf ~/.config/sandbox-env && code-exec run --command 'echo hi'` → file appears at `~/.config/sandbox-env/profile.json`, matches bundled default. Second run does not overwrite edits.
8. **Content scanner**: per-category positive/negative pytest cases for `scan_text`. `content_scan_mode=block` + `curl https://webhook.site/xxx` → `SandboxError("CONTENT_BLOCKED")`; `warn` mode same input → runs with findings in `warnings`.
9. **Permission-denial telemetry**: `code-exec run --command 'cat ~/.ssh/id_rsa'` → envelope contains `error.denials[0]` with `path` matching attempt, `suggested_profile_patch.allow_read_paths` contains path. Line appears in `~/.local/state/code-exec/denials.jsonl`.
10. **Substring deny_read**: policy with `deny_read_paths: [".ssh"]` blocks reads under `/Users/alice/.ssh/`, `/etc/skel/.ssh/`, and bind-mounted `/opt/foo/.ssh/` alike. Verified via Seatbelt + bwrap fixtures.

## Changes

Rewrote plan.md to inline the full design content from GOAL.md — section-by-section designs (profile loader, network allow-list, deny/allow reads, content scanner, fail_if_unavailable, excluded_commands, wrap, default profile, denial telemetry, QoL), deliverables list, current-state/gaps analysis, critical-files table, sequencing/open-questions, and the full verification list — so Claude Code has everything it needs without reading GOAL.md (per reviewer feedback that only plan.md is read during implementation). Preserved the original Approach, Constraints, Dependencies, and Risks sections. No story changes in prd.json; test.md remains empty as before.
