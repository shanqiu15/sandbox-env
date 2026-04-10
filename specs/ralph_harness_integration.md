# Spec: ralph-harness integration with sandbox-env

Status: proposed
Scope: `ralph-harness` (`/Users/haochen/workspace/ralph_refactor/ralph-harness`)
Depends on: `specs/sandbox_env_parity.md` — all `code-exec` features referenced here (profile loader, `wrap` subcommand, `/tmp/code-exec/{execution_id}.log` redirection, `fail_if_unavailable`) are delivered by that spec and **must ship first**.

## Summary of deliverables

1. **Per-worktree `.sandbox/profile.json` template** written by `prepare_worktree()` and committed to the initial commit.
2. **New `.ralph/config.yaml` knobs**: `sandbox_enabled`, `sandbox_tier`, `sandbox_extra_domains`, `sandbox_extra_writable_paths`.
3. **`invoke_claude()` wraps `claude` in `code-exec wrap`** (streaming preserved through `tee`).
4. **Worktree `CLAUDE.md` snippet** instructing Claude Code to redirect Bash-tool output to `/tmp/code-exec/` and only read the log on failure — mirrors the sandbox's own behavior for commands Claude runs itself.
5. **Docs** in `ralph-harness/specs/config.md` and `sandbox-env/README.md`.

## Context

Today `ralph-harness/ralph.sh:168-208` invokes `claude` directly. Each worktree the ralph daemon spawns should instead run its Claude Code session inside its own `code-exec`-managed sandbox, isolated from other worktrees and from the laptop. Goal: every `claude` invocation in a ralph worktree runs inside `code-exec wrap`, with a policy derived from a per-project `.sandbox/profile.json` that ralph writes during `prepare_worktree()`.

---

## Design

### 1. Worktree profile template

New file in ralph-harness: `ralph-harness/templates/sandbox-profile.json`. Project-scope profile; array-merges on top of whatever is in `~/.config/sandbox-env/profile.json`:

```json
{
  "name": "ralph-worktree",
  "tier": "os",
  "fail_if_unavailable": true,
  "timeout": 1800,
  "writable_paths": ["./", "./.ralph", "/tmp", "/private/tmp", "/var/folders"],
  "readable_paths": ["/usr", "/opt/homebrew", "/System", "/Library", "/private/etc", "~", "/home"],
  "deny_read_paths": [".ssh", ".aws", ".gnupg", ".config/gh", ".netrc"],
  "extra_denied_paths": [],
  "allow_network": true,
  "allowed_domains": [
    "api.anthropic.com",
    "*.anthropic.com",
    "registry.npmjs.org", "*.npmjs.org",
    "pypi.org", "*.pypi.org", "files.pythonhosted.org", "*.pythonhosted.org",
    "github.com", "*.githubusercontent.com", "api.github.com", "codeload.github.com",
    "crates.io", "*.crates.io",
    "proxy.golang.org", "sum.golang.org"
  ],
  "excluded_commands": ["docker *", "colima *"]
}
```

Rationale per field:
- `tier: "os"` — Seatbelt/bwrap are fast and sufficient; Docker overkill for a dev loop.
- `fail_if_unavailable: true` — hard-fail rather than silently degrade. Ralph needs a guarantee that worktrees run sandboxed.
- `timeout: 1800` — ralph has its own `timeout_minutes` loop control; `code-exec` needs a generous ceiling.
- `writable_paths: ["./"]` — the worktree cwd. `./.ralph` redundant but explicit.
- `deny_read_paths` — substring-matched (per sandbox-env §3); stops a prompt-injected claude in worktree A from exfiltrating ssh keys anywhere on the filesystem.
- `allowed_domains` — Claude API + typical package registries.
- `excluded_commands` — carves out tools known to be sandbox-incompatible.

### 2. `prepare_worktree()` writes the profile

Edit `ralph_daemon/worktree.py:50-96`:
- Write `<worktree>/.sandbox/profile.json` by copying the template (`Path(__file__).parent.parent / "templates" / "sandbox-profile.json"`).
- Splice `sandbox_extra_domains` and `sandbox_extra_writable_paths` from `.ralph/config.yaml` into the corresponding arrays before writing.
- Skip silently if the template doesn't exist.
- Commit alongside `GOAL.md` in the existing initial commit at lines 88-95 so it's version-controlled.
- Also append/replace the `CLAUDE.md` snippet (see §4b).

### 3. `.ralph/config.yaml` knobs

Extend the flat-key parser in `ralph.sh:11-28` and `specs/config.md`:

- `sandbox_enabled: true` (default) — when `false`, ralph skips `code-exec wrap` and invokes `claude` directly (debug escape hatch).
- `sandbox_tier: os` — passed as `--tier` to `code-exec wrap`.
- `sandbox_extra_domains: "foo.example.com,bar.example.com"` — comma-separated; spliced into `allowed_domains` by `prepare_worktree()` before writing the profile.
- `sandbox_extra_writable_paths: "/opt/project-cache"` — ditto.

Runtime knobs (`sandbox_enabled`, `sandbox_tier`) stay bash-parsed. List knobs (`sandbox_extra_*`) parsed in Python via a ~10-line `_read_flat_yaml()` helper in `worktree.py` that mirrors `read_config` semantics.

### 4. `invoke_claude` wraps with `code-exec`

Edit `ralph.sh:168-208`. Pseudocode:

```bash
invoke_claude() {
  local prompt="$1" logfile="$2" session="$3"
  local session_flag=""
  case "$session" in
    continue) session_flag="--continue" ;;
    fresh)    session_flag="" ;;
    *) die "invalid session mode: $session" ;;
  esac

  local wrap_cmd=()
  if [[ "$RALPH_SANDBOX_ENABLED" == "true" ]]; then
    ensure_cmd code-exec
    wrap_cmd=(code-exec wrap --tier "$RALPH_SANDBOX_TIER" --profile .sandbox/profile.json --)
  fi

  # ... existing TIMEOUT_CMD detection ...

  "$TIMEOUT_CMD" "${RALPH_TIMEOUT_MINUTES}m" \
    "${wrap_cmd[@]}" \
    "$RALPH_CLAUDE_CMD" \
      --print \
      --permission-mode "$RALPH_PERMISSION_MODE" \
      --allowed-tools "$RALPH_ALLOWED_TOOLS" \
      $session_flag \
    < "$prompt" 2>&1 | tee "$logfile"
}
```

Add defaults near `ralph.sh:30-38`:
```bash
RALPH_SANDBOX_ENABLED=$(read_config sandbox_enabled true)
RALPH_SANDBOX_TIER=$(read_config sandbox_tier os)
```

Notes:
- `code-exec wrap` streaming passthrough (sandbox-env §7) is what keeps `tee "$logfile"` working.
- Keep `--permission-mode` and `--allowed-tools` for now — defense-in-depth. A follow-up can relax to `bypassPermissions` + `Write,Read,Edit,Glob,Grep,Bash` once the sandbox layer is battle-tested.
- `ensure_cmd code-exec` turns a missing dependency into a clean error.

### 4b. CLAUDE.md guidance — Bash-tool output redirection

`code-exec wrap` redirects the output of the single `claude` process it spawns, but once Claude Code is running inside, every command Claude executes via its own Bash tool is a subprocess of `claude` that the sandbox does not individually intercept — its output streams back into Claude's own conversation context. To keep Claude's context clean, we ship a `CLAUDE.md` snippet as part of the worktree template that instructs Claude Code to apply the same redirect-and-read-on-failure pattern to its own Bash tool use.

- **New file**: `ralph-harness/templates/CLAUDE.md.snippet` — appended to (or installed as) `<worktree>/CLAUDE.md` by `prepare_worktree()`. If a project already has a `CLAUDE.md`, the snippet is appended inside a delimited section that `prepare_worktree()` can idempotently rewrite on subsequent runs.
- **Snippet contents** (concise, imperative, matches Claude Code's style):

  ```markdown
  <!-- begin: ralph sandbox execution conventions -->
  ## Shell command execution

  When running shell commands via the Bash tool, redirect stdout and stderr to a log file under `/tmp/code-exec/` instead of letting them stream into the conversation:

  ```bash
  mkdir -p /tmp/code-exec
  EXEC_ID="claude-$(date +%s)-$$-$RANDOM"
  my_command > /tmp/code-exec/$EXEC_ID.log 2>&1
  echo "exit=$? log=/tmp/code-exec/$EXEC_ID.log"
  ```

  Rules:
  - Only report the exit code and log path back to the user.
  - Do **not** read the log file when the command succeeds (exit 0).
  - On non-zero exit, read the log file to diagnose the failure.
  - Exceptions: tiny probes like `pwd`, `ls`, `git status` can run inline — the rule is about commands whose output would otherwise bloat the conversation (tests, builds, installers, long-running scripts).
  - `/tmp/code-exec/` is writable inside the sandbox; do not try to write logs elsewhere.
  <!-- end: ralph sandbox execution conventions -->
  ```

- **Rationale**: this is a *convention*, not an enforcement mechanism. The sandbox cannot force Claude to obey it. But combined with `code-exec wrap`'s own log-redirection (sandbox-env §9), the overall system achieves the same end: the LLM rarely sees raw command output, context windows stay small, and failure diagnostics are always available via a known log path.
- **Idempotency**: `prepare_worktree()` searches for the `<!-- begin: ralph sandbox execution conventions -->` / `<!-- end: ... -->` markers and replaces the block if found, appends if not. Ensures template upgrades propagate without duplication.

### 5. Executor env

`ralph_daemon/executor.py:22-43` already inherits the full environment, so `code-exec` is found on PATH. No change unless ralph starts managing its own venv for `code-exec` — in that case add a `RALPH_CODE_EXEC_CMD` override (future work).

### 6. Docs

- `ralph-harness/specs/config.md` — document the new sandbox knobs, `.sandbox/profile.json`, the `code-exec` dependency.
- `sandbox-env/README.md` — document `wrap` subcommand and profile-file semantics.

## Critical files

| File | Change |
|---|---|
| `ralph-harness/templates/sandbox-profile.json` | **New.** Profile from §1. |
| `ralph-harness/templates/CLAUDE.md.snippet` | **New.** Bash-tool output redirection convention (§4b). |
| `ralph-harness/ralph_daemon/worktree.py` (`prepare_worktree`, 50-96) | Copy sandbox profile template into `<worktree>/.sandbox/profile.json`; splice `sandbox_extra_domains` / `sandbox_extra_writable_paths`; append/replace the CLAUDE.md snippet between delimiters. |
| `ralph-harness/ralph.sh:30-38` | Add `RALPH_SANDBOX_ENABLED`, `RALPH_SANDBOX_TIER` reads. |
| `ralph-harness/ralph.sh:168-208` | `invoke_claude` wraps in `code-exec wrap` when enabled. |
| `ralph-harness/specs/config.md` | Document new knobs + `.sandbox/profile.json`. |

## Verification

1. **Worktree prep**: create a fresh ralph worktree, confirm `.sandbox/profile.json` exists and is part of the initial commit. Confirm `CLAUDE.md` contains the delimited sandbox-conventions block exactly once.
2. **End-to-end loop**: `ralph run` in a scratch repo with a trivial `GOAL.md`. Confirm (a) implementer iteration runs to completion inside `code-exec wrap`; (b) stdout/stderr still lands in `state/logs/impl-*.log`; (c) exit code still maps correctly in `executor.handle_exit`.
3. **Cross-worktree write attempt**: inject via `GOAL.md` — have claude try `echo hi > ../other-worktree/foo`. Should fail; claude observes the error; ralph continues.
4. **Secrets blocked**: inject a goal that tries `cat ~/.ssh/id_rsa`. Should fail; nothing shows up in log. Denial appears in `~/.local/state/code-exec/denials.jsonl` with a `suggested_profile_patch`.
5. **Network**: inject a goal that curls `https://evil.example.com` → blocked. `https://registry.npmjs.org/` → succeeds.
6. **Escape hatch**: `sandbox_enabled: false` → `invoke_claude` runs `claude` directly. Default stays `true`.
7. **Missing code-exec error path**: rename the `code-exec` binary, run ralph with `sandbox_enabled: true` → clean "required command not found" from `ensure_cmd`.
8. **Concurrent worktrees**: two worktrees via daemon, neither can see or write into the other's tree.
9. **CLAUDE.md idempotency**: run `prepare_worktree()` twice on the same worktree; the sandbox-conventions block should appear exactly once. Upgrade the snippet in the template and re-run; the block should be replaced in-place, not duplicated.

## Sequencing

- This spec depends entirely on `specs/sandbox_env_parity.md` shipping first. In particular, `code-exec wrap`, the profile loader, `fail_if_unavailable`, and the permission-denial telemetry must all be available before the ralph-harness changes can be tested end-to-end.
- The CLAUDE.md convention (§4b) is orthogonal to the sandbox work and could be shipped first as a standalone quality-of-life improvement — it only needs `/tmp/code-exec/` to be writable, which is already true without the sandbox.
