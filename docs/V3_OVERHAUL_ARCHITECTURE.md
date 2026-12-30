# PowerShell7 LM Studio Plugin — V3.0.0 Architecture & Forensics

**Status**: Released as **3.0.0** — compiled, unit-tested, AST-security-tested, Windows `pwsh.exe` integration-tested (including all 5 execution modes, `dispose()`, and hard-kill anti-orphan self-exit verification), and manually verified inside LM Studio `0.4.32+3`.

**License**: Apache-2.0 (preserved).

---

## 1. Root-Cause Forensics of the 5 P0 Defects (`TestDev2_2.md`)

1. **PATH / Executable Resolution Drift**
   - *Cause*: `src/powershellPath.ts` previously used a hyper-restrictive static `WINDOWS_SAFE_ENV_ALLOWLIST` that dropped runtime/tool env vars (`VIRTUAL_ENV`, `PYTHONHOME`, `PYTHONPATH`, `NODE_PATH`, `JAVA_HOME`, `GOPATH`, `CARGO_HOME`, `WSLENV`), never expanded `%VAR%` references in `Path`, never prepended `dirname(pwshPath)`, and used a broad `SECRET_ENV_KEY_PATTERN` that matched `session`/`auth` (dropping `SESSIONNAME`). `probeExecutable` also checked `python` with empty `fallbackPaths: []`.
   - *V3 Fix*: Case-insensitive Windows env deduplication (emits a single `PATH` key), targeted secret blocklist (`SECRET_ENV_KEY_PATTERN`), `%VAR%` expansion, `dirname(pwshPath)` prepending, `PYTHONUTF8=1` & `PYTHONIOENCODING=utf-8` defaults, and versioned standard-location probes for both `pwsh` and `python`.

2. **Silent Native Binary Execution Failure**
   - *Cause*: Stripped runtime env vars combined with `& { ... } 6>&1` wrapping and silent `catch {}` around sentinel JSON parsing caused native commands to drop output or return `exitCode: 0` with empty stdout/stderr.
   - *V3 Fix*: Persistent `pwsh.exe` worker sessions using `stdin` framing with cryptographically random per-command markers (`__PS7_OUT_END_<nonce>__` on stdout, `__PS7_ERR_META_<nonce>__:<json>` on stderr), UTF-8 without BOM encodings, explicit `[Console]::Out.Flush()` / `[Console]::Error.Flush()`, and accurate `$global:LASTEXITCODE` capture.

3. **Broken Error Classification (`$Error` Scraping)**
   - *Cause*: The V1 wrapper snapshotted `$Error.Count` before execution and treated any increment as a failure (`hasPsErrors = errorCount > 0 || ...`), falsely failing commands like `Get-Command pwsh -ErrorAction SilentlyContinue`.
   - *V3 Fix*: Removed `$Error` scraping entirely. Commands fail only on timeout, cancellation, terminating PowerShell exceptions (`try/catch`), or non-zero native exit code (`$LASTEXITCODE`).

4. **False-Green `diagnose_powershell7`**
   - *Cause*: Returned `ok: true` and `executionHealthy: true` even when `pathDriftDetected: true` and child `pwsh` missed all host-available binaries. It also never executed a native binary smoke check.
   - *V3 Fix*: `diagnose_powershell7` runs real end-to-end checks inside the plugin runtime: PS 7 version check (rejects 5.x), `PATHEXT`/`Path` parity, `Get-Command` resolution, real native round-trips (`pwsh -NoLogo -NoProfile -NonInteractive -Command "'ok'"` and `python --version`), Unicode round-trip (`中文测试 / 🚀`), JSON round-trip, and AST parser health. Marks `executionHealthy: false` if any check fails.

5. **Cold-Spawn Latency & Token Bloat**
   - *Cause*: Every call cold-spawned `pwsh.exe`, lacked persistent `cwd`/variables/background jobs, defaulted to 64 KB stdout + 64 KB stderr inline, and returned 26+ redundant keys per call.
   - *V3 Fix*: Persistent `SessionManager` pool (default max 3, 180 s idle TTL; AST parser 90 s idle TTL), `JobManager` for async/interactive jobs, `OutputStore` with 12 KB head+tail inline budget and spill-to-disk pagination (`shell_read_output`), and a lean 6-tool surface.

---

## 2. SDK Inspection Findings (`@lmstudio/sdk` 1.5.0)

- **Mid-tool-call confirmations**: `ToolCallContext` (`dist/index.d.ts`) exposes **only** `status(text)`, `warn(text)`, `signal`, and `callId`. There is **no** interactive approval/confirmation prompt API inside `withToolsProvider` tool handlers. (`requestConfirmToolCall` exists only on the deprecated-WIP `ProcessingController`.)
- Consequently, `supervised` mode honestly implements a **strict Auto-Review policy mode** returning structured `approval_required` responses rather than faking an interactive prompt.
- `ToolsProviderController` inherits `getWorkingDirectory()`, `abortSignal`, `onAborted()`, `getPluginConfig()`, and `getGlobalPluginConfig()`.
  - **Lifecycle design**: `BaseController.onAborted` (`dist/index.d.ts:496-504`) explicitly fires when a **prediction is aborted** (not solely on plugin exit). `PluginContext` (`dist/index.d.ts:6522-6555`) exposes only 6 registration methods and has **no** plugin-unload/disable hook. Therefore `createToolsProvider` handles per-call cancellation via `ctx.signal`; `src/index.ts` wires async `dispose()` to `SIGINT`/`SIGTERM`/`beforeExit` and synchronous `disposeSync()` (`killProcessTreeSync`) to `exit`; and every worker (`AstParserWorker`, `default`, and `read-only` `ConstrainedLanguage` sessions) carries an in-worker parent-PID watchdog (90 s AST idle TTL, 180 s default session idle TTL) so even `TerminateProcess` leaves zero orphaned `pwsh.exe` processes.
- `PromptPreprocessor` is available via `withPromptPreprocessor` and injects a compact (`<= 120` tokens), toggleable (`injectShellGuidance`) guidance block. Because `PromptPreprocessorController` omits `createContentBlock` (`Omit<ProcessingController, "createContentBlock" | "setSenderName">`), system-role injection is not available from a prompt preprocessor; guidance is appended as a **trailing footnote** (`${text}\n\n${guidance}`) so LM Studio's auto chat-title generator preserves the user's real prompt title.

---

## 3. Execution Modes (Human-Controlled Only)

| Mode | Behavior |
|---|---|
| `disabled` | Blocks all execution; config & diagnostics only. |
| `read-only` | Strict AST allowlist, workspace-scoped reads, zero writes/redirections/env mutations/network, `ConstrainedLanguage` mode. |
| `default` *(default)* | Read-only + workspace-safe dev/build/test commands (`python`, `node`, `dotnet`, `git` local ops, workspace edits). Blocks out-of-workspace writes, obfuscation, `iex`, `-EncodedCommand`, env mutation, PS 5.x, `wsl -e`, destructive git. |
| `supervised` | Auto-Review mode: allows optional `allowedSupervisedTools` and `allowNetworkInSupervised` inside workspace roots; returns structured `approval_required` for high-risk commands. |
| `turbo` | **Disabled by default.** Requires both `executionMode = "turbo"` AND `confirmUnsafeTurboMode = true`. Catastrophic tripwires remain ON unless `disableCatastrophicTripwires = true`. |

**Honest Security Boundary**: Windows host execution is **NOT an OS sandbox**. No tool can modify `executionMode`, `workspaceRoots`, `confirmUnsafeTurboMode`, or tripwires. AST policy blocks PowerShell-level bypasses, obfuscation, splatting escapes, alias/function evasion, PSDrive mutations, and out-of-workspace writes/pipes/redirections — however, unsandboxed interpreters (`python`, `node`, `dotnet`, `npm`, `npx`, `gradlew`) run as standard host processes inside `default` mode, so code executed *inside* those runtimes is outside PowerShell AST visibility.

---

## 4. Tool Surface (6 Tools)

Removed legacy `create_ps1_file`, `run_ps1_file`, and `delete_ps1_file` to reduce tool-selection confusion for 1.7B–4B local models:

1. `shell_exec` — Run commands in persistent sessions, detached background jobs (`background: true` / `yieldMs`), or one-shot (`isolated: true`).
2. `shell_session` — Manage sessions and async jobs (`list`, `create`, `reset`, `read`, `write_stdin`, `kill`).
3. `shell_read_output` — Paginate or regex-grep spilled stdout/stderr logs by `runId`.
4. `shell_inspect_command` — Dry-run AST Shell Judge inspection without executing.
5. `get_powershell7_config` — Read-only config, mode, workspace roots, session count, and limitations.
6. `diagnose_powershell7` — Real end-to-end health & PATH parity diagnostics.
