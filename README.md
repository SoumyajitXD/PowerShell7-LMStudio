# PowerShell7 LM Studio Plugin (V3.0.0)

Persistent, async-capable, token-lean **PowerShell 7.x** agent shell for LM Studio on Windows 11, backed by a real PowerShell AST policy engine.

> **Important Security Notice (Honest Threat Model)**: Windows host execution is **NOT an OS sandbox**. Execution modes are controlled exclusively by the human in LM Studio UI; AI models cannot escalate their own mode or workspace roots.
> - **What AST policy protects**: blocks obfuscation, `iex`, `-EncodedCommand`, module/path-qualified smuggling, splatting bypasses on write/delete/nav, alias evasion, sensitive PSDrive mutations, `$env:*`/variable/redirection/pipeline escapes outside workspace roots, dangerous `git -c` config injections, and network cmdlets in `read-only`/`default` modes.
> - **What unsandboxed interpreters can still do in `default` mode**: `python`, `node`, `dotnet`, `npm`, `npx`, and `gradlew` run as normal host processes under your Windows user account. Once launched, code inside those scripts is outside PowerShell AST visibility. Use `read-only` mode when you want zero arbitrary script execution.

## Features
- **PowerShell 7.x Only**: Strictly rejects Windows PowerShell 5.x (`powershell.exe`).
- **Persistent Session Pool (`SessionManager`)**: Keeps `cwd`, variables, and active venvs across calls with cryptographically random per-command sentinel framing, timeout/crash auto-recovery, parent-PID watchdog self-exit (works in both `FullLanguage` and `ConstrainedLanguage`), and 8 GB RAM safeguards (max 3 default / 6 cap concurrent sessions, 3 min idle TTL; AST parser 90 s idle TTL).
- **Async Background Jobs (`JobManager`)**: Supports `background: true`, `yieldMs`, incremental `read`, `write_stdin`, and Windows process-tree cleanup (`taskkill /PID <pid> /T /F`).
- **Real PowerShell AST Shell Judge**: Uses `[System.Management.Automation.Language.Parser]::ParseInput(...)` in a persistent worker with alias normalization, redirection scanning (including expression redirections), finite-alternative variable tracking, workspace root canonicalization, and bash-ism syntax hints.
- **Smart Output Budgeting (`OutputStore`)**: Default 12 KB head+tail inline budget with ANSI/CLIXML stripping and spill-to-disk pagination/regex grep via `shell_read_output`.
- **Lean 6-Tool Surface**: `shell_exec`, `shell_session`, `shell_read_output`, `shell_inspect_command`, `get_powershell7_config`, `diagnose_powershell7`.
- **Compact Prompt Preprocessor**: Toggleable (`injectShellGuidance`, default `true`) hint (`<= 120` tokens) reminding models to use PowerShell 7 syntax.

## Execution Modes
1. `disabled` — Diagnostics and config only.
2. `read-only` — Strict AST allowlist, workspace-scoped reads, `ConstrainedLanguage` mode.
3. `default` *(default)* — Workspace-safe local dev/build/test workflows.
4. `supervised` — Auto-Review policy mode; returns `approval_required` for high-risk commands (`@lmstudio/sdk 1.5.0` does not support mid-tool-call interactive approval prompts inside `withToolsProvider`).
5. `turbo` — Disabled by default. Requires explicit double-opt-in (`executionMode = "turbo"` AND `confirmUnsafeTurboMode = true`). Catastrophic tripwires stay ON unless separately disabled.

## Configuration Knobs (LM Studio UI)
| Setting | Default | Purpose |
|---|---|---|
| `executionMode` | `default` | `disabled`, `read-only`, `default`, `supervised`, or `turbo` |
| `confirmUnsafeTurboMode` | `false` | Required double-opt-in toggle for `turbo` mode |
| `disableCatastrophicTripwires` | `false` | Turbo-only toggle to disable catastrophic safety tripwires |
| `workspaceRoots` | `[]` | Additional allowed workspace roots (LM Studio working dir is auto-included) |
| `allowedSupervisedTools` | `[]` | Extra native executable names allowed in `supervised` mode |
| `allowNetworkInSupervised` | `false` | Permits network/package commands in `supervised` mode |
| `defaultTimeoutSeconds` | `30` | Default per-command timeout (1–300 s) |
| `maxTimeoutSeconds` | `300` | Maximum per-command timeout (5–600 s) |
| `inlineOutputMaxBytes` | `12288` | Inline stdout+stderr head+tail budget before spilling to disk |
| `maxSessions` | `3` | Max concurrent persistent `pwsh.exe` sessions (1–6) |
| `sessionIdleTtlSeconds` | `180` | Idle persistent session reap TTL (60–3600 s) |
| `stripAnsiOutput` | `true` | Strip ANSI color/cursor codes to save tokens |
| `injectShellGuidance` | `true` | Append compact (`<= 120` tokens) trailing `[PS7-SHELL]` tool-role footnote |
| `auditLogPath` | `.powershell7-audit.jsonl` | Secret-redacted JSONL audit log path |
| `outputStoreDirectory` | `.powershell7-outputs` | Spill-to-disk directory for `shell_read_output` |
| `powershellPathMode` / `manualPowerShellPath` | `auto` / `""` | Global `pwsh.exe` auto-detect or manual override (PS 5.x rejected) |

## Tool Surface (6 Tools)
- `shell_exec` — Run PowerShell 7 commands ONLY (persistent session, `background`/`yieldMs`, `isolated`). Never pass LM Studio tool names here.
- `shell_session` — Manage persistent sessions and async jobs (`list`, `create`, `reset`, `read`, `write_stdin`, `kill`).
- `shell_read_output` — Paginate or regex-grep spilled/job stdout & stderr logs by `runId` or `jobId`.
- `shell_inspect_command` — Dry-run AST Shell Judge inspection without executing.
- `get_powershell7_config` — Call directly (no args): active mode, workspace roots, session count, and security boundaries.
- `diagnose_powershell7` — Call directly (no args): real end-to-end PS7 health, PATH parity, native round-trips, Unicode/JSON, and AST parser check.

## Process Lifecycle & Zero-Zombie Behavior
- `@lmstudio/sdk` 1.5.0 exposes no plugin-unload hook on `PluginContext`.
- **Toggling the plugin OFF in LM Studio UI** may keep the Node host (`lms dev`) alive in the background; idle `pwsh.exe` workers automatically self-reap after **90 s** (`AstParserWorker`) and **180 s** (`SessionManager` default).
- **Stopping/reloading the plugin host** kills all workers immediately via `SIGINT`/`SIGTERM`/`beforeExit` async `dispose()` and synchronous `exit` `disposeSync()`.
- **Abrupt crash / `TerminateProcess`** (where no JS exit handler runs): every `pwsh.exe` worker (`AstParserWorker`, `default`, and `read-only` `ConstrainedLanguage` sessions) runs an in-worker parent-PID watchdog and `stdin` EOF exit check and self-terminates within ≤ 4 s.

## Scripts
```powershell
npm run typecheck
npm run build
npm test
npm run dev
```

See [V3_OVERHAUL_ARCHITECTURE.md](docs/V3_OVERHAUL_ARCHITECTURE.md) for P0 root-cause forensics and design details.

## License
Apache-2.0
