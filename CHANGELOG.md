# Changelog

## 3.0.0 (2026-12-27)

Final V3.0.0 release following manual runtime verification inside LM Studio `0.4.32+3` (clean `Write-Error` stderr, `Start-Sleep` classified as `utility_wait`, and 0 surviving plugin `pwsh.exe` workers after stopping `lms dev`).

### Architecture Overhaul & Root-Cause Fixes
- Replaced cold-spawn execution and regex `riskScanner.ts` with a persistent `SessionManager`, async `JobManager`, `OutputStore`, and real PowerShell `AstParserWorker` + `shellJudge`.
- Removed legacy `src/powershell.ts`, `src/ps1Files.ts`, `src/riskScanner.ts`, and `tests/regression.test.mjs`.
- Streamlined tool surface to 6 tools: `shell_exec`, `shell_session`, `shell_read_output`, `shell_inspect_command`, `get_powershell7_config`, `diagnose_powershell7`.
- Added 5 human-controlled execution modes (`disabled`, `read-only`, `default`, `supervised`, double-opt-in `turbo`) and catastrophic safety tripwires.
- Fixed PATH/executable resolution drift with case-insensitive Windows env deduplication, `%VAR%` expansion, `dirname(pwshPath)` prepending, and targeted secret blocklisting (no longer strips `SESSIONNAME`, `VIRTUAL_ENV`, etc.).
- Fixed silent native binary execution (`python`, `git`, `node`, `pwsh`) with UTF-8 encodings, random sentinel framing, and explicit stream flushes.
- Removed `$Error` scraping so `-ErrorAction SilentlyContinue` no longer causes false failures.
- Fixed false-green `diagnose_powershell7` to perform real native round-trips, Unicode/JSON checks, AST health checks, and fail `executionHealthy` on any drift or failure.

### Process Lifecycle & Zero-Zombie Hardening
- **Confirmed `@lmstudio/sdk` 1.5.0 lacks plugin-unload hooks**: `PluginContext` (`node_modules/@lmstudio/sdk/dist/index.d.ts:6522-6555`) exposes only `withConfigSchematics`, `withGlobalConfigSchematics`, `withPredictionLoopHandler`, `withPromptPreprocessor`, `withToolsProvider`, and `withGenerator` (no `onUnload`, `onDisable`, `onDisconnect`, or `dispose` hook).
- **Prediction-abort vs. shutdown separation**: Removed `runtimeRef.current?.dispose()` from `ctl.onAborted` (which fires on prediction abort) so stopping one chat turn does not destroy persistent sessions; per-call cancellation stays on `ctx.signal`.
- **Async & synchronous shutdown (`src/runtime/processTreeKiller.ts`, `src/index.ts`, `src/toolsProvider.ts`)**: Added `killProcessTreeSync(pid)` (`execFileSync("taskkill", ["/PID", pid, "/T", "/F"], { windowsHide: true, timeout: 2000, stdio: "ignore" })` with `process.kill(pid, "SIGKILL")` fallback) and `disposeSync()` across `AstParserWorker`, `SessionManager`, `JobManager`, and `PluginRuntime`. Wired async `dispose()` to `SIGINT`/`SIGTERM`/`beforeExit` and `disposeSync()` to `exit`.
- **In-worker parent-PID watchdog + strict `stdin` EOF exit (crash / `TerminateProcess` proofing)**:
  - Both `AstParserWorker` and `SessionManager` pass `PS7_PARENT_PID` (`String(process.pid)`) into the worker environment.
  - `AstParserWorker` runs an explicit `[Console]::In.ReadLineAsync()` loop that calls `exit 0` immediately on `stdin` EOF (`$null`) and checks `[System.Diagnostics.Process]::GetProcessById($__ps7_ppid)` every 1.5 s.
  - `SessionManager` launches a background parent-PID watchdog runspace (`BeginInvoke()`) in `FullLanguage` *before* any optional `ConstrainedLanguage` switch, polling `GetProcessById($id)` every 1.0 s and calling `[System.Environment]::Exit(0)` if the Node host dies — verified in both `default` and `read-only` (`ConstrainedLanguage`) modes.
- **Tightened idle RAM TTLs for 8 GB hosts**: `AstParserWorker` default idle TTL is **90 s** (`.unref()`'d timer) and `sessionIdleTtlSeconds` default in `src/config.ts` (and `SessionManager` fallback) is **180 s**.

### AST Security Hardening
- **`$env:*` / expandable-string write-target protection**: `astParserWorker.ts` emits structured `argDetails` (`isLiteral`, `isExpandable`, `hasSubExpression`, `paramName`) and tracks variable assignments referencing `$env:*` / simple expandable strings. `workspaceGuard.ts` adds `resolveStaticPathCandidates()` (fails closed on `$(...)`, unresolved `$env:*`, or unresolved variables) and hardens `isPathInsideRoots()` to never treat unexpanded `$env:*`/`$var` strings as relative paths inside `cwd`.
- **Session CWD validation & relative navigation**: `SessionManager` auto-rehomes idle sessions whose `cwd` falls outside active `workspaceRoots`, exposes `getSessionCwd()`, and validates explicit `cwd` overrides against `workspaceRoots` in non-turbo modes. `Set-Location`/`Push-Location`/`Pop-Location` are tracked in `NAVIGATION_CMDLETS` with sequential `simulatedCwd` evaluation across statements.
- **Module-qualified & path-qualified smuggling**: `splitModuleQualifier()` normalizes module-qualified calls (e.g., `Microsoft.PowerShell.Utility\Invoke-Expression`) before alias/allowlist/denylist/catastrophic checks. Path-qualified executables (`.\evil.ps1`, `& "C:\Windows\System32\cmd.exe"`) fail closed (while workspace-local `.\gradlew.bat` is allowed in `default`).
- **Splatting bypass (`@var`)**: `astParserWorker.ts` detects `VariableExpressionAst` with `Splatted = true`; `shellJudge.ts` fails closed on write, delete, copy, move, rename, archive, transcript, and navigation cmdlets using splatting.
- **Dynamic execution & alias/function evasion**: Blocked `Invoke-Command` (`icm`), `Start-Job` (`sajb`), `Start-ThreadJob`, `Register-ScheduledJob`, `Import-Module` (`ipmo`), `Add-Type`, `New-Object`, `Set-Alias` (`sal`), `New-Alias` (`nal`), `Remove-Alias`, `ForEach-Object -Parallel`, and `[scriptblock]::Create(...)`. Extracted `FunctionDefinitionAst` names (bodies recursively audited by `FindAll`) and blocked function definitions in `read-only`.
- **PSDrive escapes**: Added `getSensitivePsDrivePrefix()` and blocked writes/deletes/navigation targeting `Env:`, `HKLM:`, `HKCU:`, `HKCR:`, `HKU:`, `HKCC:`, `Cert:`, `Alias:`, `Function:`, `Variable:`, and `WSMan:`.
- **Complete file-write & pipeline-write coverage**: Added `Set-Item`, `Export-Csv`, `Export-Clixml`, `Export-Json`, `Start-Transcript`, `Stop-Transcript` to `WORKSPACE_WRITE_CMDLETS`; added `pipelineInputExprs` extraction and validation for destructive/write pipeline targets.
- **Network & git config-injection hardening**: Separated `NETWORK_CMDLETS` (`Invoke-WebRequest`, `Invoke-RestMethod`, `Start-BitsTransfer`, `Test-NetConnection`), blocked in `read-only`/`default` and governed by `allowNetworkInSupervised` in `supervised`. Blocked `git -c core.sshCommand=...`, `git -c core.fsmonitor=...`, `git -c alias.x=...` (including inline `-ccore...`) in both `read-only` and `default`.
- **Real-world dev ergonomics**: Added `npx` (`npx tsc --noEmit`) and workspace-local `.\gradlew.bat` support in `default` (blocked in `read-only`).

### Policy Classification, Stderr Polish & Small-Model Ergonomics
- **Reclassified `Start-Sleep` (and alias `sleep`)**: Moved out of `WORKSPACE_WRITE_CMDLETS` into `UTILITY_WAIT_CMDLETS` (`utility_wait` capability, allowed in `default`/`supervised`, blocked in `read-only`, never tagged `workspace_write`). `Write-Warning`, `Write-Error`, `Write-Verbose`, `Write-Debug`, `Out-Null`, `Out-String`, `Format-Table`, `Format-List`, `ConvertTo-Json`, and `ConvertFrom-Json` are classified in `READ_ONLY_CMDLETS`.
- **Cleaned orphaned `Line | ~~~` stderr frames**: `stripInternalWrapperStderr()` in `src/runtime/sessionManager.ts` strips internal `Line | N | . $__ps7_sb` frames and orphaned empty `Line |\n     |  ~~~~~~~~~~~` frames where PowerShell 7 omitted the `. $__ps7_sb` source line, folding `| <message>` back onto the header line while preserving real user script error frames.
- **Timeout status & summary formatting**: Background/`yieldMs` jobs propagate `status: "timed_out"`, `timedOut: true`, and `cancelled: true` on `killed`. `buildSummary` includes `(jobId=...)` on timeouts and prints `exit=null` when `exitCode` is `null`.
- **Small-model tool routing & hints**:
  - Toggleable trailing `[PS7-SHELL]` prompt preprocessor footnote (`<= 120` tokens) separates all 6 tool roles and forbids calling direct tools inside `shell_exec`, while keeping LM Studio auto chat titles intact.
  - `buildSummary()` appends the top actionable `policy.hints[0]` directly on `policy_blocked`, `syntax_error`, and `approval_required`.
  - Tightened `shell_exec`, `diagnose_powershell7`, and `get_powershell7_config` descriptions for non-overlapping routing.
  - `shell_session` auto-resolves `sessionId` as `jobId` for `read`/`write_stdin`/`kill`, and every `ok: false` response includes a clear `error` string and 1-line usage hint.
  - `shell_read_output` falls back to `JobManager.readJobOutputSlice()` so models can read/grep background jobs via either `runId` or `jobId`.
  - `shell_inspect_command` consistently returns `ok: true` even on syntax errors (with `verdict.allowed: false`, `verdict.status: "syntax_error"`, and `syntaxErrors`).

### Verification
- `npm run build && npm test` passing cleanly across `tests/unit.test.mjs`, `tests/ast-security.test.mjs`, and `tests/integration.test.mjs`, including all 5 execution modes (`disabled`, `read-only`, `default`, `supervised`, `turbo` downgraded & confirmed), `Start-Sleep`/`sleep` (`utility_wait`), orphaned `Line | ~~~` stderr cleanup, and hard-kill anti-orphan self-exit tests.
- Manual runtime verification in LM Studio `0.4.32+3` passed (`Write-Error` stderr clean, `Start-Sleep` classified as `utility_wait`, 0 surviving plugin `pwsh.exe` workers after stopping `lms dev`).
