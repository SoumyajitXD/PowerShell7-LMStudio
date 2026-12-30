import {
  tool,
  type PromptPreprocessorController,
  type Tool,
  type ToolsProviderController,
} from "@lmstudio/sdk";
import { randomBytes } from "crypto";
import { z } from "zod";
import { appendAuditLog, resolveConfiguredPath, sha256 } from "./audit";
import {
  configSchematics,
  globalConfigSchematics,
  loadRuntimeConfig,
  resolveEffectiveExecutionMode,
} from "./config";
import { OutputStore } from "./outputStore";
import {
  buildSanitizedChildEnv,
  getCommonHostExecutableProbes,
  getEnvValueCaseInsensitive,
  getPathDirectoryCount,
  resolvePowerShellExecutable,
} from "./powershellPath";
import { JobManager } from "./runtime/jobManager";
import { SessionManager } from "./runtime/sessionManager";
import { AstParserWorker } from "./security/astParserWorker";
import { evaluateShellJudge } from "./security/shellJudge";
import { isPathInsideRoots } from "./security/workspaceGuard";
import type { RuntimeConfig, ShellExecResult } from "./types";
import { PLUGIN_VERSION } from "./version";

export interface PluginRuntime {
  sessionManager: SessionManager;
  jobManager: JobManager;
  astWorker: AstParserWorker;
  dispose: () => Promise<void>;
  disposeSync: () => void;
}

const GUIDANCE_MARKER = "[PS7-SHELL]";

export function createPluginRuntime(
  getConfig: () => RuntimeConfig,
  defaultCwd?: string,
): PluginRuntime {
  const getPwshConfig = () => {
    const cfg = getConfig();
    return {
      mode: cfg.powershellPathMode,
      manualPath: cfg.manualPowerShellPath,
    };
  };

  const sessionManager = new SessionManager({
    getPwshConfig,
    maxSessions: getConfig().maxSessions,
    idleTtlSeconds: getConfig().sessionIdleTtlSeconds,
    defaultCwd,
  });

  const jobManager = new JobManager({
    getPwshConfig,
    defaultCwd,
  });

  const astWorker = new AstParserWorker(getPwshConfig);

  return {
    sessionManager,
    jobManager,
    astWorker,
    dispose: async () => {
      await Promise.all([
        jobManager.dispose(),
        sessionManager.dispose(),
        astWorker.dispose(),
      ]);
    },
    disposeSync: () => {
      jobManager.disposeSync();
      sessionManager.disposeSync();
      astWorker.disposeSync();
    },
  };
}

function buildCompactGuidance(cfg: RuntimeConfig): string {
  const { effectiveMode } = resolveEffectiveExecutionMode(
    cfg.executionMode,
    cfg.confirmUnsafeTurboMode,
  );
  const root = cfg.workspaceRoots[0] ?? process.cwd();
  return `${GUIDANCE_MARKER} PowerShell 7 (mode=${effectiveMode}, cwd=${root}). Use PowerShell syntax ($env:VAR, Remove-Item, Select-String), NOT bash. Tool roles: shell_exec = PS7 commands ONLY; shell_session = sessions/async jobs; shell_read_output = read/grep logs; shell_inspect_command = dry-run AST check; diagnose_powershell7 & get_powershell7_config = call directly (never inside shell_exec).`;
}

export async function preprocessPrompt(
  ctl: PromptPreprocessorController,
  userMessage: any,
): Promise<any> {
  const cfg = loadRuntimeConfig({
    pluginConfig: ctl.getPluginConfig(configSchematics),
    globalConfig: ctl.getGlobalPluginConfig(globalConfigSchematics),
    workingDirectory: safeGetWorkingDirectory(ctl),
  });

  if (!cfg.injectShellGuidance) {
    return userMessage;
  }

  try {
    const text =
      typeof userMessage?.getText === "function"
        ? String(userMessage.getText())
        : typeof userMessage === "string"
          ? userMessage
          : "";
    if (!text || text.includes(GUIDANCE_MARKER)) {
      return userMessage;
    }

    // Append guidance as a trailing footnote so LM Studio's auto chat-title
    // generator reads the user's real prompt instead of "[PS7-SHELL] ...".
    // @lmstudio/sdk 1.5.0 omits createContentBlock from PromptPreprocessorController,
    // so roleOverride="system" injection is not available in prompt preprocessors.
    const guidance = buildCompactGuidance(cfg);
    if (typeof userMessage?.replaceText === "function") {
      userMessage.replaceText(`${text}\n\n${guidance}`);
      return userMessage;
    }
    return `${text}\n\n${guidance}`;
  } catch {
    return userMessage;
  }
}

function safeGetWorkingDirectory(ctl: { getWorkingDirectory?: () => string }): string {
  try {
    const dir = ctl.getWorkingDirectory?.();
    if (typeof dir === "string" && dir.trim().length > 0) return dir.trim();
  } catch {
    // fallback
  }
  return process.cwd();
}

function makeRunId(): string {
  return `r_${Date.now().toString(36)}_${randomBytes(3).toString("hex")}`;
}

export function buildSummary(result: Omit<ShellExecResult, "summary">): string {
  const topHint = result.policy.hints && result.policy.hints.length > 0
    ? ` Hint: ${result.policy.hints[0]}`
    : "";
  if (result.status === "running" && result.jobId) {
    return `Running in background (${result.jobId}) in ${result.cwd}`;
  }
  if (result.status === "policy_blocked") {
    return `Blocked (${result.policy.mode}): ${result.policy.reason ?? "policy violation"}${topHint}`;
  }
  if (result.status === "syntax_error") {
    return `Syntax error: ${result.policy.reason ?? "invalid PowerShell syntax"}${topHint}`;
  }
  if (result.status === "approval_required") {
    return `Approval required (${result.policy.mode}): ${result.policy.reason ?? "high-risk command"}${topHint}`;
  }
  if (result.timedOut) {
    const jobPart = result.jobId ? ` (jobId=${result.jobId})` : "";
    return `Timed out after ${result.durationMs}ms${jobPart}${result.sessionRecycled ? " (session recycled)" : ""}`;
  }
  if (result.cancelled) {
    return result.jobId ? `Cancelled (jobId=${result.jobId})` : "Cancelled";
  }
  const code = result.nativeExitCode ?? result.exitCode;
  const exitPart = code === null || code === undefined ? "exit=null" : `exit=${code}`;
  return `${result.ok ? "OK" : "Error"} (${exitPart}, ${result.durationMs}ms${result.truncated ? ", truncated" : ""})`;
}

export async function executeShellExec(
  runtime: PluginRuntime,
  cfg: RuntimeConfig,
  params: {
    command: string;
    sessionId?: string;
    cwd?: string;
    timeoutSeconds?: number;
    background?: boolean;
    yieldMs?: number;
    isolated?: boolean;
  },
  signal?: AbortSignal,
): Promise<ShellExecResult> {
  const runId = makeRunId();
  const sessionId = (params.sessionId ?? "default").trim() || "default";
  const baseCwd = cfg.workspaceRoots[0] ?? process.cwd();
  const workspaceRoots = cfg.workspaceRoots.length > 0 ? cfg.workspaceRoots : [baseCwd];
  const { effectiveMode } = resolveEffectiveExecutionMode(
    cfg.executionMode,
    cfg.confirmUnsafeTurboMode,
  );
  const liveSessionCwd = runtime.sessionManager.getSessionCwd(sessionId);
  const liveCwdValid =
    liveSessionCwd !== undefined &&
    isPathInsideRoots(liveSessionCwd, liveSessionCwd, workspaceRoots).inside;
  const targetCwd = params.cwd?.trim() || (liveCwdValid ? liveSessionCwd! : baseCwd);
  const timeoutSeconds = Math.max(
    1,
    Math.min(cfg.maxTimeoutSeconds, Math.round(params.timeoutSeconds ?? cfg.defaultTimeoutSeconds)),
  );
  const auditPath = resolveConfiguredPath(cfg.auditLogPath, baseCwd);
  const outputStore = new OutputStore(
    resolveConfiguredPath(cfg.outputStoreDirectory, baseCwd),
    cfg.spillRetentionMaxRuns,
    cfg.spillRetentionMaxBytes,
  );

  // Enforce workspace root boundary on explicit cwd override in non-turbo modes
  if (
    params.cwd?.trim() &&
    effectiveMode !== "turbo" &&
    effectiveMode !== "disabled" &&
    !isPathInsideRoots(targetCwd, baseCwd, workspaceRoots).inside
  ) {
    const blocked: ShellExecResult = {
      ok: false,
      status: effectiveMode === "supervised" ? "approval_required" : "policy_blocked",
      runId,
      sessionId,
      cwd: baseCwd,
      exitCode: null,
      durationMs: 0,
      stdout: "",
      stderr: "",
      truncated: false,
      policy: {
        mode: effectiveMode,
        decision: effectiveMode === "supervised" ? "approval_required" : "block",
        reason: `Requested working directory '${targetCwd}' is outside allowed workspace roots.`,
        capabilities: ["out_of_workspace_navigation"],
        riskLevel: "high",
      },
      summary: "",
    };
    blocked.summary = buildSummary(blocked);
    return blocked;
  }

  const ast = await runtime.astWorker.parse(params.command);
  const verdict = evaluateShellJudge(ast, {
    command: params.command,
    cwd: targetCwd,
    workspaceRoots,
    requestedMode: cfg.executionMode,
    confirmUnsafeTurboMode: cfg.confirmUnsafeTurboMode,
    disableCatastrophicTripwires: cfg.disableCatastrophicTripwires,
    allowedSupervisedTools: cfg.allowedSupervisedTools,
    allowNetworkInSupervised: cfg.allowNetworkInSupervised,
  });

  if (!verdict.allowed) {
    const blocked: ShellExecResult = {
      ok: false,
      status: verdict.status === "syntax_error" ? "syntax_error" : verdict.status === "approval_required" ? "approval_required" : "policy_blocked",
      runId,
      sessionId,
      cwd: targetCwd,
      exitCode: null,
      durationMs: ast.parseDurationMs,
      stdout: "",
      stderr: "",
      truncated: false,
      policy: {
        mode: verdict.mode,
        decision: verdict.decision,
        reason: verdict.reason,
        hints: verdict.hints.length > 0 ? verdict.hints : undefined,
        capabilities: verdict.capabilities.length > 0 ? verdict.capabilities : undefined,
        riskLevel: verdict.riskLevel,
      },
      summary: "",
    };
    blocked.summary = buildSummary(blocked);
    void appendAuditLog(
      auditPath,
      {
        runId,
        mode: verdict.mode,
        sessionId,
        cwd: targetCwd,
        commandPreview: params.command.slice(0, 200),
        commandSha256: sha256(params.command),
        decision: verdict.decision,
        status: blocked.status,
        reason: verdict.reason,
        capabilities: verdict.capabilities,
        durationMs: blocked.durationMs,
      },
      cfg.auditLogMaxBytes,
    );
    return blocked;
  }

  // Background execution / yieldMs path
  if (params.background || (params.yieldMs !== undefined && params.yieldMs > 0)) {
    const started = await runtime.jobManager.startJob({
      command: params.command,
      runId,
      sessionId,
      cwd: targetCwd,
      timeoutSeconds,
      yieldMs: params.background ? 0 : params.yieldMs,
    });
    const budgeted = await outputStore.persistAndBudget(
      runId,
      started.stdout,
      started.stderr,
      cfg.inlineOutputMaxBytes,
      cfg.stripAnsiOutput,
    );
    const isRunning = started.job.status === "running";
    const isTimedOut = started.job.status === "timed_out";
    const isKilled = started.job.status === "killed";
    const ok = isRunning ? true : started.job.status === "completed" && started.job.exitCode === 0;
    const status: ShellExecResult["status"] = isRunning
      ? "running"
      : isTimedOut
        ? "timed_out"
        : isKilled
          ? "cancelled"
          : ok
            ? "success"
            : "error";
    const res: ShellExecResult = {
      ok,
      status,
      runId,
      sessionId,
      jobId: started.job.jobId,
      cwd: started.job.cwd,
      exitCode: started.job.exitCode,
      nativeExitCode: started.job.nativeExitCode,
      durationMs: (started.job.endedAt ?? Date.now()) - started.job.startedAt,
      stdout: budgeted.stdout,
      stderr: budgeted.stderr,
      truncated: budgeted.truncated,
      outputRef: budgeted.outputRef,
      timedOut: isTimedOut || undefined,
      cancelled: isKilled || undefined,
      policy: {
        mode: verdict.mode,
        decision: verdict.decision,
        capabilities: verdict.capabilities.length > 0 ? verdict.capabilities : undefined,
      },
      summary: "",
    };
    res.summary = buildSummary(res);
    return res;
  }

  // Synchronous persistent session execution
  const outcome = await runtime.sessionManager.run({
    sessionId,
    command: params.command,
    cwd: params.cwd?.trim(),
    initialCwd: baseCwd,
    workspaceRoots,
    timeoutSeconds,
    constrainedLanguage: verdict.mode === "read-only",
    isolated: params.isolated,
    signal,
  });

  const budgeted = await outputStore.persistAndBudget(
    runId,
    outcome.stdout,
    outcome.stderr,
    cfg.inlineOutputMaxBytes,
    cfg.stripAnsiOutput,
  );

  // Accurate error semantics:
  // Do NOT scrape $Error. Fail only on:
  // - timeout / cancellation
  // - terminating PowerShell exception
  // - non-zero native exit code ($LASTEXITCODE)
  // - non-empty stderr emitted when exit code is non-zero
  const hasNativeFailure = outcome.nativeExitCode !== null && outcome.nativeExitCode !== 0;
  const ok =
    !outcome.timedOut &&
    !outcome.cancelled &&
    !outcome.hadTerminatingError &&
    !hasNativeFailure;

  const status: ShellExecResult["status"] = outcome.timedOut
    ? "timed_out"
    : outcome.cancelled
      ? "cancelled"
      : ok
        ? "success"
        : "error";

  const res: ShellExecResult = {
    ok,
    status,
    runId,
    sessionId,
    cwd: outcome.cwd,
    exitCode: outcome.exitCode,
    nativeExitCode: outcome.nativeExitCode,
    durationMs: outcome.durationMs,
    stdout: budgeted.stdout,
    stderr: budgeted.stderr,
    truncated: budgeted.truncated,
    outputRef: budgeted.outputRef,
    timedOut: outcome.timedOut || undefined,
    cancelled: outcome.cancelled || undefined,
    sessionRecycled: outcome.sessionRecycled || undefined,
    policy: {
      mode: verdict.mode,
      decision: verdict.decision,
      capabilities: verdict.capabilities.length > 0 ? verdict.capabilities : undefined,
    },
    summary: "",
  };
  res.summary = buildSummary(res);

  void appendAuditLog(
    auditPath,
    {
      runId,
      mode: verdict.mode,
      sessionId,
      cwd: outcome.cwd,
      commandPreview: params.command.slice(0, 200),
      commandSha256: sha256(params.command),
      decision: verdict.decision,
      status: res.status,
      exitCode: res.exitCode,
      nativeExitCode: res.nativeExitCode,
      durationMs: res.durationMs,
      truncated: res.truncated,
      capabilities: verdict.capabilities,
    },
    cfg.auditLogMaxBytes,
  );

  return res;
}

export async function runDiagnostics(
  runtime: PluginRuntime,
  cfg: RuntimeConfig,
): Promise<Record<string, unknown>> {
  const { effectiveMode, turboDowngraded } = resolveEffectiveExecutionMode(
    cfg.executionMode,
    cfg.confirmUnsafeTurboMode,
  );
  const resolution = await resolvePowerShellExecutable({
    mode: cfg.powershellPathMode,
    manualPath: cfg.manualPowerShellPath,
  });

  if (!resolution.ok) {
    return {
      ok: false,
      version: PLUGIN_VERSION,
      executionHealthy: false,
      mode: effectiveMode,
      turboDowngraded,
      pwshResolution: resolution,
      pathDriftDetected: true,
      issues: [resolution.error],
    };
  }

  const hostProbes = await getCommonHostExecutableProbes(process.env);
  const { env: childEnv, strippedKeys } = buildSanitizedChildEnv({
    sourceEnv: process.env,
    platform: process.platform,
    pwshPath: resolution.path,
  });
  const processPathCount = getPathDirectoryCount(process.env);
  const childPathCount = getPathDirectoryCount(childEnv);

  const probeScript = `
$res = [ordered]@{
  psVersion = $PSVersionTable.PSVersion.ToString()
  psEdition = [string]$PSVersionTable.PSEdition
  pathEntries = @($env:Path -split ';' | Where-Object { $_ }).Count
  pathextPresent = [bool]$env:PATHEXT
  pythonUtf8 = [string]$env:PYTHONUTF8
  languageMode = [string]$ExecutionContext.SessionState.LanguageMode
  commands = [ordered]@{}
  pwshRoundTrip = $null
  pythonRoundTrip = $null
  unicodeRoundTrip = '中文测试 / 🚀'
  jsonRoundTrip = (@{ a = 1; b = 'ok' } | ConvertTo-Json -Compress)
}
foreach ($n in @('pwsh','python','node','git','dotnet','wsl')) {
  $cmd = Get-Command -Name $n -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($cmd) {
    $res.commands[$n] = @{ status = 'available'; path = $cmd.Source }
  } else {
    $res.commands[$n] = @{ status = 'missing'; path = $null }
  }
}
$pwshOut = & pwsh -NoLogo -NoProfile -NonInteractive -Command "'ok'" 2>&1
$res.pwshRoundTrip = @{ exit = $LASTEXITCODE; out = ([string]($pwshOut -join ' ')).Trim() }
if ($res.commands['python'].status -eq 'available') {
  $pyOut = & python --version 2>&1
  $res.pythonRoundTrip = @{ exit = $LASTEXITCODE; out = ([string]($pyOut -join ' ')).Trim() }
}
$res | ConvertTo-Json -Compress -Depth 4
`;

  const outcome = await runtime.sessionManager.run({
    sessionId: "__diag__",
    command: probeScript,
    timeoutSeconds: 20,
    isolated: true,
  });

  const issues: string[] = [];
  let inside: any = null;
  try {
    const rawLine = outcome.stdout.trim().split(/\r?\n/).pop() ?? "";
    inside = JSON.parse(rawLine);
  } catch {
    issues.push(`Diagnostics JSON parse failed. stderr=${outcome.stderr.slice(0, 200)}`);
  }

  const astCheck = await runtime.astWorker.parse("Get-Date | ConvertTo-Json");
  if (!astCheck.ok) {
    issues.push(`AST parser unhealthy: ${astCheck.syntaxErrors[0]?.message ?? "unknown error"}`);
  }

  const driftCommands: string[] = [];
  if (inside?.commands) {
    for (const hp of hostProbes) {
      if (hp.status === "available" && inside.commands[hp.command]?.status !== "available") {
        driftCommands.push(hp.command);
      }
    }
  }
  const pathDriftDetected = driftCommands.length > 0;
  if (pathDriftDetected) {
    issues.push(`PATH drift detected: host found [${driftCommands.join(", ")}] but child pwsh missed them.`);
  }

  const pwshOk = inside?.pwshRoundTrip?.exit === 0 && inside?.pwshRoundTrip?.out === "ok";
  if (!pwshOk) {
    issues.push(`pwsh native round-trip failed: ${JSON.stringify(inside?.pwshRoundTrip ?? null)}`);
  }

  const pythonHostAvailable = hostProbes.some((p) => p.command === "python" && p.status === "available");
  const pythonOk = !pythonHostAvailable || (inside?.pythonRoundTrip?.exit === 0 && String(inside?.pythonRoundTrip?.out ?? "").toLowerCase().includes("python"));
  if (!pythonOk) {
    issues.push(`python native round-trip failed: ${JSON.stringify(inside?.pythonRoundTrip ?? null)}`);
  }

  const unicodeOk = inside?.unicodeRoundTrip === "中文测试 / 🚀";
  if (!unicodeOk) {
    issues.push("Unicode UTF-8 round-trip failed.");
  }

  const executionHealthy =
    outcome.exitCode === 0 &&
    Boolean(inside) &&
    !pathDriftDetected &&
    pwshOk &&
    pythonOk &&
    unicodeOk &&
    astCheck.ok;

  return {
    ok: executionHealthy,
    version: PLUGIN_VERSION,
    executionHealthy,
    mode: effectiveMode,
    turboDowngraded,
    pwshPath: resolution.path,
    pwshSource: resolution.source,
    psVersion: inside?.psVersion ?? null,
    processPathEntryCount: processPathCount,
    childEnvPathEntryCount: childPathCount,
    insidePwshPathEntryCount: inside?.pathEntries ?? null,
    pathextPresent: inside?.pathextPresent ?? Boolean(getEnvValueCaseInsensitive(childEnv, "PATHEXT")),
    strippedSecretEnvCount: strippedKeys.length,
    pathDriftDetected,
    driftCommands,
    hostProbes: hostProbes.map((p) => ({
      command: p.command,
      status: p.status,
      via: p.discoveredVia ?? null,
    })),
    insidePwshCommandProbes: inside?.commands ?? null,
    pwshRoundTrip: inside?.pwshRoundTrip ?? null,
    pythonRoundTrip: inside?.pythonRoundTrip ?? null,
    unicodeOk,
    jsonRoundTripOk: Boolean(inside?.jsonRoundTrip),
    astParserOk: astCheck.ok,
    astParseMs: astCheck.parseDurationMs,
    activeSessions: runtime.sessionManager.getSessionCount(),
    issues,
  };
}

export function createToolsProvider(runtimeRef: { current?: PluginRuntime }) {
  return async (ctl: ToolsProviderController): Promise<Tool[]> => {
    const getConfig = (): RuntimeConfig =>
      loadRuntimeConfig({
        pluginConfig: ctl.getPluginConfig(configSchematics),
        globalConfig: ctl.getGlobalPluginConfig(globalConfigSchematics),
        workingDirectory: safeGetWorkingDirectory(ctl),
      });

    if (!runtimeRef.current) {
      runtimeRef.current = createPluginRuntime(getConfig, safeGetWorkingDirectory(ctl));
    }
    // Note: ToolsProviderController.onAborted fires when a prediction is aborted
    // (NOT only on plugin shutdown). Do NOT dispose the shared persistent runtime there;
    // per-call cancellation flows through ctx.signal inside executeShellExec.
    // Plugin-level shutdown hooks in src/index.ts call runtimeRef.current?.dispose().
    const runtime = runtimeRef.current;

    const shellExecTool = tool({
      name: "shell_exec",
      description:
        "Run PowerShell 7 commands only. Do NOT pass LM Studio tool names (diagnose_powershell7, get_powershell7_config, shell_session, shell_read_output, shell_inspect_command) here — call those tools directly. Persistent session preserves cwd & vars; supports background/yieldMs async jobs and isolated one-shot mode.",
      parameters: {
        command: z.string().min(1).describe("PowerShell 7 command or script to run."),
        sessionId: z.string().optional().describe("Persistent session ID (default: 'default')."),
        cwd: z.string().optional().describe("Optional working directory override."),
        timeoutSeconds: z.number().int().min(1).max(600).optional().describe("Command timeout in seconds."),
        background: z.boolean().optional().describe("Run detached as a background job and return jobId immediately."),
        yieldMs: z.number().int().min(0).max(60000).optional().describe("Wait up to yieldMs before returning a still-running jobId."),
        isolated: z.boolean().optional().describe("Run in a clean one-shot pwsh process instead of the persistent session."),
      },
      implementation: async (params, ctx) => {
        const cfg = getConfig();
        ctx.status(`shell_exec (${resolveEffectiveExecutionMode(cfg.executionMode, cfg.confirmUnsafeTurboMode).effectiveMode})`);
        return executeShellExec(runtime, cfg, params, ctx.signal);
      },
    });

    const shellSessionTool = tool({
      name: "shell_session",
      description:
        "Manage persistent PowerShell 7 sessions and async background jobs: list, create, reset, read (job output), write_stdin (job input), or kill.",
      parameters: {
        action: z.enum(["list", "read", "write_stdin", "kill", "reset", "create"]),
        sessionId: z.string().optional(),
        jobId: z.string().optional(),
        input: z.string().optional(),
        offset: z.number().int().min(0).optional(),
        stderrOffset: z.number().int().min(0).optional(),
        maxBytes: z.number().int().min(256).max(65536).optional(),
        cwd: z.string().optional(),
      },
      implementation: async (params) => {
        const cfg = getConfig();
        const { effectiveMode } = resolveEffectiveExecutionMode(
          cfg.executionMode,
          cfg.confirmUnsafeTurboMode,
        );

        if (params.action === "list") {
          return {
            ok: true,
            mode: effectiveMode,
            sessions: runtime.sessionManager.listSessions(),
            jobs: runtime.jobManager.listJobs(),
          };
        }

        // Small-model ergonomics: if jobId is omitted and sessionId looks like a job ID
        // (or matches a known job), auto-resolve it as jobId.
        const resolveJobId = (): string | undefined => {
          const explicit = params.jobId?.trim();
          if (explicit) return explicit;
          const sid = params.sessionId?.trim();
          if (sid && (runtime.jobManager.hasJob(sid) || sid.startsWith("job_"))) {
            return sid;
          }
          return undefined;
        };

        if (params.action === "read") {
          const targetJobId = resolveJobId();
          if (!targetJobId) {
            return {
              ok: false,
              error: `jobId is required for action='read'. Use shell_session(action="list") to see active job IDs.`,
            };
          }
          const readRes = runtime.jobManager.readJob(
            targetJobId,
            params.offset ?? 0,
            params.stderrOffset ?? 0,
            params.maxBytes ?? 16384,
          );
          if (!readRes.ok) {
            return {
              ok: false,
              error: `${readRes.error ?? `No job found for '${targetJobId}'.`} Use shell_session(action="list") to see active IDs.`,
            };
          }
          return readRes;
        }
        if (params.action === "write_stdin") {
          if (effectiveMode === "disabled" || effectiveMode === "read-only") {
            return { ok: false, error: `write_stdin is blocked in '${effectiveMode}' mode.` };
          }
          const targetJobId = resolveJobId();
          if (!targetJobId || params.input === undefined) {
            return {
              ok: false,
              error: `jobId and input are required for action='write_stdin'. Use shell_session(action="list") to see active job IDs.`,
            };
          }
          const writeRes = runtime.jobManager.writeStdin(targetJobId, params.input);
          if (!writeRes.ok) {
            return {
              ok: false,
              error: `${writeRes.error ?? `Failed to write stdin for '${targetJobId}'.`} Use shell_session(action="list") to see active IDs.`,
            };
          }
          return writeRes;
        }
        if (params.action === "kill") {
          const targetJobId = resolveJobId();
          if (targetJobId) {
            const killRes = await runtime.jobManager.killJob(targetJobId);
            if (!killRes.ok) {
              return {
                ok: false,
                error: `${killRes.error ?? `No session or job found for '${targetJobId}'.`} Use shell_session(action="list") to see active IDs.`,
              };
            }
            return killRes;
          }
          if (params.sessionId) {
            const killed = await runtime.sessionManager.killSession(params.sessionId);
            if (!killed) {
              return {
                ok: false,
                sessionId: params.sessionId,
                error: `No session or job found for '${params.sessionId}'. Use shell_session(action="list") to see active IDs.`,
              };
            }
            return { ok: true, sessionId: params.sessionId };
          }
          return {
            ok: false,
            error: `Provide sessionId or jobId to kill. Use shell_session(action="list") to see active IDs.`,
          };
        }
        if (params.action === "reset") {
          const id = params.sessionId?.trim() || "default";
          const summary = await runtime.sessionManager.resetSession(
            id,
            params.cwd?.trim(),
            effectiveMode === "read-only",
          );
          return { ok: true, session: summary };
        }
        if (params.action === "create") {
          const id = params.sessionId?.trim() || `s_${randomBytes(2).toString("hex")}`;
          const s = await runtime.sessionManager.createOrGetSession(id, {
            cwd: params.cwd?.trim(),
            constrainedLanguage: effectiveMode === "read-only",
          });
          return {
            ok: true,
            session: {
              sessionId: s.sessionId,
              pid: s.pid,
              cwd: s.cwd,
              constrainedLanguage: s.constrainedLanguage,
            },
          };
        }
        return { ok: false, error: `Unsupported action.` };
      },
    });

    const shellReadOutputTool = tool({
      name: "shell_read_output",
      description:
        "Paginate or regex-grep full spilled stdout/stderr logs from a truncated shell_exec run using runId.",
      parameters: {
        runId: z.string().min(1),
        stream: z.enum(["stdout", "stderr", "both"]).optional().default("stdout"),
        startLine: z.number().int().min(1).optional().default(1),
        maxLines: z.number().int().min(1).max(500).optional().default(120),
        grep: z.string().optional(),
      },
      implementation: async (params) => {
        const cfg = getConfig();
        const baseCwd = cfg.workspaceRoots[0] ?? process.cwd();
        const store = new OutputStore(
          resolveConfiguredPath(cfg.outputStoreDirectory, baseCwd),
          cfg.spillRetentionMaxRuns,
          cfg.spillRetentionMaxBytes,
        );
        const slice = await store.readSlice({
          runId: params.runId,
          stream: params.stream ?? "stdout",
          startLine: params.startLine ?? 1,
          maxLines: params.maxLines ?? 120,
          grep: params.grep,
        });
        if (slice.ok) {
          return slice;
        }
        // Fallback: allow reading/grepping background job output via runId OR jobId.
        const jobSlice = runtime.jobManager.readJobOutputSlice(params.runId, {
          stream: params.stream ?? "stdout",
          startLine: params.startLine ?? 1,
          maxLines: params.maxLines ?? 120,
          grep: params.grep,
        });
        if (jobSlice.ok) {
          return jobSlice;
        }
        return slice;
      },
    });

    const shellInspectCommandTool = tool({
      name: "shell_inspect_command",
      description:
        "Dry-run a PowerShell 7 command through the AST Shell Judge without executing it. Returns parsed commands, capabilities, syntax hints, and policy verdict.",
      parameters: {
        command: z.string().min(1),
        cwd: z.string().optional(),
      },
      implementation: async (params) => {
        const cfg = getConfig();
        const baseCwd = cfg.workspaceRoots[0] ?? process.cwd();
        const ast = await runtime.astWorker.parse(params.command);
        const verdict = evaluateShellJudge(ast, {
          command: params.command,
          cwd: params.cwd?.trim() || baseCwd,
          workspaceRoots: cfg.workspaceRoots.length > 0 ? cfg.workspaceRoots : [baseCwd],
          requestedMode: cfg.executionMode,
          confirmUnsafeTurboMode: cfg.confirmUnsafeTurboMode,
          disableCatastrophicTripwires: cfg.disableCatastrophicTripwires,
          allowedSupervisedTools: cfg.allowedSupervisedTools,
          allowNetworkInSupervised: cfg.allowNetworkInSupervised,
        });
        return {
          // Inspecting the command succeeded even when the command has syntax errors.
          ok: true,
          syntaxErrors: ast.syntaxErrors,
          verdict,
          astSummary: {
            commands: ast.commands.map((c) => c.normalizedName),
            redirections: ast.redirections.length,
            envWrites: ast.envWrites.map((w) => w.name),
            dotnetCalls: ast.dotnetCalls.map((d) => `${d.typeName}::${d.memberName}`),
            hasEncodedCommand: ast.hasEncodedCommand,
            hasInvokeExpression: ast.hasInvokeExpression,
            hasBacktickObfuscation: ast.hasBacktickObfuscation,
            hasUnresolvedDynamic: ast.hasUnresolvedDynamic,
            parseDurationMs: ast.parseDurationMs,
          },
        };
      },
    });

    const getConfigTool = tool({
      name: "get_powershell7_config",
      description:
        "Call directly (no arguments). Returns active mode, workspace roots, session count, and security boundaries.",
      parameters: {},
      implementation: async () => {
        const cfg = getConfig();
        const { effectiveMode, turboDowngraded } = resolveEffectiveExecutionMode(
          cfg.executionMode,
          cfg.confirmUnsafeTurboMode,
        );
        return {
          ok: true,
          version: PLUGIN_VERSION,
          requestedMode: cfg.executionMode,
          effectiveMode,
          turboDowngraded,
          confirmUnsafeTurboMode: cfg.confirmUnsafeTurboMode,
          catastrophicTripwiresEnabled: !cfg.disableCatastrophicTripwires,
          workspaceRoots: cfg.workspaceRoots,
          maxSessions: cfg.maxSessions,
          activeSessions: runtime.sessionManager.getSessionCount(),
          inlineOutputMaxBytes: cfg.inlineOutputMaxBytes,
          powershellPathMode: cfg.powershellPathMode,
          limitations: [
            "Windows host execution is NOT an OS sandbox.",
            "@lmstudio/sdk 1.5.0 does not support live mid-tool-call approval prompts; supervised mode returns approval_required.",
            "AI models cannot escalate executionMode or workspaceRoots.",
          ],
        };
      },
    });

    const diagnoseTool = tool({
      name: "diagnose_powershell7",
      description:
        "Call directly (no arguments). Runs PowerShell 7 health checks: version, PATH parity, native round-trips, Unicode/JSON, and AST parser.",
      parameters: {},
      implementation: async () => {
        const cfg = getConfig();
        return runDiagnostics(runtime, cfg);
      },
    });

    return [
      shellExecTool,
      shellSessionTool,
      shellReadOutputTool,
      shellInspectCommandTool,
      getConfigTool,
      diagnoseTool,
    ];
  };
}
