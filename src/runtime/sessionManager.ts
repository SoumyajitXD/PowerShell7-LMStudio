import { spawn, type ChildProcessWithoutNullStreams } from "child_process";
import { randomBytes } from "crypto";
import { stat } from "fs/promises";
import type { SessionRunOutcome, SessionSummary } from "../types";
import { buildSanitizedChildEnv, resolvePowerShellExecutable } from "../powershellPath";
import { isPathInsideRoots } from "../security/workspaceGuard";
import { killProcessTree, killProcessTreeSync } from "./processTreeKiller";

const MAX_CAPTURED_BUFFER_BYTES = 2 * 1024 * 1024; // 2 MB cap per stream per command (8 GB RAM safeguard)
const BOOTSTRAP_TIMEOUT_MS = 15_000;

export interface SessionManagerOptions {
  getPwshConfig: () => { mode: "auto" | "manual"; manualPath: string };
  maxSessions?: number;
  idleTtlSeconds?: number;
  defaultCwd?: string;
}

interface PendingCommand {
  nonce: string;
  outEndMarker: string;
  errMetaPrefix: string;
  stdoutChunks: Buffer[];
  stdoutBytes: number;
  stderrChunks: Buffer[];
  stderrBytes: number;
  stdoutTail: string;
  stderrTail: string;
  stdoutDone: boolean;
  metaDone: boolean;
  metaOnStdout: boolean;
  meta?: {
    cwd: string;
    lastExit: number | null;
    cmdOk: boolean;
    terminating: boolean;
    termMsg?: string;
    durationMs: number;
  };
  startedAt: number;
  timedOut: boolean;
  cancelled: boolean;
  timer?: NodeJS.Timeout;
  abortHandler?: () => void;
  signal?: AbortSignal;
  resolve: (outcome: SessionRunOutcome) => void;
}

interface WorkerSession {
  sessionId: string;
  child: ChildProcessWithoutNullStreams;
  pid: number | null;
  cwd: string;
  constrainedLanguage: boolean;
  createdAt: number;
  lastUsedAt: number;
  commandCount: number;
  busy: boolean;
  dead: boolean;
  pending: PendingCommand | null;
  queue: Promise<void>;
  pwshPath: string;
  psVersion?: string;
}

function psSingleQuoted(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function buildUtf8BootstrapScript(): string {
  return [
    "$ErrorActionPreference = 'Continue'",
    "$ProgressPreference = 'SilentlyContinue'",
    "$ConfirmPreference = 'None'",
    "$__ps7_utf8 = [System.Text.UTF8Encoding]::new($false)",
    "try { [Console]::InputEncoding = $__ps7_utf8 } catch {}",
    "try { [Console]::OutputEncoding = $__ps7_utf8 } catch {}",
    "$OutputEncoding = $__ps7_utf8",
    // Background parent-PID watchdog runspace launched in FullLanguage BEFORE any
    // optional ConstrainedLanguage switch so abrupt host crashes (SIGKILL /
    // TerminateProcess) never leave orphaned pwsh.exe workers behind.
    "if ($env:PS7_PARENT_PID -match '^\\d+$' -and -not $script:__ps7_wd_started) {",
    "  try {",
    "    $script:__ps7_wd_started = $true",
    "    $__ps7_rs = [runspacefactory]::CreateRunspace()",
    "    $__ps7_rs.Open()",
    "    $__ps7_ps = [powershell]::Create()",
    "    $__ps7_ps.Runspace = $__ps7_rs",
    "    $null = $__ps7_ps.AddScript({ param($id) while ($true) { Start-Sleep -Milliseconds 1000; try { $p = [System.Diagnostics.Process]::GetProcessById($id); if ($p.HasExited) { [System.Environment]::Exit(0) } } catch { [System.Environment]::Exit(0) } } }).AddArgument([int]$env:PS7_PARENT_PID)",
    "    $null = $__ps7_ps.BeginInvoke()",
    "  } catch {}",
    "}",
  ].join("\n");
}

function buildCommandEnvelope(
  command: string,
  nonce: string,
  cwdOverride?: string,
): string {
  const outEnd = `__PS7_OUT_END_${nonce}__`;
  const errMeta = `__PS7_ERR_META_${nonce}__:`;
  const encodedCmd = Buffer.from(command, "utf8").toString("base64");
  const cwdLine = cwdOverride
    ? `Set-Location -LiteralPath ${psSingleQuoted(cwdOverride)} -ErrorAction Stop\n`
    : "";

  // Execute decoded command via ScriptBlock::Create so arbitrary multiline quotes,
  // here-strings, and native binaries work reliably without stdin parsing quirks.
  return `
$__ps7_sw = [System.Diagnostics.Stopwatch]::StartNew()
$__ps7_term = $false
$__ps7_termMsg = $null
$__ps7_cmdOk = $true
$global:LASTEXITCODE = $null
try {
${cwdLine}$__ps7_src = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${encodedCmd}'))
$__ps7_sb = [scriptblock]::Create($__ps7_src)
. $__ps7_sb
$__ps7_cmdOk = $?
} catch {
  $__ps7_term = $true
  $__ps7_cmdOk = $false
  $__ps7_termMsg = if ($_.Exception) { [string]$_.Exception.Message } else { [string]$_ }
  [Console]::Error.WriteLine($_.ToString())
} finally {
  $__ps7_sw.Stop()
  $__ps7_lastExit = $null
  if ($null -ne $global:LASTEXITCODE -and ($global:LASTEXITCODE -is [int] -or $global:LASTEXITCODE -is [long])) {
    $__ps7_lastExit = [int]$global:LASTEXITCODE
  }
  $__ps7_cwdNow = (Get-Location).ProviderPath
  $__ps7_meta = [ordered]@{
    cwd = $__ps7_cwdNow
    lastExit = $__ps7_lastExit
    cmdOk = [bool]$__ps7_cmdOk
    terminating = [bool]$__ps7_term
    termMsg = $__ps7_termMsg
    durationMs = [int]$__ps7_sw.ElapsedMilliseconds
  } | ConvertTo-Json -Compress -Depth 3
  try { [Console]::Out.Flush() } catch {}
  try { [Console]::Error.Flush() } catch {}
  [Console]::Out.WriteLine(${psSingleQuoted(outEnd)})
  [Console]::Error.WriteLine(${psSingleQuoted(errMeta)} + $__ps7_meta)
  try { [Console]::Out.Flush() } catch {}
  try { [Console]::Error.Flush() } catch {}
}
`;
}

function buildConstrainedCommandEnvelope(
  command: string,
  nonce: string,
  cwdOverride?: string,
): string {
  // In ConstrainedLanguage mode, [Convert]::FromBase64String and [scriptblock]::Create
  // are blocked. Emit the command directly inside a uniquely delimited wrapper.
  const outEnd = `__PS7_OUT_END_${nonce}__`;
  const errMeta = `__PS7_ERR_META_${nonce}__:`;
  const cwdLine = cwdOverride
    ? `Set-Location -LiteralPath ${psSingleQuoted(cwdOverride)} -ErrorAction Stop\n`
    : "";

  return `
$__ps7_term = $false
$__ps7_termMsg = $null
$__ps7_cmdOk = $true
$global:LASTEXITCODE = $null
try {
${cwdLine}${command}
$__ps7_cmdOk = $?
} catch {
  $__ps7_term = $true
  $__ps7_cmdOk = $false
  $__ps7_termMsg = $_.ToString()
  Write-Error -Message $_.ToString() -ErrorAction Continue
} finally {
  $__ps7_lastExit = $null
  if ($null -ne $global:LASTEXITCODE) { $__ps7_lastExit = [int]$global:LASTEXITCODE }
  $__ps7_cwdNow = (Get-Location).ProviderPath
  $__ps7_meta = '{"cwd":' + (ConvertTo-Json -InputObject $__ps7_cwdNow -Compress) + ',"lastExit":' + ($(if ($null -ne $__ps7_lastExit) { $__ps7_lastExit } else { 'null' })) + ',"cmdOk":' + ($(if ($__ps7_cmdOk) { 'true' } else { 'false' })) + ',"terminating":' + ($(if ($__ps7_term) { 'true' } else { 'false' })) + ',"termMsg":' + ($(if ($null -ne $__ps7_termMsg) { ConvertTo-Json -InputObject $__ps7_termMsg -Compress } else { 'null' })) + ',"durationMs":0}'
  Write-Output ${psSingleQuoted(outEnd)}
  Write-Output (${psSingleQuoted(errMeta)} + $__ps7_meta)
}
`;
}

function appendCapped(chunks: Buffer[], currentBytes: number, data: Buffer): number {
  if (currentBytes >= MAX_CAPTURED_BUFFER_BYTES) {
    return currentBytes;
  }
  const remaining = MAX_CAPTURED_BUFFER_BYTES - currentBytes;
  const slice = data.length <= remaining ? data : data.subarray(0, remaining);
  chunks.push(slice);
  return currentBytes + slice.length;
}

function stripTrailingMarker(text: string, marker: string): { text: string; found: boolean } {
  const idx = text.lastIndexOf(marker);
  if (idx === -1) return { text, found: false };
  const before = text.slice(0, idx).replace(/\r?\n$/, "");
  return { text: before, found: true };
}

export function stripInternalWrapperStderr(stderr: string): string {
  const hasInternalWrapper = stderr.includes("$__ps7_sb");
  const hasOrphanLineFrame = /^\s*Line\s*\|\s*\r?\n\s*\|\s*~+\s*$/m.test(stderr);
  if (!hasInternalWrapper && !hasOrphanLineFrame) {
    return stderr;
  }
  const lines = stderr.split(/\r?\n/);
  const cleaned: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Strip PowerShell 7 concise error frame lines referencing our internal wrapper:
    //   Line |
    //      4 |  . $__ps7_sb
    //        |  ~~~~~~~~~~~
    //        | actual message
    // AND orphaned empty frames where pwsh omitted the source line:
    //   Line |
    //        |  ~~~~~~~~~~~
    //        | actual message
    if (/^\s*Line\s*\|\s*$/i.test(line)) {
      const next = lines[i + 1] ?? "";
      const isWrapperLine = next.includes("$__ps7_sb");
      const isOrphanTildeLine = /^\s*\|\s*~+\s*$/.test(next);
      if (isWrapperLine || isOrphanTildeLine) {
        if (isWrapperLine) {
          i++; // skip "4 | . $__ps7_sb"
          if (/^\s*\|\s*~+\s*$/.test(lines[i + 1] ?? "")) {
            i++; // skip "   | ~~~~~~~~~~~"
          }
        } else {
          i++; // skip orphaned "   | ~~~~~~~~~~~"
        }
        const msgLine = lines[i + 1] ?? "";
        const msgMatch = msgLine.match(/^\s*\|\s*(.*)$/);
        if (msgMatch && cleaned.length > 0 && /:\s*$/.test(cleaned[cleaned.length - 1])) {
          cleaned[cleaned.length - 1] = `${cleaned[cleaned.length - 1].replace(/\s+$/, "")} ${msgMatch[1]}`;
          i++;
          continue;
        }
        continue;
      }
    }
    if (line.includes("$__ps7_sb")) continue;
    cleaned.push(line);
  }
  return cleaned.join("\n").replace(/^\r?\n|\r?\n$/g, "");
}

function extractMetaLine(
  text: string,
  prefix: string,
): { stderr: string; meta?: PendingCommand["meta"]; found: boolean } {
  const lines = text.split(/\r?\n/);
  let foundIdx = -1;
  let meta: PendingCommand["meta"] | undefined;
  for (let i = lines.length - 1; i >= 0; i--) {
    const pos = lines[i].indexOf(prefix);
    if (pos !== -1) {
      const jsonPart = lines[i].slice(pos + prefix.length).trim();
      try {
        meta = JSON.parse(jsonPart) as PendingCommand["meta"];
        foundIdx = i;
        break;
      } catch {
        // Keep scanning in case partial
      }
    }
  }
  if (foundIdx === -1) {
    return { stderr: stripInternalWrapperStderr(text), found: false };
  }
  lines.splice(foundIdx, 1);
  return {
    stderr: stripInternalWrapperStderr(lines.join("\n").replace(/^\r?\n|\r?\n$/g, "")),
    meta,
    found: true,
  };
}

async function isValidDir(dirPath: string): Promise<boolean> {
  try {
    const s = await stat(dirPath);
    return s.isDirectory();
  } catch {
    return false;
  }
}

export class SessionManager {
  private readonly sessions = new Map<string, WorkerSession>();
  private readonly options: SessionManagerOptions;
  private reapTimer: NodeJS.Timeout | null = null;
  private disposed = false;

  constructor(options: SessionManagerOptions) {
    this.options = options;
    this.reapTimer = setInterval(() => {
      void this.reapIdleSessions();
    }, 30_000);
    if (typeof this.reapTimer.unref === "function") {
      this.reapTimer.unref();
    }
  }

  listSessions(): SessionSummary[] {
    return [...this.sessions.values()].map((s) => ({
      sessionId: s.sessionId,
      pid: s.pid,
      cwd: s.cwd,
      busy: s.busy,
      constrainedLanguage: s.constrainedLanguage,
      createdAt: s.createdAt,
      lastUsedAt: s.lastUsedAt,
      commandCount: s.commandCount,
    }));
  }

  getSessionCount(): number {
    return this.sessions.size;
  }

  getSessionCwd(sessionId: string): string | undefined {
    const normalizedId = sessionId.trim() || "default";
    const s = this.sessions.get(normalizedId);
    return s && !s.dead ? s.cwd : undefined;
  }

  private getMaxSessions(): number {
    return Math.max(1, Math.min(6, this.options.maxSessions ?? 3));
  }

  private getIdleTtlMs(): number {
    return Math.max(60, Math.min(3600, this.options.idleTtlSeconds ?? 180)) * 1000;
  }

  async reapIdleSessions(): Promise<number> {
    const now = Date.now();
    const ttl = this.getIdleTtlMs();
    const toKill: string[] = [];
    for (const [id, s] of this.sessions.entries()) {
      if (!s.busy && now - s.lastUsedAt >= ttl) {
        toKill.push(id);
      }
    }
    for (const id of toKill) {
      await this.killSession(id);
    }
    return toKill.length;
  }

  async createOrGetSession(
    sessionId: string,
    options: { cwd?: string; constrainedLanguage?: boolean; workspaceRoots?: string[] } = {},
  ): Promise<WorkerSession> {
    const normalizedId = sessionId.trim() || "default";
    const wantConstrained = Boolean(options.constrainedLanguage);
    const existing = this.sessions.get(normalizedId);

    if (existing && !existing.dead && existing.constrainedLanguage === wantConstrained) {
      // Auto-rehome idle sessions whose cwd is no longer inside allowed workspace roots
      // (prevents stale startup cwd like the plugin repo from leaking into a new LM Studio chat).
      if (
        !existing.busy &&
        options.workspaceRoots &&
        options.workspaceRoots.length > 0 &&
        !isPathInsideRoots(existing.cwd, existing.cwd, options.workspaceRoots).inside
      ) {
        await this.killSession(normalizedId);
      } else {
        return existing;
      }
    }

    if (existing && !existing.dead && existing.constrainedLanguage !== wantConstrained) {
      await this.killSession(normalizedId);
    }

    // Enforce max concurrent sessions by evicting the oldest idle session.
    while (this.sessions.size >= this.getMaxSessions()) {
      const oldestIdle = [...this.sessions.values()]
        .filter((s) => !s.busy)
        .sort((a, b) => a.lastUsedAt - b.lastUsedAt)[0];
      if (!oldestIdle) {
        throw new Error(
          `Maximum concurrent sessions (${this.getMaxSessions()}) reached and all are busy. Kill or wait for a session.`,
        );
      }
      await this.killSession(oldestIdle.sessionId);
    }

    const cwdCandidate = options.cwd ?? this.options.defaultCwd ?? process.cwd();
    const cwd = (await isValidDir(cwdCandidate)) ? cwdCandidate : process.cwd();

    const session = await this.spawnWorker(normalizedId, cwd, wantConstrained);
    this.sessions.set(normalizedId, session);
    return session;
  }

  private async spawnWorker(
    sessionId: string,
    cwd: string,
    constrainedLanguage: boolean,
  ): Promise<WorkerSession> {
    const pwshCfg = this.options.getPwshConfig();
    const resolution = await resolvePowerShellExecutable({
      mode: pwshCfg.mode,
      manualPath: pwshCfg.manualPath,
    });
    if (!resolution.ok) {
      throw new Error(resolution.error);
    }

    const { env } = buildSanitizedChildEnv({
      sourceEnv: process.env,
      platform: process.platform,
      pwshPath: resolution.path,
    });
    env.PS7_PARENT_PID = String(process.pid);

    const args = [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-Command",
      "-",
    ];

    const child = spawn(resolution.path, args, {
      cwd,
      env,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const session: WorkerSession = {
      sessionId,
      child,
      pid: child.pid ?? null,
      cwd,
      constrainedLanguage,
      createdAt: Date.now(),
      lastUsedAt: Date.now(),
      commandCount: 0,
      busy: false,
      dead: false,
      pending: null,
      queue: Promise.resolve(),
      pwshPath: resolution.path,
    };

    const finalizePending = (p: PendingCommand, overrides: Partial<SessionRunOutcome> = {}) => {
      if (p.timer) clearTimeout(p.timer);
      if (p.signal && p.abortHandler) {
        p.signal.removeEventListener("abort", p.abortHandler);
      }
      if (session.pending === p) {
        session.pending = null;
      }

      const rawOut = Buffer.concat(p.stdoutChunks).toString("utf8");
      const rawErr = Buffer.concat(p.stderrChunks).toString("utf8");
      let meta: PendingCommand["meta"] | undefined = p.meta;
      let cleanedOut = rawOut;
      let cleanedErr = rawErr;
      let metaFound = false;

      if (p.metaOnStdout) {
        const extractedFromOut = extractMetaLine(rawOut, p.errMetaPrefix);
        cleanedOut = extractedFromOut.stderr;
        meta = meta ?? extractedFromOut.meta;
        metaFound = extractedFromOut.found;
        cleanedErr = stripInternalWrapperStderr(rawErr);
      } else {
        const strippedErr = extractMetaLine(rawErr, p.errMetaPrefix);
        cleanedErr = strippedErr.stderr;
        meta = meta ?? strippedErr.meta;
        metaFound = strippedErr.found;
      }

      const strippedOut = stripTrailingMarker(cleanedOut, p.outEndMarker);
      const durationMs = meta?.durationMs || Date.now() - p.startedAt;

      if (meta?.cwd) {
        session.cwd = meta.cwd;
      }

      const outcome: SessionRunOutcome = {
        stdout: strippedOut.text,
        stderr: cleanedErr,
        cwd: meta?.cwd ?? session.cwd,
        exitCode: p.timedOut || p.cancelled ? null : meta?.terminating ? 1 : meta?.lastExit ?? (meta?.cmdOk === false && cleanedErr.trim().length > 0 ? 1 : 0),
        nativeExitCode: meta?.lastExit ?? null,
        cmdOk: meta?.cmdOk ?? false,
        hadTerminatingError: Boolean(meta?.terminating),
        terminatingErrorMessage: meta?.termMsg,
        durationMs,
        timedOut: p.timedOut,
        cancelled: p.cancelled,
        sessionRecycled: false,
        desynced: !p.timedOut && !p.cancelled && (!strippedOut.found || !metaFound),
        ...overrides,
      };
      p.resolve(outcome);
    };

    child.stdout.on("data", (chunk: Buffer) => {
      const p = session.pending;
      if (!p) return;
      p.stdoutBytes = appendCapped(p.stdoutChunks, p.stdoutBytes, chunk);
      p.stdoutTail = (p.stdoutTail + chunk.toString("utf8")).slice(-2048);
      if (!p.stdoutDone && p.stdoutTail.includes(p.outEndMarker)) {
        p.stdoutDone = true;
      }
      if (p.metaOnStdout && !p.metaDone && p.stdoutTail.includes(p.errMetaPrefix)) {
        const lineMatch = p.stdoutTail.slice(p.stdoutTail.indexOf(p.errMetaPrefix));
        if (lineMatch.includes("\n")) {
          p.metaDone = true;
        }
      }
      if (p.stdoutDone && p.metaDone) finalizePending(p);
    });

    child.stderr.on("data", (chunk: Buffer) => {
      const p = session.pending;
      if (!p) return;
      p.stderrBytes = appendCapped(p.stderrChunks, p.stderrBytes, chunk);
      p.stderrTail = (p.stderrTail + chunk.toString("utf8")).slice(-2048);
      if (!p.metaOnStdout && !p.metaDone && p.stderrTail.includes(p.errMetaPrefix)) {
        const lineMatch = p.stderrTail.slice(p.stderrTail.indexOf(p.errMetaPrefix));
        if (lineMatch.includes("\n")) {
          p.metaDone = true;
          if (p.stdoutDone) finalizePending(p);
        }
      }
    });

    const handleDeath = (reason: string) => {
      session.dead = true;
      const p = session.pending;
      if (p) {
        finalizePending(p, {
          exitCode: p.timedOut || p.cancelled ? null : 1,
          hadTerminatingError: !p.timedOut && !p.cancelled,
          terminatingErrorMessage: p.timedOut ? "Command timed out" : p.cancelled ? "Command cancelled" : reason,
          sessionRecycled: true,
        });
      }
      if (this.sessions.get(sessionId) === session) {
        this.sessions.delete(sessionId);
      }
    };

    child.on("exit", (code, signal) => {
      handleDeath(`pwsh session exited (code=${code}, signal=${signal})`);
    });
    child.on("error", (err) => {
      handleDeath(`pwsh session error: ${err.message}`);
    });

    // Bootstrap UTF-8 encodings and verify PowerShell 7.x major version.
    const bootOutcome = await this.dispatchOnSession(
      session,
      `${buildUtf8BootstrapScript()}\n$PSVersionTable.PSVersion.ToString()`,
      BOOTSTRAP_TIMEOUT_MS,
      undefined,
      undefined,
      false,
    );

    const versionLine = bootOutcome.stdout.trim().split(/\r?\n/).pop() ?? "";
    const majorMatch = versionLine.match(/^(\d+)\./);
    if (!majorMatch || Number(majorMatch[1]) < 7) {
      await killProcessTree(session.pid ?? undefined);
      session.dead = true;
      throw new Error(
        `Executable at ${resolution.path} is not PowerShell 7.x (reported version: "${versionLine || "unknown"}"). Windows PowerShell 5.x is rejected.`,
      );
    }
    session.psVersion = versionLine;

    if (constrainedLanguage) {
      // ConstrainedLanguage blocks [Console]::Error.WriteLine; use the stdout-framed
      // constrained envelope for both the mode switch and all subsequent commands.
      await this.dispatchOnSession(
        session,
        "$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'",
        5000,
        undefined,
        undefined,
        true,
      );
    }

    return session;
  }

  private dispatchOnSession(
    session: WorkerSession,
    command: string,
    timeoutMs: number,
    cwdOverride?: string,
    signal?: AbortSignal,
    useConstrainedEnvelope = session.constrainedLanguage,
  ): Promise<SessionRunOutcome> {
    return new Promise((resolve) => {
      if (session.dead) {
        resolve({
          stdout: "",
          stderr: "Session is dead.",
          cwd: session.cwd,
          exitCode: 1,
          nativeExitCode: null,
          cmdOk: false,
          hadTerminatingError: true,
          terminatingErrorMessage: "Session is dead.",
          durationMs: 0,
          timedOut: false,
          cancelled: false,
          sessionRecycled: true,
        });
        return;
      }

      if (signal?.aborted) {
        resolve({
          stdout: "",
          stderr: "",
          cwd: session.cwd,
          exitCode: null,
          nativeExitCode: null,
          cmdOk: false,
          hadTerminatingError: false,
          durationMs: 0,
          timedOut: false,
          cancelled: true,
          sessionRecycled: false,
        });
        return;
      }

      const nonce = randomBytes(12).toString("hex");
      const outEndMarker = `__PS7_OUT_END_${nonce}__`;
      const errMetaPrefix = `__PS7_ERR_META_${nonce}__:`;

      const pending: PendingCommand = {
        nonce,
        outEndMarker,
        errMetaPrefix,
        stdoutChunks: [],
        stdoutBytes: 0,
        stderrChunks: [],
        stderrBytes: 0,
        stdoutTail: "",
        stderrTail: "",
        stdoutDone: false,
        metaDone: false,
        metaOnStdout: useConstrainedEnvelope,
        startedAt: Date.now(),
        timedOut: false,
        cancelled: false,
        signal,
        resolve,
      };

      session.pending = pending;
      session.busy = true;
      session.lastUsedAt = Date.now();
      session.commandCount++;

      const terminateForAbortOrTimeout = (isTimeout: boolean) => {
        if (pending.timedOut || pending.cancelled) return;
        if (isTimeout) pending.timedOut = true;
        else pending.cancelled = true;
        session.dead = true;
        void killProcessTree(session.pid ?? undefined);
      };

      pending.timer = setTimeout(() => terminateForAbortOrTimeout(true), timeoutMs);
      if (signal) {
        pending.abortHandler = () => terminateForAbortOrTimeout(false);
        signal.addEventListener("abort", pending.abortHandler, { once: true });
      }

      const envelope = useConstrainedEnvelope
        ? buildConstrainedCommandEnvelope(command, nonce, cwdOverride)
        : buildCommandEnvelope(command, nonce, cwdOverride);

      try {
        session.child.stdin.write(`${envelope}\n`, "utf8");
      } catch (err) {
        if (pending.timer) clearTimeout(pending.timer);
        if (signal && pending.abortHandler) signal.removeEventListener("abort", pending.abortHandler);
        session.pending = null;
        session.dead = true;
        resolve({
          stdout: "",
          stderr: `Failed to write to session stdin: ${(err as Error).message}`,
          cwd: session.cwd,
          exitCode: 1,
          nativeExitCode: null,
          cmdOk: false,
          hadTerminatingError: true,
          terminatingErrorMessage: (err as Error).message,
          durationMs: Date.now() - pending.startedAt,
          timedOut: false,
          cancelled: false,
          sessionRecycled: true,
        });
      }
    });
  }

  async run(options: {
    sessionId?: string;
    command: string;
    cwd?: string;
    initialCwd?: string;
    workspaceRoots?: string[];
    timeoutSeconds: number;
    constrainedLanguage?: boolean;
    isolated?: boolean;
    signal?: AbortSignal;
  }): Promise<SessionRunOutcome> {
    if (options.isolated) {
      return this.runIsolated(options);
    }

    const sessionId = (options.sessionId ?? "default").trim() || "default";
    let recycled = false;
    let session: WorkerSession;
    try {
      const existing = this.sessions.get(sessionId);
      if (
        existing &&
        (existing.dead ||
          existing.constrainedLanguage !== Boolean(options.constrainedLanguage) ||
          (!existing.busy &&
            options.workspaceRoots &&
            options.workspaceRoots.length > 0 &&
            !isPathInsideRoots(existing.cwd, existing.cwd, options.workspaceRoots).inside))
      ) {
        recycled = true;
      }
      session = await this.createOrGetSession(sessionId, {
        cwd: options.cwd ?? options.initialCwd,
        constrainedLanguage: options.constrainedLanguage,
        workspaceRoots: options.workspaceRoots,
      });
    } catch (err) {
      return {
        stdout: "",
        stderr: (err as Error).message,
        cwd: options.cwd ?? options.initialCwd ?? this.options.defaultCwd ?? process.cwd(),
        exitCode: 1,
        nativeExitCode: null,
        cmdOk: false,
        hadTerminatingError: true,
        terminatingErrorMessage: (err as Error).message,
        durationMs: 0,
        timedOut: false,
        cancelled: false,
        sessionRecycled: recycled,
      };
    }

    // Serialize execution per session.
    let release!: () => void;
    const prev = session.queue;
    session.queue = new Promise<void>((r) => {
      release = r;
    });
    await prev;

    try {
      if (session.dead) {
        // Recreate once if killed while waiting in queue.
        recycled = true;
        session = await this.createOrGetSession(sessionId, {
          cwd: options.cwd ?? options.initialCwd,
          constrainedLanguage: options.constrainedLanguage,
          workspaceRoots: options.workspaceRoots,
        });
      }
      const outcome = await this.dispatchOnSession(
        session,
        options.command,
        Math.max(1000, options.timeoutSeconds * 1000),
        options.cwd,
        options.signal,
      );
      outcome.sessionRecycled = outcome.sessionRecycled || recycled;
      if (outcome.desynced || outcome.timedOut || outcome.cancelled) {
        await this.killSession(sessionId);
        outcome.sessionRecycled = true;
      }
      return outcome;
    } finally {
      session.busy = false;
      session.lastUsedAt = Date.now();
      release();
    }
  }

  private async runIsolated(options: {
    command: string;
    cwd?: string;
    timeoutSeconds: number;
    constrainedLanguage?: boolean;
    signal?: AbortSignal;
  }): Promise<SessionRunOutcome> {
    const tempId = `__iso_${randomBytes(6).toString("hex")}`;
    let session: WorkerSession;
    try {
      const cwdCandidate = options.cwd ?? this.options.defaultCwd ?? process.cwd();
      const cwd = (await isValidDir(cwdCandidate)) ? cwdCandidate : process.cwd();
      session = await this.spawnWorker(tempId, cwd, Boolean(options.constrainedLanguage));
    } catch (err) {
      return {
        stdout: "",
        stderr: (err as Error).message,
        cwd: options.cwd ?? this.options.defaultCwd ?? process.cwd(),
        exitCode: 1,
        nativeExitCode: null,
        cmdOk: false,
        hadTerminatingError: true,
        terminatingErrorMessage: (err as Error).message,
        durationMs: 0,
        timedOut: false,
        cancelled: false,
        sessionRecycled: false,
      };
    }

    try {
      return await this.dispatchOnSession(
        session,
        options.command,
        Math.max(1000, options.timeoutSeconds * 1000),
        options.cwd,
        options.signal,
      );
    } finally {
      await killProcessTree(session.pid ?? undefined);
      session.dead = true;
    }
  }

  async killSession(sessionId: string): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    this.sessions.delete(sessionId);
    session.dead = true;
    if (session.pid) {
      await killProcessTree(session.pid);
    } else {
      try {
        session.child.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
    return true;
  }

  async resetSession(sessionId: string, cwd?: string, constrainedLanguage?: boolean): Promise<SessionSummary> {
    await this.killSession(sessionId);
    const s = await this.createOrGetSession(sessionId, { cwd, constrainedLanguage });
    return {
      sessionId: s.sessionId,
      pid: s.pid,
      cwd: s.cwd,
      busy: s.busy,
      constrainedLanguage: s.constrainedLanguage,
      createdAt: s.createdAt,
      lastUsedAt: s.lastUsedAt,
      commandCount: s.commandCount,
    };
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    if (this.reapTimer) {
      clearInterval(this.reapTimer);
      this.reapTimer = null;
    }
    const ids = [...this.sessions.keys()];
    await Promise.all(ids.map((id) => this.killSession(id)));
  }

  disposeSync(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.reapTimer) {
      clearInterval(this.reapTimer);
      this.reapTimer = null;
    }
    for (const [id, session] of this.sessions.entries()) {
      this.sessions.delete(id);
      session.dead = true;
      if (session.pid) {
        killProcessTreeSync(session.pid);
      } else {
        try {
          session.child.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
      void id;
    }
  }
}
