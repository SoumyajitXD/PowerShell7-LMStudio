import { spawn, type ChildProcessWithoutNullStreams } from "child_process";
import { randomBytes } from "crypto";
import { stat } from "fs/promises";
import type { JobStatus, JobSummary } from "../types";
import { buildSanitizedChildEnv, resolvePowerShellExecutable } from "../powershellPath";
import { killProcessTree, killProcessTreeSync } from "./processTreeKiller";

const MAX_JOB_BUFFER_BYTES = 1024 * 1024; // 1 MB per stream per job (8 GB RAM safeguard)
const MAX_RETAINED_FINISHED_JOBS = 20;

interface InternalJob {
  jobId: string;
  runId?: string;
  sessionId: string;
  commandPreview: string;
  cwd: string;
  child: ChildProcessWithoutNullStreams;
  pid: number | null;
  status: JobStatus;
  startedAt: number;
  endedAt?: number;
  exitCode: number | null;
  nativeExitCode: number | null;
  stdoutChunks: Buffer[];
  stdoutBytes: number;
  stderrChunks: Buffer[];
  stderrBytes: number;
  timer?: NodeJS.Timeout;
  donePromise: Promise<void>;
}

export interface JobManagerOptions {
  getPwshConfig: () => { mode: "auto" | "manual"; manualPath: string };
  defaultCwd?: string;
}

export interface JobReadResult {
  ok: boolean;
  job?: JobSummary;
  stdout?: string;
  stderr?: string;
  nextStdoutOffset?: number;
  nextStderrOffset?: number;
  error?: string;
}

function appendJobBuffer(chunks: Buffer[], current: number, data: Buffer): number {
  if (current >= MAX_JOB_BUFFER_BYTES) return current;
  const remaining = MAX_JOB_BUFFER_BYTES - current;
  const slice = data.length <= remaining ? data : data.subarray(0, remaining);
  chunks.push(slice);
  return current + slice.length;
}

export class JobManager {
  private readonly jobs = new Map<string, InternalJob>();
  private readonly options: JobManagerOptions;

  constructor(options: JobManagerOptions) {
    this.options = options;
  }

  private toSummary(job: InternalJob): JobSummary {
    return {
      jobId: job.jobId,
      sessionId: job.sessionId,
      commandPreview: job.commandPreview,
      cwd: job.cwd,
      pid: job.pid,
      status: job.status,
      startedAt: job.startedAt,
      endedAt: job.endedAt,
      exitCode: job.exitCode,
      nativeExitCode: job.nativeExitCode,
      stdoutBytes: job.stdoutBytes,
      stderrBytes: job.stderrBytes,
    };
  }

  listJobs(): JobSummary[] {
    return [...this.jobs.values()]
      .sort((a, b) => b.startedAt - a.startedAt)
      .map((j) => this.toSummary(j));
  }

  hasJob(jobId: string): boolean {
    return this.jobs.has(jobId);
  }

  findJobByIdOrRunId(id: string): InternalJob | undefined {
    const direct = this.jobs.get(id);
    if (direct) return direct;
    for (const job of this.jobs.values()) {
      if (job.runId === id) return job;
    }
    return undefined;
  }

  private pruneOldJobs(): void {
    const finished = [...this.jobs.values()]
      .filter((j) => j.status !== "running")
      .sort((a, b) => (b.endedAt ?? 0) - (a.endedAt ?? 0));
    for (let i = MAX_RETAINED_FINISHED_JOBS; i < finished.length; i++) {
      this.jobs.delete(finished[i].jobId);
    }
  }

  async startJob(options: {
    command: string;
    runId?: string;
    sessionId?: string;
    cwd?: string;
    timeoutSeconds: number;
    yieldMs?: number;
  }): Promise<{
    job: JobSummary;
    stdout: string;
    stderr: string;
    finishedEarly: boolean;
  }> {
    const pwshCfg = this.options.getPwshConfig();
    const resolution = await resolvePowerShellExecutable({
      mode: pwshCfg.mode,
      manualPath: pwshCfg.manualPath,
    });
    if (!resolution.ok) {
      throw new Error(resolution.error);
    }

    let cwd = options.cwd ?? this.options.defaultCwd ?? process.cwd();
    try {
      const s = await stat(cwd);
      if (!s.isDirectory()) cwd = process.cwd();
    } catch {
      cwd = process.cwd();
    }

    const { env } = buildSanitizedChildEnv({
      sourceEnv: process.env,
      platform: process.platform,
      pwshPath: resolution.path,
    });

    const jobId = `job_${randomBytes(4).toString("hex")}`;
    const bootstrap = [
      "$ErrorActionPreference = 'Continue'",
      "$ProgressPreference = 'SilentlyContinue'",
      "$__ps7_utf8 = [System.Text.UTF8Encoding]::new($false)",
      "try { [Console]::InputEncoding = $__ps7_utf8 } catch {}",
      "try { [Console]::OutputEncoding = $__ps7_utf8 } catch {}",
      "$OutputEncoding = $__ps7_utf8",
      options.command,
    ].join("\n");

    const encoded = Buffer.from(bootstrap, "utf16le").toString("base64");
    const child = spawn(
      resolution.path,
      ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
      {
        cwd,
        env,
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe"],
      },
    );

    let resolveDone!: () => void;
    const donePromise = new Promise<void>((r) => {
      resolveDone = r;
    });

    const job: InternalJob = {
      jobId,
      runId: options.runId,
      sessionId: options.sessionId ?? "default",
      commandPreview: options.command.replace(/\s+/g, " ").trim().slice(0, 120),
      cwd,
      child,
      pid: child.pid ?? null,
      status: "running",
      startedAt: Date.now(),
      exitCode: null,
      nativeExitCode: null,
      stdoutChunks: [],
      stdoutBytes: 0,
      stderrChunks: [],
      stderrBytes: 0,
      donePromise,
    };

    child.stdout.on("data", (chunk: Buffer) => {
      job.stdoutBytes = appendJobBuffer(job.stdoutChunks, job.stdoutBytes, chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      job.stderrBytes = appendJobBuffer(job.stderrChunks, job.stderrBytes, chunk);
    });

    const finalize = (status: JobStatus, code: number | null) => {
      if (job.status !== "running") return;
      if (job.timer) clearTimeout(job.timer);
      job.status = status;
      job.endedAt = Date.now();
      job.exitCode = code;
      job.nativeExitCode = code;
      this.pruneOldJobs();
      resolveDone();
    };

    child.on("exit", (code) => {
      finalize(code === 0 ? "completed" : "failed", code);
    });
    child.on("error", () => {
      finalize("failed", 1);
    });

    const timeoutMs = Math.max(1000, options.timeoutSeconds * 1000);
    job.timer = setTimeout(() => {
      if (job.status === "running") {
        void killProcessTree(job.pid ?? undefined);
        finalize("timed_out", null);
      }
    }, timeoutMs);

    this.jobs.set(jobId, job);

    // Optional yieldMs wait: if the job finishes within yieldMs, return immediately as finished.
    let finishedEarly = false;
    if (options.yieldMs && options.yieldMs > 0) {
      const waitMs = Math.min(options.yieldMs, timeoutMs);
      await Promise.race([
        donePromise.then(() => {
          finishedEarly = true;
        }),
        new Promise<void>((r) => setTimeout(r, waitMs)),
      ]);
    }

    const stdout = Buffer.concat(job.stdoutChunks).toString("utf8");
    const stderr = Buffer.concat(job.stderrChunks).toString("utf8");
    return {
      job: this.toSummary(job),
      stdout,
      stderr,
      finishedEarly,
    };
  }

  readJob(jobId: string, stdoutOffset = 0, stderrOffset = 0, maxBytes = 16384): JobReadResult {
    const job = this.jobs.get(jobId);
    if (!job) {
      return { ok: false, error: `Job "${jobId}" not found.` };
    }
    const allOut = Buffer.concat(job.stdoutChunks);
    const allErr = Buffer.concat(job.stderrChunks);
    const outStart = Math.max(0, Math.min(stdoutOffset, allOut.length));
    const errStart = Math.max(0, Math.min(stderrOffset, allErr.length));
    const outEnd = Math.min(allOut.length, outStart + maxBytes);
    const errEnd = Math.min(allErr.length, errStart + maxBytes);

    return {
      ok: true,
      job: this.toSummary(job),
      stdout: allOut.subarray(outStart, outEnd).toString("utf8"),
      stderr: allErr.subarray(errStart, errEnd).toString("utf8"),
      nextStdoutOffset: outEnd,
      nextStderrOffset: errEnd,
    };
  }

  readJobOutputSlice(
    id: string,
    options: {
      stream: "stdout" | "stderr" | "both";
      startLine?: number;
      maxLines?: number;
      grep?: string;
    },
  ): {
    ok: boolean;
    content?: string;
    totalLines?: number;
    returnedLines?: number;
    matchedLines?: number;
    jobId?: string;
    jobStatus?: JobStatus;
    error?: string;
  } {
    const job = this.findJobByIdOrRunId(id);
    if (!job) {
      return { ok: false, error: `No job found for "${id}".` };
    }

    const startLine = Math.max(1, options.startLine ?? 1);
    const maxLines = Math.max(1, Math.min(500, options.maxLines ?? 120));

    let regex: RegExp | undefined;
    if (options.grep) {
      try {
        regex = new RegExp(options.grep, "i");
      } catch (err) {
        return { ok: false, error: `Invalid grep regex: ${(err as Error).message}` };
      }
    }

    const stdout = Buffer.concat(job.stdoutChunks).toString("utf8");
    const stderr = Buffer.concat(job.stderrChunks).toString("utf8");
    let combined = "";
    if (options.stream === "stdout") {
      combined = stdout;
    } else if (options.stream === "stderr") {
      combined = stderr;
    } else {
      combined = stdout + (stderr ? `${stdout ? "\n--- STDERR ---\n" : ""}${stderr}` : "");
    }

    const allLines = combined ? combined.split(/\r?\n/) : [];
    const filtered = regex ? allLines.filter((line) => regex!.test(line)) : allLines;
    const slice = filtered.slice(startLine - 1, startLine - 1 + maxLines);

    return {
      ok: true,
      content: slice.join("\n"),
      totalLines: allLines.length,
      matchedLines: regex ? filtered.length : undefined,
      returnedLines: slice.length,
      jobId: job.jobId,
      jobStatus: job.status,
    };
  }

  writeStdin(jobId: string, input: string): { ok: boolean; error?: string } {
    const job = this.jobs.get(jobId);
    if (!job) return { ok: false, error: `Job "${jobId}" not found.` };
    if (job.status !== "running") return { ok: false, error: `Job "${jobId}" is not running (status: ${job.status}).` };
    try {
      job.child.stdin.write(input, "utf8");
      return { ok: true };
    } catch (err) {
      return { ok: false, error: (err as Error).message };
    }
  }

  async killJob(jobId: string): Promise<{ ok: boolean; job?: JobSummary; error?: string }> {
    const job = this.jobs.get(jobId);
    if (!job) return { ok: false, error: `Job "${jobId}" not found.` };
    if (job.status === "running") {
      if (job.timer) clearTimeout(job.timer);
      job.status = "killed";
      job.endedAt = Date.now();
      await killProcessTree(job.pid ?? undefined);
      this.pruneOldJobs();
    }
    return { ok: true, job: this.toSummary(job) };
  }

  async dispose(): Promise<void> {
    const running = [...this.jobs.values()].filter((j) => j.status === "running");
    await Promise.all(running.map((j) => this.killJob(j.jobId)));
  }

  disposeSync(): void {
    for (const job of this.jobs.values()) {
      if (job.status === "running") {
        if (job.timer) clearTimeout(job.timer);
        job.status = "killed";
        job.endedAt = Date.now();
        if (job.pid) {
          killProcessTreeSync(job.pid);
        } else {
          try {
            job.child.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
      }
    }
  }
}
