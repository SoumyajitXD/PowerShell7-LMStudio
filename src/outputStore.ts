import { mkdir, readdir, readFile, rm, stat, writeFile } from "fs/promises";
import { join } from "path";
import type { OutputRef } from "./types";

const ANSI_ESCAPE_REGEX =
  /\u001b\[[0-?]*[ -/]*[@-~]|\u001b\][^\u0007]*(?:\u0007|\u001b\\)|\u001b[@-Z\\-_]/g;

export function stripAnsi(text: string): string {
  return text.replace(ANSI_ESCAPE_REGEX, "");
}

export function stripClixmlNoise(text: string): string {
  if (!text.includes("#< CLIXML")) {
    return text;
  }
  return text
    .replace(/#< CLIXML\r?\n?<Objs[^>]*>[\s\S]*?<\/Objs>\r?\n?/g, "")
    .trim();
}

export function cleanOutput(text: string, stripAnsiEnabled: boolean): string {
  let out = stripClixmlNoise(text);
  if (stripAnsiEnabled) {
    out = stripAnsi(out);
  }
  return out;
}

function countLines(text: string): number {
  if (!text) return 0;
  let count = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) count++;
  }
  return count;
}

export function budgetHeadTail(
  text: string,
  maxBytes: number,
  runId: string,
  streamName: "stdout" | "stderr",
): { text: string; truncated: boolean; omittedLines: number; omittedBytes: number } {
  const buf = Buffer.from(text, "utf8");
  if (buf.length <= maxBytes) {
    return { text, truncated: false, omittedLines: 0, omittedBytes: 0 };
  }

  const headBytes = Math.floor(maxBytes * 0.6);
  const tailBytes = Math.max(0, maxBytes - headBytes - 160);

  let headEnd = headBytes;
  while (headEnd > 0 && (buf[headEnd] & 0xc0) === 0x80) headEnd--;
  let tailStart = buf.length - tailBytes;
  while (tailStart < buf.length && (buf[tailStart] & 0xc0) === 0x80) tailStart++;

  const head = buf.subarray(0, headEnd).toString("utf8");
  const tail = buf.subarray(tailStart).toString("utf8");
  const omittedBuf = buf.subarray(headEnd, tailStart);
  const omittedBytes = omittedBuf.length;
  const omittedLines = countLines(omittedBuf.toString("utf8"));

  const marker = `\n[... ${omittedLines} lines / ${omittedBytes} bytes omitted from ${streamName}; use shell_read_output(runId="${runId}", stream="${streamName}") ...]\n`;
  return {
    text: `${head}${marker}${tail}`,
    truncated: true,
    omittedLines,
    omittedBytes,
  };
}

export class OutputStore {
  private readonly dir: string;
  private readonly maxRuns: number;
  private readonly maxTotalBytes: number;

  constructor(dir: string, maxRuns = 50, maxTotalBytes = 20 * 1024 * 1024) {
    this.dir = dir;
    this.maxRuns = maxRuns;
    this.maxTotalBytes = maxTotalBytes;
  }

  getDirectory(): string {
    return this.dir;
  }

  async persistAndBudget(
    runId: string,
    rawStdout: string,
    rawStderr: string,
    inlineBudgetBytes: number,
    stripAnsiEnabled: boolean,
  ): Promise<{
    stdout: string;
    stderr: string;
    truncated: boolean;
    outputRef?: OutputRef;
  }> {
    const cleanedStdout = cleanOutput(rawStdout, stripAnsiEnabled);
    const cleanedStderr = cleanOutput(rawStderr, stripAnsiEnabled);

    const stdoutBytes = Buffer.byteLength(cleanedStdout, "utf8");
    const stderrBytes = Buffer.byteLength(cleanedStderr, "utf8");
    const totalBytes = stdoutBytes + stderrBytes;

    // Split budget proportionally (with guaranteed floor for stderr when present).
    let stdoutBudget = inlineBudgetBytes;
    let stderrBudget = inlineBudgetBytes;
    if (stderrBytes > 0 && stdoutBytes > 0 && totalBytes > inlineBudgetBytes) {
      stderrBudget = Math.min(stderrBytes, Math.max(Math.floor(inlineBudgetBytes * 0.35), 1024));
      stdoutBudget = Math.max(1024, inlineBudgetBytes - stderrBudget);
    } else if (totalBytes > inlineBudgetBytes) {
      stdoutBudget = inlineBudgetBytes;
      stderrBudget = inlineBudgetBytes;
    }

    const bOut = budgetHeadTail(cleanedStdout, stdoutBudget, runId, "stdout");
    const bErr = budgetHeadTail(cleanedStderr, stderrBudget, runId, "stderr");
    const truncated = bOut.truncated || bErr.truncated;

    if (!truncated) {
      return {
        stdout: bOut.text,
        stderr: bErr.text,
        truncated: false,
      };
    }

    // Spill full cleaned outputs to disk for shell_read_output pagination.
    let stdoutPath: string | undefined;
    let stderrPath: string | undefined;
    try {
      await mkdir(this.dir, { recursive: true });
      if (stdoutBytes > 0) {
        stdoutPath = join(this.dir, `${runId}.stdout.log`);
        await writeFile(stdoutPath, cleanedStdout, "utf8");
      }
      if (stderrBytes > 0) {
        stderrPath = join(this.dir, `${runId}.stderr.log`);
        await writeFile(stderrPath, cleanedStderr, "utf8");
      }
      await this.prune();
    } catch {
      // Spill failures shouldn't break returning budgeted output.
    }

    return {
      stdout: bOut.text,
      stderr: bErr.text,
      truncated: true,
      outputRef: {
        runId,
        stdoutPath,
        stderrPath,
        stdoutBytes,
        stderrBytes,
        stdoutLines: countLines(cleanedStdout),
        stderrLines: countLines(cleanedStderr),
      },
    };
  }

  async readSlice(options: {
    runId: string;
    stream: "stdout" | "stderr" | "both";
    startLine?: number;
    maxLines?: number;
    grep?: string;
  }): Promise<{
    ok: boolean;
    content?: string;
    totalLines?: number;
    returnedLines?: number;
    matchedLines?: number;
    error?: string;
  }> {
    const safeRunId = options.runId.replace(/[^a-zA-Z0-9_-]/g, "");
    if (!safeRunId) {
      return { ok: false, error: "Invalid runId." };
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

    const loadStream = async (name: "stdout" | "stderr"): Promise<string | null> => {
      try {
        return await readFile(join(this.dir, `${safeRunId}.${name}.log`), "utf8");
      } catch {
        return null;
      }
    };

    let combined = "";
    if (options.stream === "stdout") {
      const data = await loadStream("stdout");
      if (data === null) return { ok: false, error: `No spilled stdout found for runId "${safeRunId}".` };
      combined = data;
    } else if (options.stream === "stderr") {
      const data = await loadStream("stderr");
      if (data === null) return { ok: false, error: `No spilled stderr found for runId "${safeRunId}".` };
      combined = data;
    } else {
      const [o, e] = await Promise.all([loadStream("stdout"), loadStream("stderr")]);
      if (o === null && e === null) {
        return { ok: false, error: `No spilled output found for runId "${safeRunId}".` };
      }
      if (o !== null) combined += o;
      if (e !== null) combined += `${combined ? "\n--- STDERR ---\n" : ""}${e}`;
    }

    const allLines = combined.split(/\r?\n/);
    const filtered = regex ? allLines.filter((line) => regex!.test(line)) : allLines;
    const slice = filtered.slice(startLine - 1, startLine - 1 + maxLines);

    return {
      ok: true,
      content: slice.join("\n"),
      totalLines: allLines.length,
      matchedLines: regex ? filtered.length : undefined,
      returnedLines: slice.length,
    };
  }

  async prune(): Promise<void> {
    try {
      const names = await readdir(this.dir);
      const runs = new Map<string, { mtimeMs: number; size: number; files: string[] }>();

      for (const name of names) {
        const match = name.match(/^([a-zA-Z0-9_-]+)\.(stdout|stderr)\.log$/);
        if (!match) continue;
        const runId = match[1];
        const fullPath = join(this.dir, name);
        const info = await stat(fullPath);
        const existing = runs.get(runId) ?? { mtimeMs: 0, size: 0, files: [] };
        existing.mtimeMs = Math.max(existing.mtimeMs, info.mtimeMs);
        existing.size += info.size;
        existing.files.push(fullPath);
        runs.set(runId, existing);
      }

      const sorted = [...runs.entries()].sort((a, b) => b[1].mtimeMs - a[1].mtimeMs);
      let keptRuns = 0;
      let totalBytes = 0;

      for (const [, entry] of sorted) {
        keptRuns++;
        totalBytes += entry.size;
        if (keptRuns > this.maxRuns || totalBytes > this.maxTotalBytes) {
          for (const file of entry.files) {
            await rm(file, { force: true });
          }
        }
      }
    } catch {
      // Ignore pruning errors.
    }
  }
}
