import { access, readdir, stat } from "fs/promises";
import os from "os";
import { basename, delimiter, dirname, join, resolve } from "path";
import { constants } from "fs";
import type { PowerShellPathMode } from "./types";

/**
 * Targeted secret-bearing environment variable blocklist.
 * Preserves Windows runtime/tool variables (Path, PATHEXT, VIRTUAL_ENV, PYTHONHOME,
 * NODE_PATH, JAVA_HOME, SESSIONNAME, etc.) while stripping credentials and tokens.
 */
export const SECRET_ENV_KEY_PATTERN =
  /(^LMS_PLUGIN_|_TOKEN$|^TOKEN$|_API_KEY$|^API_KEY$|_APIKEY$|_SECRET$|^SECRET$|_SECRET_|_PASSWORD$|^PASSWORD$|_PASSWD$|^PASSWD$|^AWS_SECRET|^AWS_ACCESS_KEY|^AWS_SESSION_TOKEN$|^OPENAI_API_KEY$|^ANTHROPIC_API_KEY$|^GEMINI_API_KEY$|^GOOGLE_API_KEY$|^GITHUB_TOKEN$|^GH_TOKEN$|^HF_TOKEN$|^NPM_TOKEN$|^AZURE_CLIENT_SECRET$|^PRIVATE_KEY$|_PRIVATE_KEY$|^ACCESS_KEY$|_ACCESS_KEY$|_PASSKEY$|^PASSKEY$|_CREDENTIAL)/i;

const WINDOWS_ESSENTIAL_FALLBACKS = [
  "Path",
  "PATHEXT",
  "SystemRoot",
  "WINDIR",
  "ComSpec",
  "SystemDrive",
  "TEMP",
  "TMP",
  "USERPROFILE",
  "HOME",
  "HOMEDRIVE",
  "HOMEPATH",
  "LOCALAPPDATA",
  "APPDATA",
  "ProgramFiles",
  "ProgramFiles(x86)",
  "ProgramW6432",
  "CommonProgramFiles",
  "CommonProgramFiles(x86)",
  "CommonProgramW6432",
  "ProgramData",
  "ALLUSERSPROFILE",
  "PUBLIC",
  "OS",
  "PROCESSOR_ARCHITECTURE",
  "COMPUTERNAME",
  "USERNAME",
] as const;

export type PowerShellResolution =
  | {
      ok: true;
      path: string;
      mode: PowerShellPathMode;
      source: "path" | "standard-location" | "manual";
    }
  | {
      ok: false;
      error: string;
      mode: PowerShellPathMode;
      errorKind: "missing" | "restricted" | "invalid";
    };

export type ExecutableProbeStatus = "available" | "missing" | "restricted";

export type ExecutableProbe = {
  command: string;
  status: ExecutableProbeStatus;
  resolvedPath?: string;
  discoveredVia?: "path" | "standard-location";
  inProcessPath: boolean;
  note?: string;
};

/**
 * Look up an environment variable case-insensitively, preferring a non-empty
 * value when duplicate case-variant keys exist (e.g. both `Path` and empty `PATH`).
 */
export function getEnvValueCaseInsensitive(
  env: NodeJS.ProcessEnv,
  targetKey: string,
): string | undefined {
  const targetLower = targetKey.toLowerCase();
  let emptyMatch: string | undefined;

  for (const [key, value] of Object.entries(env)) {
    if (key.toLowerCase() !== targetLower || value === undefined) {
      continue;
    }
    if (value.length > 0) {
      return value;
    }
    emptyMatch = value;
  }

  return emptyMatch;
}

export function getPathDirectories(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string[] {
  const raw = getEnvValueCaseInsensitive(env, "PATH");
  if (!raw) return [];
  const sep = platform === "win32" ? ";" : delimiter;
  return raw
    .split(sep)
    .map((entry) => entry.trim().replace(/^"(.*)"$/, "$1"))
    .filter((entry) => entry.length > 0);
}

export function getPathDirectoryCount(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): number {
  return getPathDirectories(env, platform).length;
}

/**
 * Expand Windows `%VAR%` references in a PATH string using the provided env map.
 */
function expandWindowsPercentVars(
  input: string,
  env: NodeJS.ProcessEnv,
): string {
  return input.replace(/%([^%]+)%/g, (match, varName: string) => {
    const resolved = getEnvValueCaseInsensitive(env, varName);
    return resolved !== undefined && resolved.length > 0 ? resolved : match;
  });
}

function deduplicatePathEntries(entries: string[], platform: NodeJS.Platform): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of entries) {
    const cleaned = raw.trim().replace(/^"(.*)"$/, "$1");
    if (!cleaned) continue;
    const key = platform === "win32" ? cleaned.toLowerCase().replace(/\\+$/, "") : cleaned.replace(/\/+$/, "");
    if (!seen.has(key)) {
      seen.add(key);
      result.push(cleaned);
    }
  }
  return result;
}

export interface BuildEnvOptions {
  sourceEnv?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  pwshPath?: string;
  extraPathEntries?: string[];
}

/**
 * Build a clean, Windows-safe child-process environment for spawning `pwsh`
 * and native executables (`python`, `git`, `node`, `dotnet`, `wsl`, etc.).
 *
 * Key guarantees:
 * 1. Case-insensitive key deduplication on Windows (never emits both `Path` and `PATH`).
 * 2. Targeted secret-var stripping (never strips `SESSIONNAME`, `PATHEXT`, `VIRTUAL_ENV`, etc.).
 * 3. Preserves essential Windows OS vars and expands `%VAR%` in `Path` entries.
 * 4. Ensures `dirname(pwshPath)` is on `Path` so child `pwsh` resolves itself reliably.
 * 5. Enforces UTF-8 defaults for Python (`PYTHONUTF8=1`, `PYTHONIOENCODING=utf-8`).
 */
export function buildSanitizedChildEnv(
  optionsOrEnv: BuildEnvOptions | NodeJS.ProcessEnv = process.env,
  maybePlatform?: NodeJS.Platform,
): { env: NodeJS.ProcessEnv; strippedKeys: string[] } {
  const isOptionsObj =
    optionsOrEnv !== null &&
    typeof optionsOrEnv === "object" &&
    ("sourceEnv" in optionsOrEnv ||
      "platform" in optionsOrEnv ||
      "pwshPath" in optionsOrEnv ||
      "extraPathEntries" in optionsOrEnv);

  const sourceEnv: NodeJS.ProcessEnv = isOptionsObj
    ? ((optionsOrEnv as BuildEnvOptions).sourceEnv ?? process.env)
    : (optionsOrEnv as NodeJS.ProcessEnv);
  const platform: NodeJS.Platform = isOptionsObj
    ? ((optionsOrEnv as BuildEnvOptions).platform ?? process.platform)
    : (maybePlatform ?? process.platform);
  const pwshPath = isOptionsObj ? (optionsOrEnv as BuildEnvOptions).pwshPath : undefined;
  const extraPathEntries = isOptionsObj
    ? ((optionsOrEnv as BuildEnvOptions).extraPathEntries ?? [])
    : [];

  const env: NodeJS.ProcessEnv = {};
  const seenLower = new Set<string>();
  const strippedKeys: string[] = [];

  // 1. Copy all non-secret vars, deduplicating case-insensitively on Windows.
  //    Prefer non-empty values when duplicate case variants exist.
  const entries = Object.entries(sourceEnv);
  for (const [key, value] of entries) {
    if (value === undefined) continue;
    const keyLower = key.toLowerCase();

    if (SECRET_ENV_KEY_PATTERN.test(key)) {
      strippedKeys.push(key);
      continue;
    }

    if (platform === "win32" && keyLower === "path") {
      // Handled specially below to merge & canonicalize cleanly.
      continue;
    }
    if (platform !== "win32" && key === "PATH") {
      continue;
    }

    if (seenLower.has(keyLower)) {
      // If we already stored an empty value and this variant is non-empty, upgrade it.
      if (value.length > 0) {
        const existingKey = Object.keys(env).find((k) => k.toLowerCase() === keyLower);
        if (existingKey && (!env[existingKey] || env[existingKey]!.length === 0)) {
          delete env[existingKey];
          env[key] = value;
        }
      }
      continue;
    }

    env[key] = value;
    seenLower.add(keyLower);
  }

  // 2. Ensure essential Windows variables exist (if present in sourceEnv under any casing).
  if (platform === "win32") {
    for (const essential of WINDOWS_ESSENTIAL_FALLBACKS) {
      if (essential.toLowerCase() === "path") continue;
      if (!seenLower.has(essential.toLowerCase())) {
        const val = getEnvValueCaseInsensitive(sourceEnv, essential);
        if (val !== undefined && val.length > 0) {
          env[essential] = val;
          seenLower.add(essential.toLowerCase());
        }
      }
    }
    if (!seenLower.has("pathext")) {
      env.PATHEXT = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL";
      seenLower.add("pathext");
    }
    if (!seenLower.has("computername")) {
      env.COMPUTERNAME = os.hostname();
      seenLower.add("computername");
    }
    if (!seenLower.has("comspec")) {
      const sysRoot = getEnvValueCaseInsensitive(env, "SystemRoot") ?? "C:\\WINDOWS";
      env.ComSpec = join(sysRoot, "system32", "cmd.exe");
      seenLower.add("comspec");
    }
  }

  // 3. Build canonical, deduplicated, %VAR%-expanded Path.
  const rawPath = getEnvValueCaseInsensitive(sourceEnv, "PATH") ?? "";
  const sep = platform === "win32" ? ";" : delimiter;
  const rawEntries = rawPath
    .split(sep)
    .map((e) => (platform === "win32" ? expandWindowsPercentVars(e, env) : e));

  const prepend: string[] = [];
  if (pwshPath) {
    prepend.push(dirname(resolve(pwshPath)));
  }
  for (const extra of extraPathEntries) {
    if (extra && extra.trim().length > 0) {
      prepend.push(extra.trim());
    }
  }

  const mergedPathEntries = deduplicatePathEntries([...prepend, ...rawEntries], platform);
  if (mergedPathEntries.length > 0) {
    // Use canonical `Path` on Windows? Note: Windows env block is case-insensitive,
    // and Node's child_process accepts `Path` OR `PATH` as long as ONLY ONE exists.
    // Using `PATH` avoids Node's own fallback lookup issues with some libraries while
    // guaranteeing no duplicate `Path` key exists.
    env.PATH = mergedPathEntries.join(sep);
    seenLower.add("path");
  }

  // 4. Enforce UTF-8 for native tools (Python especially).
  if (!seenLower.has("pythonutf8")) {
    env.PYTHONUTF8 = "1";
    seenLower.add("pythonutf8");
  }
  if (!seenLower.has("pythonioencoding")) {
    env.PYTHONIOENCODING = "utf-8";
    seenLower.add("pythonioencoding");
  }

  return { env, strippedKeys };
}

/**
 * Check if a path points to legacy Windows PowerShell 5.x (powershell.exe).
 * Returns true if the path must be rejected.
 */
export function isWindowsPowerShell5Path(executablePath: string): boolean {
  const lowerBase = basename(executablePath).toLowerCase();
  return lowerBase === "powershell.exe" || lowerBase === "powershell";
}

async function isAccessibleExecutable(filePath: string): Promise<"ok" | "missing" | "restricted"> {
  try {
    const info = await stat(filePath);
    if (!info.isFile()) return "missing";
    const mode = process.platform === "win32" ? constants.F_OK : constants.X_OK;
    await access(filePath, mode);
    return "ok";
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "EACCES" || code === "EPERM") return "restricted";
    return "missing";
  }
}

async function getStandardPwshCandidates(): Promise<string[]> {
  if (process.platform === "win32") {
    const candidates: string[] = [];
    const programFiles = getEnvValueCaseInsensitive(process.env, "ProgramFiles") ?? "C:\\Program Files";
    const baseDir = join(programFiles, "PowerShell");

    try {
      const entries = await readdir(baseDir, { withFileTypes: true });
      const versionDirs = entries
        .filter((e) => e.isDirectory() && /^7(\.|$)/i.test(e.name))
        .map((e) => e.name)
        .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
      for (const dir of versionDirs) {
        candidates.push(join(baseDir, dir, "pwsh.exe"));
      }
    } catch {
      // Directory may not exist
    }

    candidates.push(join(baseDir, "7", "pwsh.exe"));
    const localAppData = getEnvValueCaseInsensitive(process.env, "LOCALAPPDATA");
    if (localAppData) {
      candidates.push(join(localAppData, "Microsoft", "PowerShell", "pwsh.exe"));
      candidates.push(join(localAppData, "Microsoft", "WindowsApps", "pwsh.exe"));
    }
    return candidates;
  }

  return ["/usr/bin/pwsh", "/usr/local/bin/pwsh", "/opt/microsoft/powershell/7/pwsh"];
}

export async function resolvePowerShellExecutable(options: {
  mode: PowerShellPathMode;
  manualPath?: string;
  env?: NodeJS.ProcessEnv;
}): Promise<PowerShellResolution> {
  const env = options.env ?? process.env;
  const mode = options.mode;

  if (mode === "manual") {
    const manual = (options.manualPath ?? "").trim();
    if (!manual) {
      return {
        ok: false,
        mode,
        errorKind: "invalid",
        error: "powershellPathMode is 'manual' but manualPowerShellPath is empty.",
      };
    }
    if (isWindowsPowerShell5Path(manual)) {
      return {
        ok: false,
        mode,
        errorKind: "invalid",
        error: `Rejected Windows PowerShell 5.x executable (${manual}). PowerShell 7.x (pwsh.exe) is required.`,
      };
    }
    const status = await isAccessibleExecutable(manual);
    if (status === "ok") {
      return { ok: true, mode, path: resolve(manual), source: "manual" };
    }
    return {
      ok: false,
      mode,
      errorKind: status === "restricted" ? "restricted" : "missing",
      error: `Manual PowerShell 7 path is ${status}: ${manual}`,
    };
  }

  // Auto mode: check PATH first, then standard versioned locations.
  const names = process.platform === "win32" ? ["pwsh.exe", "pwsh"] : ["pwsh"];
  const pathDirs = getPathDirectories(env);
  let sawRestricted: string | undefined;

  for (const dir of pathDirs) {
    for (const name of names) {
      const candidate = join(dir, name);
      const status = await isAccessibleExecutable(candidate);
      if (status === "ok") {
        return { ok: true, mode, path: resolve(candidate), source: "path" };
      }
      if (status === "restricted" && !sawRestricted) {
        sawRestricted = candidate;
      }
    }
  }

  const standardCandidates = await getStandardPwshCandidates();
  for (const candidate of standardCandidates) {
    const status = await isAccessibleExecutable(candidate);
    if (status === "ok") {
      return { ok: true, mode, path: resolve(candidate), source: "standard-location" };
    }
    if (status === "restricted" && !sawRestricted) {
      sawRestricted = candidate;
    }
  }

  if (sawRestricted) {
    return {
      ok: false,
      mode,
      errorKind: "restricted",
      error: `PowerShell 7 candidate exists but is restricted/inaccessible: ${sawRestricted}`,
    };
  }

  return {
    ok: false,
    mode,
    errorKind: "missing",
    error: "PowerShell 7 (pwsh.exe) was not found in PATH or standard installation folders. Windows PowerShell 5.x is not supported.",
  };
}

export async function probeExecutable(
  command: string,
  names: string[],
  fallbackPaths: string[] = [],
  env: NodeJS.ProcessEnv = process.env,
): Promise<ExecutableProbe> {
  const pathDirs = getPathDirectories(env);
  let sawRestricted: string | undefined;

  for (const dir of pathDirs) {
    for (const name of names) {
      const candidate = join(dir, name);
      const status = await isAccessibleExecutable(candidate);
      if (status === "ok") {
        return {
          command,
          status: "available",
          resolvedPath: candidate,
          discoveredVia: "path",
          inProcessPath: true,
        };
      }
      if (status === "restricted" && !sawRestricted) {
        sawRestricted = candidate;
      }
    }
  }

  for (const candidate of fallbackPaths) {
    const status = await isAccessibleExecutable(candidate);
    if (status === "ok") {
      return {
        command,
        status: "available",
        resolvedPath: candidate,
        discoveredVia: "standard-location",
        inProcessPath: false,
        note: "Found in standard location, not in process PATH.",
      };
    }
    if (status === "restricted" && !sawRestricted) {
      sawRestricted = candidate;
    }
  }

  if (sawRestricted) {
    return {
      command,
      status: "restricted",
      inProcessPath: false,
      note: `Restricted/inaccessible at ${sawRestricted}`,
    };
  }

  return {
    command,
    status: "missing",
    inProcessPath: false,
  };
}

export async function getCommonHostExecutableProbes(
  env: NodeJS.ProcessEnv = process.env,
): Promise<ExecutableProbe[]> {
  const pwshFallbacks = await getStandardPwshCandidates();
  const localAppData = getEnvValueCaseInsensitive(env, "LOCALAPPDATA") ?? "";
  const pythonFallbacks: string[] = [];
  if (process.platform === "win32" && localAppData) {
    const pyRoot = join(localAppData, "Python");
    try {
      const entries = await readdir(pyRoot, { withFileTypes: true });
      for (const e of entries) {
        if (e.isDirectory() && /^python/i.test(e.name)) {
          pythonFallbacks.push(join(pyRoot, e.name, "python.exe"));
        }
      }
    } catch {
      // ignore
    }
    const progPyRoot = join(localAppData, "Programs", "Python");
    try {
      const entries = await readdir(progPyRoot, { withFileTypes: true });
      for (const e of entries) {
        if (e.isDirectory() && /^Python3/i.test(e.name)) {
          pythonFallbacks.push(join(progPyRoot, e.name, "python.exe"));
        }
      }
    } catch {
      // ignore
    }
  }

  return Promise.all([
    probeExecutable("pwsh", process.platform === "win32" ? ["pwsh.exe", "pwsh"] : ["pwsh"], pwshFallbacks, env),
    probeExecutable("python", process.platform === "win32" ? ["python.exe", "python3.exe"] : ["python3", "python"], pythonFallbacks, env),
    probeExecutable("node", process.platform === "win32" ? ["node.exe", "node"] : ["node"], [], env),
    probeExecutable("git", process.platform === "win32" ? ["git.exe", "git"] : ["git"], [], env),
    probeExecutable("dotnet", process.platform === "win32" ? ["dotnet.exe", "dotnet"] : ["dotnet"], [], env),
    probeExecutable("wsl", process.platform === "win32" ? ["wsl.exe", "wsl"] : ["wsl"], [], env),
  ]);
}
