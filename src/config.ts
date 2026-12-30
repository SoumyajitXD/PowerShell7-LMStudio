import { createConfigSchematics } from "@lmstudio/sdk";
import type { ExecutionMode, PowerShellPathMode, RuntimeConfig } from "./types";

const EXECUTION_MODES: readonly ExecutionMode[] = [
  "disabled",
  "read-only",
  "default",
  "supervised",
  "turbo",
] as const;

export const globalConfigSchematics = createConfigSchematics()
  .field(
    "powershellPathMode",
    "select",
    {
      displayName: "PowerShell 7 Executable Mode",
      hint: "Auto detects PowerShell 7 (pwsh.exe). Windows PowerShell 5.x (powershell.exe) is strictly rejected.",
      options: [
        { value: "auto", displayName: "Auto-detect PowerShell 7" },
        { value: "manual", displayName: "Manual path" },
      ],
    },
    "auto",
  )
  .field(
    "manualPowerShellPath",
    "string",
    {
      displayName: "Manual PowerShell 7 Path",
      hint: "Full path to pwsh.exe (PowerShell 7.x). Required only when Executable Mode is Manual.",
      placeholder: "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
      dependencies: [
        {
          key: "powershellPathMode",
          condition: { type: "equals", value: "manual" },
        },
      ],
    },
    "",
  )
  .build();

export const configSchematics = createConfigSchematics()
  .field(
    "executionMode",
    "select",
    {
      displayName: "Execution Mode",
      hint: "Human-controlled policy mode. AI models cannot escalate this setting. NOTE: Host execution is NOT an OS sandbox.",
      options: [
        { value: "disabled", displayName: "Disabled (diagnostics/config only)" },
        { value: "read-only", displayName: "Read-Only (strict AST allowlist)" },
        { value: "default", displayName: "Default (Workspace-Safe dev)" },
        { value: "supervised", displayName: "Supervised (Auto-Review + approval_required)" },
        { value: "turbo", displayName: "Turbo / YOLO (Requires opt-in toggle below)" },
      ],
    },
    "default",
  )
  .field(
    "confirmUnsafeTurboMode",
    "boolean",
    {
      displayName: "Confirm Unsafe Turbo Mode (Required for Turbo)",
      warning:
        "NOT AN OS SANDBOX: Grants unrestricted host PowerShell 7 execution under your Windows user account. Keep OFF unless you explicitly accept host risk.",
      hint: "Both Execution Mode = 'turbo' AND this toggle must be ON to enable unrestricted execution.",
      dependencies: [
        {
          key: "executionMode",
          condition: { type: "equals", value: "turbo" },
        },
      ],
    },
    false,
  )
  .field(
    "disableCatastrophicTripwires",
    "boolean",
    {
      displayName: "Disable Catastrophic Safety Tripwires (Turbo Only)",
      warning:
        "Allows machine-bricking commands (Format-Volume, Clear-Disk, deleting C:\\Windows or USERPROFILE). Strongly recommended to keep OFF.",
      dependencies: [
        {
          key: "executionMode",
          condition: { type: "equals", value: "turbo" },
        },
        {
          key: "confirmUnsafeTurboMode",
          condition: { type: "equals", value: true },
        },
      ],
    },
    false,
  )
  .field(
    "workspaceRoots",
    "stringArray",
    {
      displayName: "Allowed Workspace Roots",
      hint: "Additional directories allowed for workspace-scoped commands. The LM Studio working directory is automatically included.",
      maxNumItems: 20,
      allowEmptyStrings: false,
    },
    [],
  )
  .field(
    "allowedSupervisedTools",
    "stringArray",
    {
      displayName: "Extra Allowed Tools (Supervised Mode)",
      hint: "Additional native executable names allowed in Supervised mode (e.g., cargo, go, pytest, rg).",
      maxNumItems: 50,
      allowEmptyStrings: false,
      dependencies: [
        {
          key: "executionMode",
          condition: { type: "equals", value: "supervised" },
        },
      ],
    },
    [],
  )
  .field(
    "allowNetworkInSupervised",
    "boolean",
    {
      displayName: "Allow Package/Network Fetch in Supervised Mode",
      hint: "Permits package-manager/network dev commands (npm/pip/git fetch) inside workspace roots in Supervised mode.",
      dependencies: [
        {
          key: "executionMode",
          condition: { type: "equals", value: "supervised" },
        },
      ],
    },
    false,
  )
  .field(
    "defaultTimeoutSeconds",
    "numeric",
    {
      displayName: "Default Command Timeout (seconds)",
      int: true,
      min: 1,
      max: 300,
    },
    30,
  )
  .field(
    "maxTimeoutSeconds",
    "numeric",
    {
      displayName: "Max Command Timeout (seconds)",
      int: true,
      min: 5,
      max: 600,
    },
    300,
  )
  .field(
    "inlineOutputMaxBytes",
    "numeric",
    {
      displayName: "Inline Output Budget (bytes)",
      hint: "Max stdout+stderr returned directly in tool responses (head+tail split). Larger outputs spill to disk for shell_read_output.",
      int: true,
      min: 2048,
      max: 262144,
    },
    12288,
  )
  .field(
    "maxSessions",
    "numeric",
    {
      displayName: "Max Concurrent Persistent Sessions",
      hint: "Keep low (default 3) on 8 GB RAM hosts.",
      int: true,
      min: 1,
      max: 6,
    },
    3,
  )
  .field(
    "sessionIdleTtlSeconds",
    "numeric",
    {
      displayName: "Session Idle TTL (seconds)",
      hint: "Idle persistent pwsh.exe sessions are automatically reaped after this duration.",
      int: true,
      min: 60,
      max: 3600,
    },
    180,
  )
  .field(
    "stripAnsiOutput",
    "boolean",
    {
      displayName: "Strip ANSI Escape Codes",
      hint: "Removes terminal color/cursor codes to save tokens and keep output clean for local models.",
    },
    true,
  )
  .field(
    "injectShellGuidance",
    "boolean",
    {
      displayName: "Inject Compact Shell Guidance",
      hint: "Prepends a tiny (<=120 tokens) PowerShell 7 guidance note via prompt preprocessor.",
    },
    true,
  )
  .field(
    "auditLogPath",
    "string",
    {
      displayName: "Audit Log Path",
      hint: "Relative to workspace or absolute path for the secret-redacted JSONL audit log.",
      placeholder: ".powershell7-audit.jsonl",
    },
    ".powershell7-audit.jsonl",
  )
  .field(
    "outputStoreDirectory",
    "string",
    {
      displayName: "Spilled Output Directory",
      hint: "Directory for large command outputs paginated by shell_read_output.",
      placeholder: ".powershell7-outputs",
    },
    ".powershell7-outputs",
  )
  .build();

type ConfigSource = "lm-studio-ui" | "env-fallback" | "default";

interface ReadablePluginConfig {
  get(key: string): unknown;
}

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  const num = typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN;
  if (!Number.isFinite(num)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, Math.round(num)));
}

function parseBoolEnv(raw: string | undefined): boolean | undefined {
  if (raw === undefined) return undefined;
  const lower = raw.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(lower)) return true;
  if (["0", "false", "no", "off"].includes(lower)) return false;
  return undefined;
}

function normalizeExecutionMode(value: unknown): ExecutionMode | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim().toLowerCase();
  if ((EXECUTION_MODES as readonly string[]).includes(trimmed)) {
    return trimmed as ExecutionMode;
  }
  return undefined;
}

function normalizePathMode(value: unknown): PowerShellPathMode | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim().toLowerCase();
  if (trimmed === "auto" || trimmed === "manual") return trimmed;
  return undefined;
}

function normalizeStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value
    .map((item) => (typeof item === "string" ? item.trim() : ""))
    .filter((item) => item.length > 0);
}

export function resolveEffectiveExecutionMode(
  requestedMode: ExecutionMode,
  confirmUnsafeTurboMode: boolean,
): { effectiveMode: ExecutionMode; turboDowngraded: boolean } {
  if (requestedMode === "turbo" && !confirmUnsafeTurboMode) {
    return { effectiveMode: "default", turboDowngraded: true };
  }
  return { effectiveMode: requestedMode, turboDowngraded: false };
}

export function loadRuntimeConfig(options: {
  pluginConfig?: ReadablePluginConfig;
  globalConfig?: ReadablePluginConfig;
  env?: NodeJS.ProcessEnv;
  workingDirectory?: string;
} = {}): RuntimeConfig {
  const env = options.env ?? process.env;
  const sources: Record<string, ConfigSource> = {};

  const readField = <T>(
    key: string,
    cfg: ReadablePluginConfig | undefined,
    envKey: string | undefined,
    fallback: T,
    parser: (raw: unknown) => T | undefined,
  ): T => {
    if (cfg) {
      try {
        const uiVal = parser(cfg.get(key));
        if (uiVal !== undefined) {
          sources[key] = "lm-studio-ui";
          return uiVal;
        }
      } catch {
        // Ignore missing field on mock/older configs
      }
    }
    if (envKey && env[envKey] !== undefined && env[envKey] !== "") {
      const envVal = parser(env[envKey]);
      if (envVal !== undefined) {
        sources[key] = "env-fallback";
        return envVal;
      }
    }
    sources[key] = "default";
    return fallback;
  };

  const executionMode = readField<ExecutionMode>(
    "executionMode",
    options.pluginConfig,
    "POWERSHELL7_EXECUTION_MODE",
    "default",
    normalizeExecutionMode,
  );
  const confirmUnsafeTurboMode = readField<boolean>(
    "confirmUnsafeTurboMode",
    options.pluginConfig,
    "POWERSHELL7_CONFIRM_UNSAFE_TURBO",
    false,
    (v) => (typeof v === "boolean" ? v : typeof v === "string" ? parseBoolEnv(v) : undefined),
  );
  const disableCatastrophicTripwires = readField<boolean>(
    "disableCatastrophicTripwires",
    options.pluginConfig,
    undefined,
    false,
    (v) => (typeof v === "boolean" ? v : undefined),
  );
  const configuredRoots = readField<string[]>(
    "workspaceRoots",
    options.pluginConfig,
    "POWERSHELL7_WORKSPACE_ROOTS",
    [],
    (v) => {
      if (Array.isArray(v)) return normalizeStringArray(v);
      if (typeof v === "string" && v.trim().length > 0) {
        return v
          .split(";")
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
      }
      return undefined;
    },
  );
  const allowedSupervisedTools = readField<string[]>(
    "allowedSupervisedTools",
    options.pluginConfig,
    undefined,
    [],
    normalizeStringArray,
  );
  const allowNetworkInSupervised = readField<boolean>(
    "allowNetworkInSupervised",
    options.pluginConfig,
    undefined,
    false,
    (v) => (typeof v === "boolean" ? v : undefined),
  );
  const powershellPathMode = readField<PowerShellPathMode>(
    "powershellPathMode",
    options.globalConfig,
    "POWERSHELL7_PATH_MODE",
    "auto",
    normalizePathMode,
  );
  const manualPowerShellPath = readField<string>(
    "manualPowerShellPath",
    options.globalConfig,
    "POWERSHELL7_MANUAL_PATH",
    "",
    (v) => (typeof v === "string" ? v.trim() : undefined),
  );
  const defaultTimeoutSeconds = readField<number>(
    "defaultTimeoutSeconds",
    options.pluginConfig,
    "POWERSHELL7_DEFAULT_TIMEOUT_SECONDS",
    30,
    (v) => clampInt(v, 30, 1, 300),
  );
  const maxTimeoutSeconds = readField<number>(
    "maxTimeoutSeconds",
    options.pluginConfig,
    "POWERSHELL7_MAX_TIMEOUT_SECONDS",
    300,
    (v) => clampInt(v, 300, 5, 600),
  );
  const inlineOutputMaxBytes = readField<number>(
    "inlineOutputMaxBytes",
    options.pluginConfig,
    "POWERSHELL7_INLINE_OUTPUT_MAX_BYTES",
    12288,
    (v) => clampInt(v, 12288, 2048, 262144),
  );
  const maxSessions = readField<number>(
    "maxSessions",
    options.pluginConfig,
    "POWERSHELL7_MAX_SESSIONS",
    3,
    (v) => clampInt(v, 3, 1, 6),
  );
  const sessionIdleTtlSeconds = readField<number>(
    "sessionIdleTtlSeconds",
    options.pluginConfig,
    "POWERSHELL7_SESSION_IDLE_TTL_SECONDS",
    180,
    (v) => clampInt(v, 180, 60, 3600),
  );
  const stripAnsiOutput = readField<boolean>(
    "stripAnsiOutput",
    options.pluginConfig,
    "POWERSHELL7_STRIP_ANSI_OUTPUT",
    true,
    (v) => (typeof v === "boolean" ? v : typeof v === "string" ? parseBoolEnv(v) : undefined),
  );
  const injectShellGuidance = readField<boolean>(
    "injectShellGuidance",
    options.pluginConfig,
    "POWERSHELL7_INJECT_SHELL_GUIDANCE",
    true,
    (v) => (typeof v === "boolean" ? v : typeof v === "string" ? parseBoolEnv(v) : undefined),
  );
  const auditLogPath = readField<string>(
    "auditLogPath",
    options.pluginConfig,
    "POWERSHELL7_AUDIT_LOG",
    ".powershell7-audit.jsonl",
    (v) => (typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined),
  );
  const outputStoreDirectory = readField<string>(
    "outputStoreDirectory",
    options.pluginConfig,
    "POWERSHELL7_OUTPUT_STORE_DIR",
    ".powershell7-outputs",
    (v) => (typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined),
  );

  const effectiveDefaultTimeout = Math.min(defaultTimeoutSeconds, maxTimeoutSeconds);
  const workspaceRoots: string[] = [];
  if (options.workingDirectory && options.workingDirectory.trim().length > 0) {
    workspaceRoots.push(options.workingDirectory.trim());
  }
  for (const r of configuredRoots) {
    if (!workspaceRoots.some((existing) => existing.toLowerCase() === r.toLowerCase())) {
      workspaceRoots.push(r);
    }
  }

  return {
    executionMode,
    confirmUnsafeTurboMode,
    disableCatastrophicTripwires: executionMode === "turbo" && confirmUnsafeTurboMode ? disableCatastrophicTripwires : false,
    workspaceRoots,
    allowedSupervisedTools,
    allowNetworkInSupervised,
    powershellPathMode,
    manualPowerShellPath,
    defaultTimeoutSeconds: effectiveDefaultTimeout,
    maxTimeoutSeconds,
    inlineOutputMaxBytes,
    spillRetentionMaxRuns: 50,
    spillRetentionMaxBytes: 20 * 1024 * 1024,
    maxSessions,
    sessionIdleTtlSeconds,
    stripAnsiOutput,
    injectShellGuidance,
    auditLogPath,
    auditLogMaxBytes: 5 * 1024 * 1024,
    outputStoreDirectory,
    configSources: sources,
  };
}
