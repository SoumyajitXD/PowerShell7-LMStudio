export type ExecutionMode =
  | "disabled"
  | "read-only"
  | "default"
  | "supervised"
  | "turbo";

export type PowerShellPathMode = "auto" | "manual";

export type ExecutionStatus =
  | "success"
  | "error"
  | "policy_blocked"
  | "syntax_error"
  | "approval_required"
  | "running"
  | "timed_out"
  | "cancelled";

export type PolicyDecision = "allow" | "block" | "approval_required";

export interface PolicyInfo {
  mode: ExecutionMode;
  decision: PolicyDecision;
  reason?: string;
  hints?: string[];
  capabilities?: string[];
  riskLevel?: "low" | "medium" | "high" | "critical";
}

export interface OutputRef {
  runId: string;
  stdoutPath?: string;
  stderrPath?: string;
  stdoutBytes: number;
  stderrBytes: number;
  stdoutLines: number;
  stderrLines: number;
}

export interface ShellExecResult {
  ok: boolean;
  status: ExecutionStatus;
  runId: string;
  sessionId: string;
  jobId?: string;
  cwd: string;
  exitCode: number | null;
  nativeExitCode?: number | null;
  durationMs: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  outputRef?: OutputRef;
  timedOut?: boolean;
  cancelled?: boolean;
  sessionRecycled?: boolean;
  policy: PolicyInfo;
  summary: string;
}

export interface SessionRunOutcome {
  stdout: string;
  stderr: string;
  cwd: string;
  exitCode: number | null;
  nativeExitCode: number | null;
  cmdOk: boolean;
  hadTerminatingError: boolean;
  terminatingErrorMessage?: string;
  durationMs: number;
  timedOut: boolean;
  cancelled: boolean;
  sessionRecycled: boolean;
  desynced?: boolean;
}

export interface SessionSummary {
  sessionId: string;
  pid: number | null;
  cwd: string;
  busy: boolean;
  constrainedLanguage: boolean;
  createdAt: number;
  lastUsedAt: number;
  commandCount: number;
}

export type JobStatus = "running" | "completed" | "failed" | "killed" | "timed_out";

export interface JobSummary {
  jobId: string;
  sessionId: string;
  commandPreview: string;
  cwd: string;
  pid: number | null;
  status: JobStatus;
  startedAt: number;
  endedAt?: number;
  exitCode: number | null;
  nativeExitCode: number | null;
  stdoutBytes: number;
  stderrBytes: number;
}

export interface AstSyntaxError {
  message: string;
  line: number;
  column: number;
  text: string;
}

export interface AstCommandArgInfo {
  text: string;
  isLiteral: boolean;
  isExpandable: boolean;
  hasSubExpression: boolean;
  isDynamic: boolean;
  paramName?: string;
}

export interface AstCommandInfo {
  rawName: string;
  normalizedName: string;
  moduleQualifier?: string;
  isPathQualified?: boolean;
  isDynamic: boolean;
  args: string[];
  argDetails?: AstCommandArgInfo[];
  hasDynamicArgs: boolean;
  hasPipelineInput: boolean;
  hasSplatting?: boolean;
  splattedVars?: string[];
  pipelineInputExprs?: string[];
}

export interface AstParseResult {
  ok: boolean;
  syntaxErrors: AstSyntaxError[];
  commands: AstCommandInfo[];
  redirections: Array<{ stream: string; target: string; isDynamic: boolean; append: boolean }>;
  envReads: string[];
  envWrites: Array<{ name: string; isDynamic: boolean }>;
  dotnetCalls: Array<{ typeName: string; memberName: string; isStatic: boolean }>;
  variableAssignments: Array<{ name: string; values: string[] | "dynamic" }>;
  functionDefinitions?: string[];
  hasScriptBlocks: boolean;
  hasSubExpressions: boolean;
  hasCallOperator: boolean;
  hasDotSource: boolean;
  hasBacktickObfuscation: boolean;
  hasEncodedCommand: boolean;
  hasInvokeExpression: boolean;
  hasUnresolvedDynamic: boolean;
  hasSplatting?: boolean;
  hints: string[];
  parseDurationMs: number;
}

export interface JudgeVerdict {
  allowed: boolean;
  decision: PolicyDecision;
  status: "allow" | "syntax_error" | "policy_blocked" | "approval_required";
  riskLevel: "low" | "medium" | "high" | "critical";
  reason: string;
  capabilities: string[];
  hints: string[];
  commands: string[];
  mode: ExecutionMode;
  approvalRequiredCommand?: string;
}

export interface RuntimeConfig {
  executionMode: ExecutionMode;
  confirmUnsafeTurboMode: boolean;
  disableCatastrophicTripwires: boolean;
  workspaceRoots: string[];
  allowedSupervisedTools: string[];
  allowNetworkInSupervised: boolean;
  powershellPathMode: PowerShellPathMode;
  manualPowerShellPath: string;
  defaultTimeoutSeconds: number;
  maxTimeoutSeconds: number;
  inlineOutputMaxBytes: number;
  spillRetentionMaxRuns: number;
  spillRetentionMaxBytes: number;
  maxSessions: number;
  sessionIdleTtlSeconds: number;
  stripAnsiOutput: boolean;
  injectShellGuidance: boolean;
  auditLogPath: string;
  auditLogMaxBytes: number;
  outputStoreDirectory: string;
  configSources: Record<string, "lm-studio-ui" | "env-fallback" | "default">;
}
