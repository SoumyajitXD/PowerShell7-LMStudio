import type { AstCommandArgInfo, AstParseResult, ExecutionMode, JudgeVerdict } from "../types";
import { resolveEffectiveExecutionMode } from "../config";
import {
  ALWAYS_HIGH_RISK_CMDLETS,
  CATASTROPHIC_PATTERNS,
  DANGEROUS_ENV_VARS,
  DANGEROUS_GIT_SUBCOMMANDS,
  NAVIGATION_CMDLETS,
  NETWORK_CMDLETS,
  READ_ONLY_CMDLETS,
  READ_ONLY_GIT_SUBCOMMANDS,
  SHELL_ESCAPE_EXECUTABLES,
  UTILITY_WAIT_CMDLETS,
  WORKSPACE_WRITE_CMDLETS,
  WORKSPACE_WRITE_GIT_SUBCOMMANDS,
} from "./policyData";
import {
  getSensitivePsDrivePrefix,
  hasUnexpandedPsExpression,
  isPathInsideRoots,
  looksLikePathArg,
  resolveStaticPathCandidates,
  unquoteArg,
} from "./workspaceGuard";

export interface JudgeContext {
  command: string;
  cwd: string;
  workspaceRoots: string[];
  requestedMode: ExecutionMode;
  confirmUnsafeTurboMode: boolean;
  disableCatastrophicTripwires: boolean;
  allowedSupervisedTools?: string[];
  allowNetworkInSupervised?: boolean;
  env?: NodeJS.ProcessEnv;
}

const PLUGIN_TOOL_NAMES = new Set([
  "diagnose_powershell7",
  "get_powershell7_config",
  "shell_exec",
  "shell_session",
  "shell_read_output",
  "shell_inspect_command",
]);

const PATH_PARAM_NAMES = new Set([
  "-path",
  "-literalpath",
  "-filepath",
  "-destination",
  "-outfile",
  "-target",
  "-destinationpath",
  "-pspath",
  "-lp",
]);

const NON_PATH_PARAM_NAMES = new Set([
  "-value",
  "-content",
  "-inputobject",
  "-encoding",
  "-itemtype",
  "-type",
  "-seconds",
  "-milliseconds",
  "-message",
  "-object",
  "-foregroundcolor",
  "-backgroundcolor",
  "-delimiter",
  "-separator",
  "-newline",
]);

const READ_ONLY_DEV_INFO_FLAGS = new Set([
  "--version",
  "-v",
  "-V",
  "--help",
  "-h",
  "version",
  "--info",
  "info",
  "list",
  "ls",
  "show",
]);

function checkCatastrophic(command: string): string | undefined {
  for (const rule of CATASTROPHIC_PATTERNS) {
    if (rule.pattern.test(command)) {
      return rule.reason;
    }
  }
  return undefined;
}

function resolveVarMap(ast: AstParseResult): Map<string, string[] | "dynamic"> {
  const map = new Map<string, string[] | "dynamic">();
  for (const assign of ast.variableAssignments) {
    const key = assign.name.toLowerCase();
    const existing = map.get(key);
    if (assign.values === "dynamic" || existing === "dynamic") {
      map.set(key, "dynamic");
      continue;
    }
    if (!existing) {
      map.set(key, [...assign.values]);
    } else {
      const merged = [...new Set([...existing, ...assign.values])];
      map.set(key, merged.length <= 256 ? merged : "dynamic");
    }
  }
  return map;
}

function classifyGit(args: string[]): "read-only" | "workspace-write" | "dangerous" {
  // Block git config-override flags that allow arbitrary command execution.
  for (const arg of args) {
    if (/^(-c)?core\.(fsmonitor|sshcommand|editor|pager|hookspath)=/i.test(arg) || /^(-c)?alias\./i.test(arg)) {
      return "dangerous";
    }
  }
  // Find first non-flag subcommand token (skip `-c key=val`, `-C dir`).
  let sub: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-c" || a === "-C" || a === "--git-dir" || a === "--work-tree") {
      if (a === "-c" && args[i + 1] && /core\.(fsmonitor|sshcommand|editor|pager|hookspath)|alias\./i.test(args[i + 1])) {
        return "dangerous";
      }
      i++;
      continue;
    }
    if (a.startsWith("-")) {
      if (a === "--version") return "read-only";
      continue;
    }
    sub = a.toLowerCase();
    break;
  }

  if (!sub) return "read-only";
  if (DANGEROUS_GIT_SUBCOMMANDS.has(sub)) return "dangerous";
  if (sub === "push" && args.some((a) => a === "--force" || a === "-f" || a === "--force-with-lease")) {
    return "dangerous";
  }
  if (sub === "reset" && args.some((a) => a === "--hard" || a === "--merge")) {
    return "dangerous";
  }
  if (sub === "clean" && args.some((a) => /f/.test(a) && a.startsWith("-"))) {
    return "dangerous";
  }
  if (sub === "config") {
    if (args.some((a) => a === "--global" || a === "--system")) return "dangerous";
    if (args.some((a) => a === "--list" || a === "-l" || a === "--get")) return "read-only";
    return "workspace-write";
  }
  if (sub === "branch") {
    if (args.some((a) => a === "-D" || a === "-d" || a === "--delete")) return "dangerous";
    if (args.length === 1 || args.some((a) => a === "--list" || a === "-l" || a === "-a" || a === "-r")) {
      return "read-only";
    }
    return "workspace-write";
  }
  if (sub === "fetch" || sub === "pull" || sub === "clone") {
    return "dangerous"; // network operation -> supervised/opt-in
  }
  if (READ_ONLY_GIT_SUBCOMMANDS.has(sub)) return "read-only";
  if (WORKSPACE_WRITE_GIT_SUBCOMMANDS.has(sub)) return "workspace-write";
  return "dangerous";
}

function classifyWsl(args: string[]): "read-only" | "escape" {
  const joined = args.join(" ").toLowerCase();
  if (
    args.length === 0 ||
    /^--(status|version|list)\b/.test(joined) ||
    /^-l(\s+-[vq]+)*$/.test(joined) ||
    joined === "-v"
  ) {
    return "read-only";
  }
  return "escape";
}

function classifyInterpreterOrTool(
  nameLower: string,
  args: string[],
  allowNetworkInSupervised: boolean,
): "read-only" | "workspace-safe" | "network" | "dangerous" {
  if (args.length === 1 && READ_ONLY_DEV_INFO_FLAGS.has(args[0])) {
    return "read-only";
  }

  if (nameLower === "python" || nameLower === "python3" || nameLower === "py") {
    if (args.some((a) => a === "--version" || a === "-V")) return "read-only";
    if (args.some((a) => a === "-m" || a.endsWith(".py") || a === "-c")) {
      return "workspace-safe";
    }
    if (args.includes("pip") || (args[0] === "-m" && args[1] === "pip")) {
      if (args.some((a) => a === "install" || a === "download")) {
        return allowNetworkInSupervised ? "workspace-safe" : "network";
      }
      return "read-only";
    }
    return "workspace-safe";
  }

  if (nameLower === "node") {
    if (args.some((a) => a === "--version" || a === "-v")) return "read-only";
    return "workspace-safe";
  }

  if (nameLower === "npm" || nameLower === "pnpm" || nameLower === "yarn") {
    if (args.some((a) => a === "-g" || a === "--global")) return "dangerous";
    const first = (args[0] ?? "").toLowerCase();
    if (["test", "run", "build", "lint", "typecheck", "exec", "check"].includes(first)) {
      return "workspace-safe";
    }
    if (["install", "add", "ci", "update", "audit"].includes(first)) {
      return allowNetworkInSupervised ? "workspace-safe" : "network";
    }
    if (["ls", "list", "info", "view", "version", "--version"].includes(first)) return "read-only";
    return "workspace-safe";
  }

  if (nameLower === "npx") {
    if (args.some((a) => a === "--version" || a === "-v")) return "read-only";
    return "workspace-safe";
  }

  if (nameLower === "dotnet") {
    const first = (args[0] ?? "").toLowerCase();
    if (["--info", "--version", "--list-sdks", "--list-runtimes", "list"].includes(first)) return "read-only";
    if (["build", "test", "run", "clean", "format"].includes(first)) return "workspace-safe";
    if (first === "restore") return allowNetworkInSupervised ? "workspace-safe" : "network";
    return "dangerous";
  }

  if (nameLower === "gradle" || nameLower === "gradlew") {
    return "workspace-safe";
  }

  if (nameLower === "pytest" || nameLower === "rg" || nameLower === "fd" || nameLower === "findstr" || nameLower === "where") {
    return "read-only";
  }

  return "dangerous";
}

export function evaluateShellJudge(ast: AstParseResult, ctx: JudgeContext): JudgeVerdict {
  const { effectiveMode, turboDowngraded } = resolveEffectiveExecutionMode(
    ctx.requestedMode,
    ctx.confirmUnsafeTurboMode,
  );
  const modeNote = turboDowngraded
    ? " (Turbo requested but confirmUnsafeTurboMode=false; downgraded to default mode.)"
    : "";

  const capabilities: string[] = [];
  const commandNames = ast.commands.map((c) => c.normalizedName);
  const hints = [...ast.hints];

  // Mode: disabled
  if (effectiveMode === "disabled") {
    return {
      allowed: false,
      decision: "block",
      status: "policy_blocked",
      riskLevel: "low",
      reason: "Execution mode is 'disabled'. Only config and diagnostics tools are available.",
      capabilities,
      hints,
      commands: commandNames,
      mode: effectiveMode,
    };
  }

  // Stage 1: Real AST syntax error rejection (before execution, all modes)
  if (!ast.ok && ast.syntaxErrors.length > 0) {
    const first = ast.syntaxErrors[0];
    return {
      allowed: false,
      decision: "block",
      status: "syntax_error",
      riskLevel: "low",
      reason: `PowerShell syntax error at line ${first.line}, col ${first.column}: ${first.message}`,
      capabilities: ["syntax_error"],
      hints,
      commands: commandNames,
      mode: effectiveMode,
    };
  }

  // Turbo mode (explicit human double-opt-in verified)
  if (effectiveMode === "turbo") {
    if (!ctx.disableCatastrophicTripwires) {
      const catReason = checkCatastrophic(ctx.command);
      if (catReason) {
        return {
          allowed: false,
          decision: "block",
          status: "policy_blocked",
          riskLevel: "critical",
          reason: `Catastrophic safety tripwire triggered: ${catReason}. (Keep disableCatastrophicTripwires=false unless you explicitly accept bricking risk.)`,
          capabilities: ["catastrophic_tripwire"],
          hints,
          commands: commandNames,
          mode: effectiveMode,
        };
      }
    }
    return {
      allowed: true,
      decision: "allow",
      status: "allow",
      riskLevel: "low",
      reason: "Allowed under human-confirmed turbo mode.",
      capabilities: ["turbo_unrestricted"],
      hints,
      commands: commandNames,
      mode: effectiveMode,
    };
  }

  // Helper to block or require approval cleanly
  const deny = (
    reason: string,
    riskLevel: "medium" | "high" | "critical",
    cap?: string,
  ): JudgeVerdict => {
    if (cap && !capabilities.includes(cap)) capabilities.push(cap);
    if (effectiveMode === "supervised" && riskLevel !== "critical") {
      return {
        allowed: false,
        decision: "approval_required",
        status: "approval_required",
        riskLevel,
        reason: `${reason}${modeNote} In supervised mode, interactive mid-tool-call approval is not supported by @lmstudio/sdk 1.5.0; run manually or switch mode in LM Studio UI.`,
        capabilities,
        hints,
        commands: commandNames,
        mode: effectiveMode,
        approvalRequiredCommand: ctx.command,
      };
    }
    return {
      allowed: false,
      decision: "block",
      status: "policy_blocked",
      riskLevel,
      reason: `${reason}${modeNote}`,
      capabilities,
      hints,
      commands: commandNames,
      mode: effectiveMode,
    };
  };

  // Stage 2: Extract global AST risks & obfuscation checks
  if (ast.hasEncodedCommand) {
    return deny("Encoded command flags (-EncodedCommand/-ec/-e) are blocked in safe modes.", "high", "encoded_command");
  }
  if (ast.hasInvokeExpression) {
    return deny("Invoke-Expression (iex) is blocked in safe modes.", "high", "invoke_expression");
  }
  if (ast.hasBacktickObfuscation) {
    return deny("Backtick-obfuscated command names are blocked in safe modes.", "high", "backtick_obfuscation");
  }
  if (ast.hasUnresolvedDynamic) {
    return deny("Dynamic/computed command invocation is blocked (fail-closed) in safe modes.", "high", "dynamic_command");
  }
  if (ast.hasDotSource) {
    capabilities.push("dot_source");
    if (effectiveMode === "read-only" || effectiveMode === "default") {
      return deny("Dot-sourcing scripts ('. script.ps1') is blocked in read-only/default mode.", "high", "dot_source");
    }
  }
  if (ast.envWrites.length > 0) {
    capabilities.push("env_mutation");
    if (effectiveMode === "read-only") {
      return deny("Environment variable mutation is blocked in read-only mode.", "medium", "env_mutation");
    }
    for (const ew of ast.envWrites) {
      if (DANGEROUS_ENV_VARS.has(ew.name.toUpperCase())) {
        return deny(`Mutating sensitive environment variable '$env:${ew.name}' is blocked.`, "high", "sensitive_env_mutation");
      }
    }
    if (effectiveMode === "default") {
      return deny("Environment variable mutation is blocked in default mode.", "medium", "env_mutation");
    }
  }

  // .NET static/instance call checks
  for (const call of ast.dotnetCalls) {
    const tLower = call.typeName.toLowerCase();
    const mLower = call.memberName.toLowerCase();
    if (tLower.includes("scriptblock") && mLower === "create") {
      const cap = `dotnet:${call.typeName}::${call.memberName}`;
      return deny(`[scriptblock]::Create(...) dynamic execution is blocked in ${effectiveMode} mode.`, "high", cap);
    }
    const isDangerousType =
      tLower.includes("system.io.file") ||
      tLower.includes("system.io.directory") ||
      tLower.includes("system.diagnostics.process") ||
      tLower.includes("system.net.webclient") ||
      tLower.includes("system.net.http") ||
      tLower.includes("microsoft.win32.registry") ||
      tLower.includes("system.reflection") ||
      tLower.includes("system.environment");
    if (isDangerousType) {
      const cap = `dotnet:${call.typeName}::${call.memberName}`;
      capabilities.push(cap);
      if (mLower === "setenvironmentvariable" || mLower === "delete" || mLower === "start" || mLower === "load" || mLower === "downloadstring" || mLower === "downloadfile" || mLower === "writealltext" || mLower === "writeallbytes" || mLower === "setvalue") {
        return deny(`.NET call [${call.typeName}]::${call.memberName} is blocked in ${effectiveMode} mode.`, "high", cap);
      }
      if (effectiveMode === "read-only") {
        return deny(`.NET call [${call.typeName}]::${call.memberName} is blocked in read-only mode.`, "high", cap);
      }
    }
  }

  // Redirections
  const varMap = resolveVarMap(ast);
  const env = ctx.env ?? process.env;
  for (const redir of ast.redirections) {
    capabilities.push("redirection");
    if (effectiveMode === "read-only") {
      return deny("Output redirection (>, >>, *>) is blocked in read-only mode.", "medium", "redirection");
    }
    if (redir.target) {
      const resolved = resolveStaticPathCandidates(redir.target, {
        varMap,
        env,
        isSingleQuotedLiteral: !redir.isDynamic,
      });
      if (!resolved.resolved) {
        return deny(
          `Redirection target '${redir.target}' cannot be statically verified: ${resolved.reason}`,
          "high",
          "dynamic_redirection",
        );
      }
      for (const candidate of resolved.candidates) {
        const check = isPathInsideRoots(candidate, ctx.cwd, ctx.workspaceRoots);
        if (!check.inside) {
          return deny(
            `Redirection target '${candidate}' (from '${redir.target}') escapes allowed workspace roots.`,
            "high",
            "out_of_workspace_write",
          );
        }
      }
    } else if (redir.isDynamic) {
      return deny("Redirection to a dynamic/variable target is blocked in safe modes.", "high", "dynamic_redirection");
    }
  }

  // Stage 3: Per-command AST classification & workspace boundary checks
  const extraTools = new Set((ctx.allowedSupervisedTools ?? []).map((t) => t.toLowerCase()));
  const allowNet = Boolean(ctx.allowNetworkInSupervised);
  let simulatedCwd = ctx.cwd;

  const toArgDetails = (cmd: AstParseResult["commands"][number]): AstCommandArgInfo[] => {
    if (cmd.argDetails && cmd.argDetails.length === cmd.args.length) {
      return cmd.argDetails;
    }
    let pendingParam: string | undefined;
    return cmd.args.map((text) => {
      if (text.startsWith("-")) {
        pendingParam = text.toLowerCase();
        return { text, isLiteral: true, isExpandable: false, hasSubExpression: false, isDynamic: false };
      }
      const hasVar = hasUnexpandedPsExpression(unquoteArg(text)) || text.includes("$(") || (text.startsWith("(") && text.endsWith(")"));
      const detail: AstCommandArgInfo = {
        text,
        isLiteral: !hasVar,
        isExpandable: hasVar && text.startsWith('"'),
        hasSubExpression: text.includes("$("),
        isDynamic: hasVar,
        paramName: pendingParam,
      };
      pendingParam = undefined;
      return detail;
    });
  };

  if (ast.functionDefinitions && ast.functionDefinitions.length > 0) {
    capabilities.push("function_definition");
    if (effectiveMode === "read-only") {
      return deny(
        `Defining functions (${ast.functionDefinitions.join(", ")}) is blocked in read-only mode.`,
        "medium",
        "function_definition",
      );
    }
  }

  for (const cmd of ast.commands) {
    const norm = cmd.normalizedName;
    const normLower = norm.toLowerCase();

    if (cmd.moduleQualifier) {
      capabilities.push("module_qualified_command");
    }

    // Hard-blocked catastrophic check in all modes
    const catReason = checkCatastrophic(ctx.command);
    if (catReason) {
      return deny(`Catastrophic command blocked: ${catReason}.`, "critical", "catastrophic");
    }

    // Path-qualified executables (e.g. .\evil.ps1, C:\Windows\System32\cmd.exe, .\gradlew.bat)
    if (cmd.isPathQualified) {
      const baseName = norm.split(/[\\/]/).pop() ?? norm;
      const baseNoExt = baseName.replace(/\.(exe|bat|cmd|ps1)$/i, "").toLowerCase();
      if (SHELL_ESCAPE_EXECUTABLES.has(baseNoExt)) {
        return deny(`Path-qualified shell/escape executable '${cmd.rawName}' is blocked in ${effectiveMode} mode.`, "high", "shell_escape");
      }
      if (baseNoExt === "gradlew") {
        const pathCheck = isPathInsideRoots(cmd.rawName, simulatedCwd, ctx.workspaceRoots);
        if (!pathCheck.inside) {
          return deny(`Path-qualified wrapper '${cmd.rawName}' escapes allowed workspace roots.`, "high", "out_of_workspace_exec");
        }
        if (effectiveMode === "read-only") {
          return deny(`Executing '${cmd.rawName}' is blocked in read-only mode.`, "medium", "dev_exec:gradlew");
        }
        capabilities.push("dev_exec:gradlew");
        continue;
      }
      return deny(`Path-qualified executable '${cmd.rawName}' is blocked (fail-closed) in ${effectiveMode} mode.`, "high", "path_qualified_exec");
    }

    // Block ForEach-Object -Parallel (runs scriptblocks in separate runspaces)
    if (normLower === "foreach-object" && cmd.args.some((a) => /^-parallel$/i.test(a))) {
      return deny("ForEach-Object -Parallel is blocked in safe modes.", "high", "parallel_execution");
    }

    // Navigation cmdlets: track simulated cwd across statements; NOT workspace_write!
    if (NAVIGATION_CMDLETS.has(normLower)) {
      if (cmd.hasSplatting) {
        return deny(
          `Navigation cmdlet '${norm}' cannot use splatting (${(cmd.splattedVars ?? ["@var"]).join(", ")}) in ${effectiveMode} mode (fail-closed).`,
          "high",
          "splatting_bypass",
        );
      }
      if (normLower === "pop-location") {
        // Conservative: allow pop-location when not read-only only if staying inside roots isn't provably violated.
        // We cannot statically know stack depth, so leave simulatedCwd unchanged.
        continue;
      }
      const details = toArgDetails(cmd);
      const pathArgs = details.filter((d) => {
        if (d.text.startsWith("-")) return false;
        if (d.paramName && !PATH_PARAM_NAMES.has(d.paramName)) return false;
        return true;
      });
      for (const arg of pathArgs) {
        const psDrive = getSensitivePsDrivePrefix(arg.text);
        if (psDrive) {
          return deny(
            `Navigating to sensitive PSDrive '${psDrive}:' is blocked in ${effectiveMode} mode.`,
            "high",
            "psdrive_escape",
          );
        }
        const resolved = resolveStaticPathCandidates(arg.text, {
          varMap,
          env,
          isSingleQuotedLiteral: arg.isLiteral && !hasUnexpandedPsExpression(arg.text),
        });
        if (!resolved.resolved) {
          return deny(
            `Navigation cmdlet '${norm}' targets unresolved dynamic path '${arg.text}' (fail-closed): ${resolved.reason}`,
            "high",
            "dynamic_target",
          );
        }
        for (const candidate of resolved.candidates) {
          const psDriveResolved = getSensitivePsDrivePrefix(candidate);
          if (psDriveResolved) {
            return deny(
              `Navigating to sensitive PSDrive '${psDriveResolved}:' is blocked in ${effectiveMode} mode.`,
              "high",
              "psdrive_escape",
            );
          }
          const check = isPathInsideRoots(candidate, simulatedCwd, ctx.workspaceRoots);
          if (!check.inside) {
            return deny(
              `Navigation target '${arg.text}' escapes allowed workspace roots.`,
              "high",
              "out_of_workspace_navigation",
            );
          }
          // Advance simulated CWD for single-target sequential navigation
          if (resolved.candidates.length === 1) {
            simulatedCwd = check.canonicalPath;
          }
        }
      }
      continue;
    }

    // Check variable-backed targets for destructive/write cmdlets
    const isWriteCmdlet = WORKSPACE_WRITE_CMDLETS.has(normLower);
    if (isWriteCmdlet) {
      // Reject bash-style `rm -rf` so models self-correct immediately with PowerShell syntax.
      if (normLower === "remove-item" && cmd.rawName.toLowerCase() === "rm" && cmd.args.some((a) => /^-[a-z]*r[a-z]*f|^-[a-z]*f[a-z]*r/i.test(a))) {
        return {
          allowed: false,
          decision: "block",
          status: "syntax_error",
          riskLevel: "medium",
          reason: "Bash 'rm -rf' syntax is not valid in PowerShell 7.",
          capabilities: ["bashism"],
          hints: hints.length > 0 ? hints : ["Use `Remove-Item -Recurse -Force -LiteralPath <path>` in PowerShell 7."],
          commands: commandNames,
          mode: effectiveMode,
        };
      }
      capabilities.push("workspace_write");
      if (effectiveMode === "read-only") {
        return deny(`Write/mutating cmdlet '${norm}' is blocked in read-only mode.`, "medium", "workspace_write");
      }
      if (cmd.hasSplatting) {
        return deny(
          `Write/delete cmdlet '${norm}' cannot use splatting (${(cmd.splattedVars ?? ["@var"]).join(", ")}) in ${effectiveMode} mode (fail-closed).`,
          "high",
          "splatting_bypass",
        );
      }
      // Verify pipeline input expressions into destructive/write cmdlets
      if (cmd.hasPipelineInput && cmd.pipelineInputExprs && cmd.pipelineInputExprs.length > 0) {
        const isDestructivePipeTarget =
          normLower === "remove-item" ||
          normLower === "clear-content" ||
          normLower === "move-item" ||
          normLower === "rename-item" ||
          normLower === "copy-item" ||
          normLower === "set-content" ||
          normLower === "add-content" ||
          normLower === "out-file";
        if (isDestructivePipeTarget) {
          for (const expr of cmd.pipelineInputExprs) {
            if (expr.startsWith("-")) continue;
            const psDrive = getSensitivePsDrivePrefix(expr);
            if (psDrive) {
              return deny(
                `Piping sensitive PSDrive target '${expr}' into '${norm}' is blocked in ${effectiveMode} mode.`,
                "high",
                "psdrive_escape",
              );
            }
            if (looksLikePathArg(expr) || hasUnexpandedPsExpression(unquoteArg(expr))) {
              const resolved = resolveStaticPathCandidates(expr, {
                varMap,
                env,
                isSingleQuotedLiteral: expr.startsWith("'") && expr.endsWith("'"),
              });
              if (!resolved.resolved) {
                return deny(
                  `Piped target '${expr}' into '${norm}' cannot be statically verified (fail-closed): ${resolved.reason}`,
                  "high",
                  "dynamic_target",
                );
              }
              for (const candidate of resolved.candidates) {
                if (looksLikePathArg(candidate)) {
                  const check = isPathInsideRoots(candidate, simulatedCwd, ctx.workspaceRoots);
                  if (!check.inside) {
                    return deny(
                      `Piped target '${candidate}' (from ${expr}) into '${norm}' escapes allowed workspace roots.`,
                      "high",
                      "out_of_workspace_write",
                    );
                  }
                }
              }
            }
          }
        }
      }
      // Verify literal, expandable-string, $env:*, Join-Path, and variable-tracked path arguments
      const details = toArgDetails(cmd);
      for (const arg of details) {
        if (arg.text.startsWith("-")) continue;
        if (arg.paramName && NON_PATH_PARAM_NAMES.has(arg.paramName)) continue;

        const psDrive = getSensitivePsDrivePrefix(arg.text);
        if (psDrive) {
          return deny(
            `Mutating sensitive PSDrive '${psDrive}:' via '${norm}' is blocked in ${effectiveMode} mode.`,
            "high",
            "psdrive_escape",
          );
        }

        const isExplicitPathParam = Boolean(arg.paramName && PATH_PARAM_NAMES.has(arg.paramName));
        const looksDynamic = arg.isDynamic || arg.hasSubExpression || arg.isExpandable || hasUnexpandedPsExpression(unquoteArg(arg.text));
        const shouldCheck = isExplicitPathParam || looksLikePathArg(arg.text) || (looksDynamic && !arg.isLiteral);

        if (!shouldCheck) continue;

        const resolved = resolveStaticPathCandidates(arg.text, {
          varMap,
          env,
          isSingleQuotedLiteral: arg.isLiteral && !arg.isExpandable,
        });
        if (!resolved.resolved) {
          return deny(
            `Write/delete cmdlet '${norm}' targets unresolved dynamic path '${arg.text}' (fail-closed): ${resolved.reason}`,
            "high",
            "dynamic_target",
          );
        }
        for (const candidate of resolved.candidates) {
          const psDriveResolved = getSensitivePsDrivePrefix(candidate);
          if (psDriveResolved) {
            return deny(
              `Mutating sensitive PSDrive '${psDriveResolved}:' via '${norm}' is blocked in ${effectiveMode} mode.`,
              "high",
              "psdrive_escape",
            );
          }
          if (isExplicitPathParam || looksLikePathArg(candidate)) {
            const check = isPathInsideRoots(candidate, simulatedCwd, ctx.workspaceRoots);
            if (!check.inside) {
              return deny(
                `Write/delete target '${candidate}' (from ${arg.text}) escapes allowed workspace roots.`,
                "high",
                "out_of_workspace_write",
              );
            }
          }
        }
      }
      continue;
    }

    // Non-write wait utility cmdlets (e.g., Start-Sleep / sleep)
    if (UTILITY_WAIT_CMDLETS.has(normLower)) {
      capabilities.push("utility_wait");
      if (effectiveMode === "read-only") {
        return deny(`Wait utility '${norm}' is blocked in read-only mode.`, "medium", "utility_wait");
      }
      continue;
    }

    // Read-only cmdlets: verify path arguments inside workspace roots for strict read-only
    if (READ_ONLY_CMDLETS.has(normLower)) {
      if (effectiveMode === "read-only") {
        const details = toArgDetails(cmd);
        for (const arg of details) {
          if (arg.text.startsWith("-")) continue;
          if (arg.paramName && NON_PATH_PARAM_NAMES.has(arg.paramName)) continue;
          if (looksLikePathArg(arg.text)) {
            const resolved = resolveStaticPathCandidates(arg.text, {
              varMap,
              env,
              isSingleQuotedLiteral: arg.isLiteral && !arg.isExpandable,
            });
            if (!resolved.resolved) {
              return deny(`Read target '${arg.text}' cannot be statically verified in read-only mode.`, "medium", "out_of_workspace_read");
            }
            for (const candidate of resolved.candidates) {
              const check = isPathInsideRoots(candidate, simulatedCwd, ctx.workspaceRoots);
              if (!check.inside) {
                return deny(`Read target '${candidate}' is outside allowed workspace roots in read-only mode.`, "medium", "out_of_workspace_read");
              }
            }
          }
        }
      }
      continue;
    }

    // Tool-aware native subcommand classifiers
    if (normLower === "git") {
      const gitClass = classifyGit(cmd.args);
      if (gitClass === "read-only") {
        capabilities.push("git_read");
        continue;
      }
      if (gitClass === "workspace-write") {
        capabilities.push("git_write");
        if (effectiveMode === "read-only") {
          return deny("Mutating git command is blocked in read-only mode.", "medium", "git_write");
        }
        continue;
      }
      return deny("High-risk or network git command (push --force, reset --hard, clean -f, config override, fetch/pull).", "high", "git_dangerous");
    }

    if (normLower === "wsl") {
      const wslClass = classifyWsl(cmd.args);
      if (wslClass === "read-only") {
        capabilities.push("wsl_probe");
        continue;
      }
      return deny("Arbitrary WSL command execution ('wsl -e' / interactive distro) is blocked in safe modes.", "high", "wsl_escape");
    }

    if (SHELL_ESCAPE_EXECUTABLES.has(normLower)) {
      // Allow read-only `pwsh --version` or `pwsh -NoProfile -Command "'ok'"`? Only version flag in safe modes!
      if (normLower === "pwsh" && cmd.args.some((a) => a === "--version" || a === "-v")) {
        continue;
      }
      if (normLower === "powershell") {
        return deny("Windows PowerShell 5.x (powershell.exe) is strictly disallowed.", "high", "ps5_rejected");
      }
      return deny(`Shell/interpreter escape via '${norm}' is blocked in ${effectiveMode} mode.`, "high", "shell_escape");
    }

    if (["python", "python3", "py", "node", "npm", "npx", "pnpm", "yarn", "dotnet", "gradle", "gradlew", "pytest"].includes(normLower)) {
      const devClass = classifyInterpreterOrTool(normLower, cmd.args, allowNet && effectiveMode === "supervised");
      if (devClass === "read-only") {
        capabilities.push(`dev_info:${normLower}`);
        continue;
      }
      if (devClass === "workspace-safe") {
        capabilities.push(`dev_exec:${normLower}`);
        if (effectiveMode === "read-only") {
          return deny(`Executing '${norm}' is blocked in read-only mode.`, "medium", `dev_exec:${normLower}`);
        }
        continue;
      }
      if (devClass === "network") {
        return deny(`Network/package operation with '${norm}' requires Supervised mode with allowNetworkInSupervised=true or Turbo mode.`, "medium", "network");
      }
      return deny(`High-risk '${norm}' subcommand is blocked in ${effectiveMode} mode.`, "high", `dev_dangerous:${normLower}`);
    }

    // Extra user-approved tools in supervised mode
    if (effectiveMode === "supervised" && extraTools.has(normLower)) {
      capabilities.push(`supervised_tool:${normLower}`);
      continue;
    }

    // Network cmdlets: blocked in read-only/default, opt-in via allowNetworkInSupervised in supervised
    if (NETWORK_CMDLETS.has(normLower)) {
      if (effectiveMode === "supervised" && allowNet) {
        capabilities.push("network");
        continue;
      }
      return deny(`Network cmdlet '${norm}' is blocked in ${effectiveMode} mode.`, "high", `network:${normLower}`);
    }

    // Always high-risk cmdlets (remote exec, registry, services, firewall, scheduled tasks, elevation, aliases)
    if (ALWAYS_HIGH_RISK_CMDLETS.has(normLower)) {
      return deny(`High-risk command '${norm}' is blocked in ${effectiveMode} mode.`, "high", `high_risk:${normLower}`);
    }

    // Unknown command: FAIL-CLOSED in read-only, default, and supervised modes
    if (PLUGIN_TOOL_NAMES.has(normLower)) {
      hints.push(`'${norm}' is an LM Studio tool, not a PowerShell cmdlet. Call the '${norm}' tool directly.`);
    }
    return deny(`Unrecognized command '${norm}' is blocked (fail-closed) in ${effectiveMode} mode.`, "medium", "unknown_command");
  }

  return {
    allowed: true,
    decision: "allow",
    status: "allow",
    riskLevel: "low",
    reason: `Allowed under '${effectiveMode}' mode.${modeNote}`,
    capabilities: [...new Set(capabilities)],
    hints,
    commands: commandNames,
    mode: effectiveMode,
  };
}
