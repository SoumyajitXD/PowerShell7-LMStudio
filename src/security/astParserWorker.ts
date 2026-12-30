import { spawn, type ChildProcessWithoutNullStreams } from "child_process";
import { randomBytes } from "crypto";
import type { AstParseResult } from "../types";
import { buildSanitizedChildEnv, resolvePowerShellExecutable } from "../powershellPath";
import { killProcessTree, killProcessTreeSync } from "../runtime/processTreeKiller";
import { detectBashisms, normalizeCommandName, splitModuleQualifier } from "./policyData";

const PARSE_TIMEOUT_MS = 10000;
const MAX_VAR_ALTERNATIVES = 256;
const DEFAULT_AST_IDLE_TTL_MS = 90 * 1000; // 90 seconds (8 GB RAM safeguard)

const AST_WATCHDOG_LOOP = [
  "$__ps7_ppid = 0",
  "if ($env:PS7_PARENT_PID -match '^\\d+$') { $__ps7_ppid = [int]$env:PS7_PARENT_PID }",
  "function Test-Ps7ParentAlive {",
  "  if ($__ps7_ppid -le 0) { return $true }",
  "  try {",
  "    $p = [System.Diagnostics.Process]::GetProcessById($__ps7_ppid)",
  "    return (-not $p.HasExited)",
  "  } catch { return $false }",
  "}",
  "$__ps7_task = [Console]::In.ReadLineAsync()",
  "while ($true) {",
  "  if ($__ps7_task.Wait(1500)) {",
  "    $__ps7_line = $__ps7_task.Result",
  "    if ($null -eq $__ps7_line) { exit 0 }",
  "    if ($__ps7_line.Length -gt 0) {",
  "      try { Invoke-Expression $__ps7_line } catch {}",
  "    }",
  "    $__ps7_task = [Console]::In.ReadLineAsync()",
  "  } else {",
  "    if (-not (Test-Ps7ParentAlive)) { exit 0 }",
  "  }",
  "}",
].join("; ");

const PS_AST_PARSER_SCRIPT = `
$ErrorActionPreference = 'Stop'
$__utf8 = [System.Text.UTF8Encoding]::new($false)
try { [Console]::InputEncoding = $__utf8 } catch {}
try { [Console]::OutputEncoding = $__utf8 } catch {}
$OutputEncoding = $__utf8

function Analyze-PsCommand([string]$src) {
  $tokens = $null
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$tokens, [ref]$errors)

  $syntaxErrors = @()
  if ($errors) {
    foreach ($e in $errors) {
      $syntaxErrors += [ordered]@{
        message = [string]$e.Message
        line = [int]$e.Extent.StartLineNumber
        column = [int]$e.Extent.StartColumnNumber
        text = [string]$e.Extent.Text
      }
    }
  }

  $commands = @()
  $redirections = @()
  $envReads = @()
  $envWrites = @()
  $dotnetCalls = @()
  $varAssigns = @()
  $hasScriptBlocks = $false
  $hasSubExpr = $false
  $hasCallOp = $false
  $hasDotSource = $false
  $hasBacktick = $false
  $hasEncoded = $false
  $hasIex = $false
  $hasDynamic = $false
  $hasAnySplatting = $false
  $functionDefs = @()

  # Capture function definitions (their bodies are already walked by FindAll below)
  $fnNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
  foreach ($fn in $fnNodes) {
    $functionDefs += [string]$fn.Name
  }

  # Detect backtick obfuscation inside command names (e.g. r\`m, i\`e\`x)
  $cmdNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
  foreach ($c in $cmdNodes) {
    $invOp = [string]$c.InvocationOperator
    if ($invOp -eq 'Ampersand') { $hasCallOp = $true }
    if ($invOp -eq 'Dot') { $hasDotSource = $true }

    $elems = $c.CommandElements
    if ($elems.Count -eq 0) { continue }
    $first = $elems[0]
    $rawName = [string]$first.Extent.Text
    $isDyn = -not ($first -is [System.Management.Automation.Language.StringConstantExpressionAst])
    if ($rawName.Contains('\`') -and $rawName -notmatch '\`[nrt0]') { $hasBacktick = $true }
    if ($isDyn) { $hasDynamic = $true }

    $resolvedName = if ($first -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
      [string]$first.Value
    } else {
      $rawName
    }

    if ($resolvedName -match '(^|\\\\)(iex|Invoke-Expression)$') { $hasIex = $true }

    $argsList = @()
    $argDetails = @()
    $hasDynArgs = $false
    $hasSplatting = $false
    $splattedVars = @()
    $pendingParam = $null
    for ($i = 1; $i -lt $elems.Count; $i++) {
      $el = $elems[$i]
      if ($el -is [System.Management.Automation.Language.VariableExpressionAst] -and $el.Splatted) {
        $hasSplatting = $true
        $hasAnySplatting = $true
        $splattedVars += [string]$el.Extent.Text
      }
      if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
        $pName = '-' + [string]$el.ParameterName
        $argsList += $pName
        $argDetails += [ordered]@{
          text = $pName
          isLiteral = $true
          isExpandable = $false
          hasSubExpression = $false
          isDynamic = $false
        }
        if ($pName -match '^-(enc|encodedcommand|ec|e)$') { $hasEncoded = $true }
        if ($null -ne $el.Argument) {
          $argNode = $el.Argument
          $isLit = ($argNode -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or ($argNode -is [System.Management.Automation.Language.ConstantExpressionAst])
          $isExp = $argNode -is [System.Management.Automation.Language.ExpandableStringExpressionAst]
          $hasSub = $isExp -and ($argNode.NestedExpressions.Count -gt 0)
          $argText = if ($argNode -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            [string]$argNode.Value
          } else {
            [string]$argNode.Extent.Text
          }
          $argsList += $argText
          $argDetails += [ordered]@{
            text = $argText
            isLiteral = [bool]$isLit
            isExpandable = [bool]$isExp
            hasSubExpression = [bool]$hasSub
            isDynamic = (-not $isLit)
            paramName = $pName.ToLower()
          }
          if (-not $isLit) { $hasDynArgs = $true }
          $pendingParam = $null
        } else {
          $pendingParam = $pName.ToLower()
        }
      } elseif ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        $txt = [string]$el.Value
        $argsList += $txt
        $detail = [ordered]@{
          text = $txt
          isLiteral = $true
          isExpandable = $false
          hasSubExpression = $false
          isDynamic = $false
        }
        if ($pendingParam) { $detail.paramName = $pendingParam }
        $argDetails += $detail
        $pendingParam = $null
      } elseif ($el -is [System.Management.Automation.Language.ConstantExpressionAst]) {
        $txt = [string]$el.Value
        $argsList += $txt
        $detail = [ordered]@{
          text = $txt
          isLiteral = $true
          isExpandable = $false
          hasSubExpression = $false
          isDynamic = $false
        }
        if ($pendingParam) { $detail.paramName = $pendingParam }
        $argDetails += $detail
        $pendingParam = $null
      } else {
        $isExp = $el -is [System.Management.Automation.Language.ExpandableStringExpressionAst]
        $hasSub = $isExp -and ($el.NestedExpressions.Count -gt 0)
        $txt = [string]$el.Extent.Text
        $argsList += $txt
        $detail = [ordered]@{
          text = $txt
          isLiteral = $false
          isExpandable = [bool]$isExp
          hasSubExpression = [bool]$hasSub
          isDynamic = $true
        }
        if ($pendingParam) { $detail.paramName = $pendingParam }
        $argDetails += $detail
        $hasDynArgs = $true
        $pendingParam = $null
      }
    }

    $hasPipeIn = ($c.Parent -is [System.Management.Automation.Language.PipelineAst]) -and ($c.Parent.PipelineElements[0] -ne $c)
    $pipeInputExprs = @()
    if ($hasPipeIn) {
      $pipeElems = $c.Parent.PipelineElements
      for ($pi = 0; $pi -lt $pipeElems.Count; $pi++) {
        if ($pipeElems[$pi] -eq $c) { break }
        $prevEl = $pipeElems[$pi]
        if ($prevEl -is [System.Management.Automation.Language.CommandExpressionAst]) {
          $pipeInputExprs += [string]$prevEl.Expression.Extent.Text
        } elseif ($prevEl -is [System.Management.Automation.Language.CommandAst]) {
          for ($ai = 1; $ai -lt $prevEl.CommandElements.Count; $ai++) {
            $ae = $prevEl.CommandElements[$ai]
            if ($ae -is [System.Management.Automation.Language.CommandParameterAst]) {
              if ($null -ne $ae.Argument) {
                $pipeInputExprs += [string]$ae.Argument.Extent.Text
              }
            } else {
              $pipeInputExprs += [string]$ae.Extent.Text
            }
          }
        }
      }
    }

    $commands += [ordered]@{
      rawName = $resolvedName
      isDynamic = [bool]$isDyn
      args = $argsList
      argDetails = $argDetails
      hasDynamicArgs = [bool]$hasDynArgs
      hasPipelineInput = [bool]$hasPipeIn
      hasSplatting = [bool]$hasSplatting
      splattedVars = $splattedVars
      pipelineInputExprs = $pipeInputExprs
    }
  }

  # Capture ALL redirections anywhere in the AST (including CommandExpressionAst like 'hi' > file.txt)
  $redirNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.RedirectionAst] }, $true)
  foreach ($r in $redirNodes) {
    $target = ''
    $rDyn = $false
    $append = $false
    if ($r -is [System.Management.Automation.Language.FileRedirectionAst]) {
      $append = [bool]$r.Append
      if ($r.Location -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        $target = [string]$r.Location.Value
      } else {
        $target = [string]$r.Location.Extent.Text
        $rDyn = $true
      }
    }
    $redirections += [ordered]@{
      stream = [string]$r.FromStream
      target = $target
      isDynamic = [bool]$rDyn
      append = $append
    }
  }

  # Script blocks & subexpressions
  $sbNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true)
  if ($sbNodes.Count -gt 0) { $hasScriptBlocks = $true }
  $subNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.SubExpressionAst] }, $true)
  if ($subNodes.Count -gt 0) { $hasSubExpr = $true }

  # Variable reads/writes including $env:*
  $varNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)
  foreach ($v in $varNodes) {
    $vp = [string]$v.VariablePath.UserPath
    if ($vp -match '^env:(.+)$') {
      $envName = $Matches[1]
      $isWrite = ($v.Parent -is [System.Management.Automation.Language.AssignmentStatementAst]) -and ($v.Parent.Left -eq $v)
      if ($isWrite) {
        $envWrites += [ordered]@{ name = $envName; isDynamic = $false }
      } else {
        $envReads += $envName
      }
    }
  }

  # Variable assignments for finite-alternative tracking
  $assignNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)
  foreach ($a in $assignNodes) {
    if ($a.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
      $vName = [string]$a.Left.VariablePath.UserPath
      if ($vName -match '^env:') { continue }
      $rhsVal = 'dynamic'
      if ($a.Right -is [System.Management.Automation.Language.CommandExpressionAst]) {
        $expr = $a.Right.Expression
        if ($expr -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
          $rhsVal = @([string]$expr.Value)
        } elseif ($expr -is [System.Management.Automation.Language.ConstantExpressionAst]) {
          $rhsVal = @([string]$expr.Value)
        } elseif ($expr -is [System.Management.Automation.Language.VariableExpressionAst]) {
          $rhsVal = @([string]$expr.Extent.Text)
        } elseif ($expr -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
          $allSimpleVars = $true
          foreach ($ne in $expr.NestedExpressions) {
            if (-not ($ne -is [System.Management.Automation.Language.VariableExpressionAst])) {
              $allSimpleVars = $false
              break
            }
          }
          if ($allSimpleVars) {
            $rhsVal = @([string]$expr.Extent.Text)
          }
        } elseif ($expr -is [System.Management.Automation.Language.ArrayLiteralAst]) {
          $vals = @()
          $allLit = $true
          foreach ($item in $expr.Elements) {
            if ($item -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $item -is [System.Management.Automation.Language.ConstantExpressionAst]) {
              $vals += [string]$item.Value
            } else {
              $allLit = $false
              break
            }
          }
          if ($allLit -and $vals.Count -le ${MAX_VAR_ALTERNATIVES}) { $rhsVal = $vals }
        }
      }
      $varAssigns += [ordered]@{ name = $vName; values = $rhsVal }
    }
  }

  # .NET static & instance method calls
  $invokeNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)
  foreach ($im in $invokeNodes) {
    $tName = if ($im.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) {
      [string]$im.Expression.TypeName.FullName
    } else {
      [string]$im.Expression.Extent.Text
    }
    $mName = [string]$im.Member.Extent.Text
    $dotnetCalls += [ordered]@{
      typeName = $tName
      memberName = $mName
      isStatic = [bool]$im.Static
    }
  }

  [ordered]@{
    ok = ($syntaxErrors.Count -eq 0)
    syntaxErrors = $syntaxErrors
    commands = $commands
    redirections = $redirections
    envReads = @($envReads | Select-Object -Unique)
    envWrites = $envWrites
    dotnetCalls = $dotnetCalls
    variableAssignments = $varAssigns
    functionDefinitions = $functionDefs
    hasScriptBlocks = $hasScriptBlocks
    hasSubExpressions = $hasSubExpr
    hasCallOperator = $hasCallOp
    hasDotSource = $hasDotSource
    hasBacktickObfuscation = $hasBacktick
    hasEncodedCommand = $hasEncoded
    hasInvokeExpression = $hasIex
    hasUnresolvedDynamic = $hasDynamic
    hasSplatting = $hasAnySplatting
  } | ConvertTo-Json -Compress -Depth 6
}

function Invoke-PsAstAnalyze([string]$reqId, [string]$b64) {
  try {
    $src = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($b64))
    $json = Analyze-PsCommand $src
    [Console]::Out.WriteLine("__AST_" + $reqId + "__:" + $json)
    [Console]::Out.Flush()
  } catch {
    $errJson = '{"ok":false,"syntaxErrors":[{"message":"AST parser internal error","line":0,"column":0,"text":""}],"commands":[],"redirections":[],"envReads":[],"envWrites":[],"dotnetCalls":[],"variableAssignments":[],"hasScriptBlocks":false,"hasSubExpressions":false,"hasCallOperator":false,"hasDotSource":false,"hasBacktickObfuscation":false,"hasEncodedCommand":false,"hasInvokeExpression":false,"hasUnresolvedDynamic":true}'
    [Console]::Out.WriteLine("__AST_" + $reqId + "__:" + $errJson)
    [Console]::Out.Flush()
  }
}
`;

export class AstParserWorker {
  private readonly getPwshConfig: () => { mode: "auto" | "manual"; manualPath: string };
  private readonly idleTtlMs: number;
  private child: ChildProcessWithoutNullStreams | null = null;
  private buf = "";
  private pending = new Map<string, { resolve: (json: string) => void; timer: NodeJS.Timeout }>();
  private starting: Promise<void> | null = null;
  private lastUsedAt = 0;
  private idleTimer: NodeJS.Timeout | null = null;

  constructor(
    getPwshConfig: () => { mode: "auto" | "manual"; manualPath: string },
    options: { idleTtlMs?: number } = {},
  ) {
    this.getPwshConfig = getPwshConfig;
    this.idleTtlMs = Math.max(5_000, options.idleTtlMs ?? DEFAULT_AST_IDLE_TTL_MS);
  }

  getPid(): number | null {
    return this.child?.pid ?? null;
  }

  private scheduleIdleReap(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (!this.child || this.idleTtlMs <= 0) return;
    this.idleTimer = setTimeout(() => {
      this.idleTimer = null;
      if (this.pending.size === 0 && Date.now() - this.lastUsedAt >= this.idleTtlMs) {
        void this.dispose();
      } else if (this.child) {
        this.scheduleIdleReap();
      }
    }, this.idleTtlMs);
    if (typeof this.idleTimer.unref === "function") {
      this.idleTimer.unref();
    }
  }

  private async ensureStarted(): Promise<void> {
    if (this.child && !this.child.killed && this.child.exitCode === null) {
      return;
    }
    if (this.starting) return this.starting;

    this.starting = (async () => {
      const cfg = this.getPwshConfig();
      const res = await resolvePowerShellExecutable({
        mode: cfg.mode,
        manualPath: cfg.manualPath,
      });
      if (!res.ok) {
        throw new Error(res.error);
      }

      const { env } = buildSanitizedChildEnv({
        sourceEnv: process.env,
        platform: process.platform,
        pwshPath: res.path,
      });
      env.PS7_PARENT_PID = String(process.pid);

      const child = spawn(
        res.path,
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", AST_WATCHDOG_LOOP],
        {
          env,
          windowsHide: true,
          stdio: ["pipe", "pipe", "pipe"],
        },
      );

      this.child = child;
      this.buf = "";

      child.stdout.on("data", (chunk: Buffer) => {
        this.buf += chunk.toString("utf8");
        let nlIdx: number;
        while ((nlIdx = this.buf.indexOf("\n")) !== -1) {
          const line = this.buf.slice(0, nlIdx).replace(/\r$/, "");
          this.buf = this.buf.slice(nlIdx + 1);
          const m = line.match(/^__AST_([a-f0-9]+)__:(.+)$/);
          if (m) {
            const entry = this.pending.get(m[1]);
            if (entry) {
              clearTimeout(entry.timer);
              this.pending.delete(m[1]);
              entry.resolve(m[2]);
            }
          }
        }
      });

      const onDeath = () => {
        this.child = null;
        for (const [, entry] of this.pending.entries()) {
          clearTimeout(entry.timer);
          entry.resolve("");
        }
        this.pending.clear();
      };
      child.on("exit", onDeath);
      child.on("error", onDeath);

      // Send the parser definition over stdin so we never hit Windows command-line limits.
      const scriptB64 = Buffer.from(PS_AST_PARSER_SCRIPT, "utf8").toString("base64");
      await new Promise<void>((resolveReady) => {
        const readyId = "000000000000";
        const timer = setTimeout(() => {
          this.pending.delete(readyId);
          resolveReady();
        }, 8000);
        this.pending.set(readyId, {
          resolve: () => {
            clearTimeout(timer);
            resolveReady();
          },
          timer,
        });
        child.stdin.write(
          `Invoke-Expression ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${scriptB64}'))); [Console]::Out.WriteLine('__AST_000000000000__:ready'); [Console]::Out.Flush()\n`,
          "utf8",
        );
      });
    })();

    try {
      await this.starting;
    } finally {
      this.starting = null;
    }
  }

  async parse(command: string): Promise<AstParseResult> {
    const startedAt = Date.now();
    const hints = detectBashisms(command);

    try {
      await this.ensureStarted();
      if (!this.child) {
        throw new Error("AST parser worker failed to start.");
      }

      const reqId = randomBytes(6).toString("hex");
      const b64 = Buffer.from(command, "utf8").toString("base64");

      const jsonStr = await new Promise<string>((resolve) => {
        const timer = setTimeout(() => {
          this.pending.delete(reqId);
          resolve("");
        }, PARSE_TIMEOUT_MS);
        this.pending.set(reqId, { resolve, timer });
        try {
          this.child!.stdin.write(`Invoke-PsAstAnalyze '${reqId}' '${b64}'\n`, "utf8");
        } catch {
          clearTimeout(timer);
          this.pending.delete(reqId);
          resolve("");
        }
      });

      if (!jsonStr) {
        // Fail-closed: kill possibly wedged worker so next call recovers.
        await this.dispose();
        return this.failClosedResult(Date.now() - startedAt, hints, "AST parser worker timed out or crashed (fail-closed).");
      }

      const raw = JSON.parse(jsonStr) as Omit<AstParseResult, "commands" | "hints" | "parseDurationMs"> & {
        commands: Array<{
          rawName: string;
          isDynamic: boolean;
          args: string[];
          argDetails?: AstParseResult["commands"][number]["argDetails"];
          hasDynamicArgs: boolean;
          hasPipelineInput: boolean;
          hasSplatting?: boolean;
          splattedVars?: string[];
          pipelineInputExprs?: string[];
        }>;
      };

      const normalizedCommands = (raw.commands ?? []).map((c) => {
        const split = c.isDynamic ? { commandBase: c.rawName, isPathQualified: false } : splitModuleQualifier(c.rawName);
        return {
          rawName: c.rawName,
          normalizedName: c.isDynamic ? c.rawName : normalizeCommandName(c.rawName),
          moduleQualifier: split.moduleQualifier,
          isPathQualified: split.isPathQualified,
          isDynamic: c.isDynamic,
          args: Array.isArray(c.args) ? c.args : [],
          argDetails: Array.isArray(c.argDetails) ? c.argDetails : undefined,
          hasDynamicArgs: Boolean(c.hasDynamicArgs),
          hasPipelineInput: Boolean(c.hasPipelineInput),
          hasSplatting: Boolean(c.hasSplatting),
          splattedVars: Array.isArray(c.splattedVars) ? c.splattedVars : undefined,
          pipelineInputExprs: Array.isArray(c.pipelineInputExprs) ? c.pipelineInputExprs : undefined,
        };
      });

      // Normalize variable assignments: cap finite alternatives at 256.
      const variableAssignments = (raw.variableAssignments ?? []).map((v) => ({
        name: v.name,
        values:
          v.values === "dynamic"
            ? ("dynamic" as const)
            : Array.isArray(v.values) && v.values.length <= MAX_VAR_ALTERNATIVES
              ? v.values
              : ("dynamic" as const),
      }));

      // Add syntax feedback hints
      const syntaxErrors = Array.isArray(raw.syntaxErrors) ? raw.syntaxErrors : [];
      if (syntaxErrors.length > 0 && hints.length === 0) {
        hints.push(`Fix PowerShell 7 syntax error at line ${syntaxErrors[0].line}, col ${syntaxErrors[0].column}: ${syntaxErrors[0].message}`);
      }

      return {
        ok: Boolean(raw.ok) && syntaxErrors.length === 0,
        syntaxErrors,
        commands: normalizedCommands,
        redirections: Array.isArray(raw.redirections) ? raw.redirections : [],
        envReads: Array.isArray(raw.envReads) ? raw.envReads : [],
        envWrites: Array.isArray(raw.envWrites) ? raw.envWrites : [],
        dotnetCalls: Array.isArray(raw.dotnetCalls) ? raw.dotnetCalls : [],
        variableAssignments,
        functionDefinitions: Array.isArray(raw.functionDefinitions) ? raw.functionDefinitions : [],
        hasScriptBlocks: Boolean(raw.hasScriptBlocks),
        hasSubExpressions: Boolean(raw.hasSubExpressions),
        hasCallOperator: Boolean(raw.hasCallOperator),
        hasDotSource: Boolean(raw.hasDotSource),
        hasBacktickObfuscation: Boolean(raw.hasBacktickObfuscation),
        hasEncodedCommand: Boolean(raw.hasEncodedCommand),
        hasInvokeExpression: Boolean(raw.hasInvokeExpression),
        hasUnresolvedDynamic: Boolean(raw.hasUnresolvedDynamic),
        hasSplatting: Boolean(raw.hasSplatting),
        hints,
        parseDurationMs: Date.now() - startedAt,
      };
    } catch (err) {
      return this.failClosedResult(Date.now() - startedAt, hints, `AST parse failed: ${(err as Error).message}`);
    } finally {
      this.lastUsedAt = Date.now();
      this.scheduleIdleReap();
    }
  }

  private failClosedResult(durationMs: number, hints: string[], message: string): AstParseResult {
    return {
      ok: false,
      syntaxErrors: [{ message, line: 0, column: 0, text: "" }],
      commands: [],
      redirections: [],
      envReads: [],
      envWrites: [],
      dotnetCalls: [],
      variableAssignments: [],
      hasScriptBlocks: false,
      hasSubExpressions: false,
      hasCallOperator: false,
      hasDotSource: false,
      hasBacktickObfuscation: false,
      hasEncodedCommand: false,
      hasInvokeExpression: false,
      hasUnresolvedDynamic: true,
      hints,
      parseDurationMs: durationMs,
    };
  }

  async dispose(): Promise<void> {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (this.child) {
      const pid = this.child.pid;
      this.child = null;
      if (pid) await killProcessTree(pid);
    }
  }

  disposeSync(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (this.child) {
      const pid = this.child.pid;
      this.child = null;
      if (pid) killProcessTreeSync(pid);
    }
  }
}
