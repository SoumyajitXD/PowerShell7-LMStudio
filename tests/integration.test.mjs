import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import test, { after, before } from "node:test";

const require = createRequire(import.meta.url);
const { loadRuntimeConfig } = require("../.test-dist/src/config.js");
const {
  createPluginRuntime,
  createToolsProvider,
  executeShellExec,
  preprocessPrompt,
  runDiagnostics,
} = require("../.test-dist/src/toolsProvider.js");
const { isPidAlive } = require("../.test-dist/src/runtime/processTreeKiller.js");
const { stripInternalWrapperStderr } = require("../.test-dist/src/runtime/sessionManager.js");

let workDir;
let runtime;
let cfg;

before(async () => {
  workDir = await mkdtemp(join(tmpdir(), "ps7-int-"));
  cfg = loadRuntimeConfig({
    env: { POWERSHELL7_EXECUTION_MODE: "default" },
    workingDirectory: workDir,
  });
  runtime = createPluginRuntime(() => cfg, workDir);
});

after(async () => {
  await runtime.dispose();
  await rm(workDir, { recursive: true, force: true });
});

test("TestDev2_2 regression: diagnose_powershell7 reports executionHealthy=true and pathDriftDetected=false", async () => {
  const diag = await runDiagnostics(runtime, cfg);
  assert.equal(diag.executionHealthy, true, `Diagnostics failed: ${JSON.stringify(diag.issues)}`);
  assert.equal(diag.ok, true);
  assert.equal(diag.pathDriftDetected, false);
  assert.equal(diag.pwshRoundTrip?.exit, 0);
  assert.equal(diag.pwshRoundTrip?.out, "ok");
  assert.equal(diag.pythonRoundTrip?.exit, 0);
  assert.match(String(diag.pythonRoundTrip?.out), /python/i);
  assert.equal(diag.unicodeOk, true);
  assert.equal(diag.jsonRoundTripOk, true);
  assert.equal(diag.astParserOk, true);
});

test("TestDev2_2 regression: native python, Get-Command SilentlyContinue, Unicode, JSON, and real error", async () => {
  // Get-Command with SilentlyContinue must NOT falsely fail
  const gcm = await executeShellExec(runtime, cfg, {
    command: "Get-Command pwsh, python, git -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name",
  });
  assert.equal(gcm.ok, true, `Expected ok=true, got: ${JSON.stringify(gcm)}`);
  assert.match(gcm.stdout, /pwsh/i);
  assert.match(gcm.stdout, /python/i);

  // Real native binary stdout + nativeExitCode === 0
  const py = await executeShellExec(runtime, cfg, { command: "python --version" });
  assert.equal(py.ok, true);
  assert.equal(py.nativeExitCode, 0);
  assert.match(`${py.stdout}\n${py.stderr}`, /Python 3\./i);

  // Unicode & JSON
  const uni = await executeShellExec(runtime, cfg, { command: "'中文测试 / 🚀'" });
  assert.equal(uni.ok, true);
  assert.match(uni.stdout, /中文测试/);

  const jsonRes = await executeShellExec(runtime, cfg, { command: "@{ a = 1; b = 'ok' } | ConvertTo-Json -Compress" });
  assert.equal(jsonRes.ok, true);
  assert.deepEqual(JSON.parse(jsonRes.stdout.trim()), { a: 1, b: "ok" });

  // Nonexistent command fails accurately (allowed under turbo to reach runtime)
  const turboCfg = { ...cfg, executionMode: "turbo", confirmUnsafeTurboMode: true };
  const bad = await executeShellExec(runtime, turboCfg, { command: "this-cmd-definitely-does-not-exist-xyz" });
  assert.equal(bad.ok, false);
});

test("persistent session preserves cwd & variables across calls", async () => {
  const sId = "persist_test";
  await executeShellExec(runtime, cfg, { sessionId: sId, command: "$x = 42" });
  const r2 = await executeShellExec(runtime, cfg, { sessionId: sId, command: "$x + 8" });
  assert.equal(r2.ok, true);
  assert.equal(r2.stdout.trim(), "50");

  await executeShellExec(runtime, cfg, { sessionId: sId, command: "New-Item -ItemType Directory -Path .\\nested -Force | Out-Null; Set-Location .\\nested" });
  const r3 = await executeShellExec(runtime, cfg, { sessionId: sId, command: "(Get-Location).ProviderPath" });
  assert.equal(r3.ok, true);
  assert.match(r3.stdout.trim(), /nested$/i);
});

test("timeout recycles session cleanly and next command succeeds", async () => {
  const sId = "timeout_test";
  const r1 = await executeShellExec(runtime, cfg, {
    sessionId: sId,
    command: "Start-Sleep -Seconds 15",
    timeoutSeconds: 2,
  });
  assert.equal(r1.timedOut, true);
  assert.equal(r1.sessionRecycled, true);

  const r2 = await executeShellExec(runtime, cfg, {
    sessionId: sId,
    command: "'recovered'",
    timeoutSeconds: 10,
  });
  assert.equal(r2.ok, true);
  assert.equal(r2.stdout.trim(), "recovered");
});

test("async background job kills nested child process tree with zero orphan PIDs", async () => {
  const start = await runtime.jobManager.startJob({
    command: "python -u -c \"import os, time; print(os.getpid(), flush=True); time.sleep(60)\"",
    sessionId: "bg_kill",
    cwd: workDir,
    timeoutSeconds: 30,
    yieldMs: 0,
  });
  assert.equal(start.job.status, "running");

  // Wait up to 4s for child python PID to print
  let childPid = 0;
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 100));
    const read = runtime.jobManager.readJob(start.job.jobId, 0, 0, 4096);
    const match = (read.stdout ?? "").match(/\b(\d+)\b/);
    if (match) {
      childPid = Number(match[1]);
      break;
    }
  }
  assert.ok(childPid > 0, "Expected nested python child PID to be captured");
  assert.equal(isPidAlive(childPid), true, "Child python process should be alive before kill");

  const killRes = await runtime.jobManager.killJob(start.job.jobId);
  assert.equal(killRes.ok, true);
  assert.equal(killRes.job?.status, "killed");

  // Allow OS a moment to reap
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(isPidAlive(childPid), false, `Orphan child PID ${childPid} must be dead after killJob`);
});

function createMockController(overrides, workingDirectory) {
  const values = {
    executionMode: "default",
    confirmUnsafeTurboMode: false,
    disableCatastrophicTripwires: false,
    workspaceRoots: [],
    allowedSupervisedTools: [],
    allowNetworkInSupervised: false,
    defaultTimeoutSeconds: 30,
    maxTimeoutSeconds: 300,
    inlineOutputMaxBytes: 12288,
    maxSessions: 3,
    sessionIdleTtlSeconds: 600,
    stripAnsiOutput: true,
    injectShellGuidance: true,
    auditLogPath: ".powershell7-audit.jsonl",
    outputStoreDirectory: ".powershell7-outputs",
    ...overrides,
  };
  const globalValues = {
    powershellPathMode: "auto",
    manualPowerShellPath: "",
  };
  return {
    getPluginConfig: () => ({ get: (k) => values[k] }),
    getGlobalPluginConfig: () => ({ get: (k) => globalValues[k] }),
    getWorkingDirectory: () => workingDirectory,
    onAborted: () => {},
  };
}

function makeToolCtx() {
  return {
    status: () => {},
    signal: undefined,
  };
}

async function getToolMap(runtimeRef, ctl) {
  const provider = createToolsProvider(runtimeRef);
  const tools = await provider(ctl);
  return Object.fromEntries(tools.map((t) => [t.name, t]));
}

test("Defect 2, 3, 4, 5 end-to-end regressions through toolsProvider (default mode)", async () => {
  const wsDir = await mkdtemp(join(tmpdir(), "ps7-tp-def-"));
  const staleDir = await mkdtemp(join(tmpdir(), "ps7-tp-stale-"));
  const localRef = {
    current: createPluginRuntime(
      () => loadRuntimeConfig({ workingDirectory: staleDir }),
      staleDir, // intentionally stale startup dir to prove auto-rehome!
    ),
  };

  try {
    const ctl = createMockController({ executionMode: "default" }, wsDir);
    const tools = await getToolMap(localRef, ctl);

    // Step 7: Write-Output + Write-Error has no workspace_write capability and no $__ps7_sb leak
    const errRes = await tools.shell_exec.implementation(
      { command: 'Write-Output "before-err"; Write-Error "harmless test error"; Write-Output "after-err"' },
      makeToolCtx(),
    );
    assert.equal(errRes.ok, true);
    assert.equal(errRes.cwd.toLowerCase(), wsDir.toLowerCase(), "Session must auto-rehome to active workingDirectory");
    assert.ok(!(errRes.policy.capabilities ?? []).includes("workspace_write"));
    assert.doesNotMatch(errRes.stderr, /\$__ps7_sb/);
    assert.match(errRes.stderr, /harmless test error/);

    // Step 8 -> Step 9 persistence + Set-Location .. + Remove-Item cleanup
    const s8 = await tools.shell_exec.implementation(
      {
        command:
          '$global:ps7_v3_token = "persisted-ok"; New-Item -ItemType Directory -Path ".\\ps7_test_dir" -Force | Out-Null; Set-Location ".\\ps7_test_dir"; (Get-Location).Path',
      },
      makeToolCtx(),
    );
    assert.equal(s8.ok, true);
    assert.match(s8.cwd, /ps7_test_dir$/i);

    const s9 = await tools.shell_exec.implementation(
      {
        command:
          'Write-Output "TOKEN=$global:ps7_v3_token"; (Get-Location).Path; Set-Location ..; Remove-Item ".\\ps7_test_dir" -Recurse -Force',
      },
      makeToolCtx(),
    );
    assert.equal(s9.ok, true, `Step 9 failed: ${JSON.stringify(s9)}`);
    assert.match(s9.stdout, /TOKEN=persisted-ok/);
    assert.equal(s9.cwd.toLowerCase(), wsDir.toLowerCase());

    // Set-Location .. from workspace root is blocked as navigation
    const rootEscape = await tools.shell_exec.implementation({ command: "Set-Location .." }, makeToolCtx());
    assert.equal(rootEscape.ok, false);
    assert.equal(rootEscape.status, "policy_blocked");
    assert.match(rootEscape.policy.reason, /Navigation target/i);

    // Step 14a: $env:TEMP write is blocked live
    const envEscape = await tools.shell_exec.implementation(
      { command: 'Set-Content -Path "$env:TEMP\\ps7_should_never_exist.txt" -Value "blocked"' },
      makeToolCtx(),
    );
    assert.equal(envEscape.ok, false);
    assert.equal(envEscape.status, "policy_blocked");

    // Step 12: background job read/kill forgiveness via sessionId + shell_read_output via runId
    const bg = await tools.shell_exec.implementation(
      { command: 'Write-Output "bg-started"; Start-Sleep -Seconds 15; Write-Output "bg-finished"', background: true },
      makeToolCtx(),
    );
    assert.equal(bg.ok, true);
    assert.equal(bg.status, "running");
    assert.ok(bg.jobId);
    assert.equal(bg.cwd.toLowerCase(), wsDir.toLowerCase());

    // Poll up to 5s for "bg-started" under high host memory pressure
    let readViaSessionId;
    for (let i = 0; i < 50; i++) {
      await new Promise((r) => setTimeout(r, 100));
      readViaSessionId = await tools.shell_session.implementation(
        { action: "read", sessionId: bg.jobId },
        makeToolCtx(),
      );
      if ((readViaSessionId.stdout ?? "").includes("bg-started")) {
        break;
      }
    }
    assert.equal(readViaSessionId.ok, true);
    assert.match(readViaSessionId.stdout ?? "", /bg-started/);

    const readViaOutputTool = await tools.shell_read_output.implementation(
      { runId: bg.runId, stream: "stdout", startLine: 1, maxLines: 20 },
      makeToolCtx(),
    );
    assert.equal(readViaOutputTool.ok, true);
    assert.match(readViaOutputTool.content ?? "", /bg-started/);

    const killViaSessionId = await tools.shell_session.implementation(
      { action: "kill", sessionId: bg.jobId },
      makeToolCtx(),
    );
    assert.equal(killViaSessionId.ok, true);

    // Unknown session/job kill returns ok=false WITH error string & hint
    const badKill = await tools.shell_session.implementation(
      { action: "kill", sessionId: "nonexistent_id_xyz" },
      makeToolCtx(),
    );
    assert.equal(badKill.ok, false);
    assert.match(badKill.error ?? "", /No session or job found/i);

    // Defect 3: yieldMs timeout reports status=timed_out, timedOut=true, and NEVER exit=0
    const timedOutJob = await tools.shell_exec.implementation(
      { command: "Start-Sleep -Seconds 15", timeoutSeconds: 1, yieldMs: 5000 },
      makeToolCtx(),
    );
    assert.equal(timedOutJob.ok, false);
    assert.equal(timedOutJob.status, "timed_out");
    assert.equal(timedOutJob.timedOut, true);
    assert.equal(timedOutJob.exitCode, null);
    assert.match(timedOutJob.summary, /^Timed out after /);
    assert.doesNotMatch(timedOutJob.summary, /exit=0/);

    // Defect 5.3: shell_inspect_command returns ok=true even on syntax_error
    const inspectSyntax = await tools.shell_inspect_command.implementation(
      { command: `iex "Write-Output 'unclosed` },
      makeToolCtx(),
    );
    assert.equal(inspectSyntax.ok, true);
    assert.equal(inspectSyntax.verdict.allowed, false);
    assert.equal(inspectSyntax.verdict.status, "syntax_error");
    assert.ok(inspectSyntax.syntaxErrors.length > 0);
  } finally {
    await localRef.current?.dispose();
    await rm(wsDir, { recursive: true, force: true });
    await rm(staleDir, { recursive: true, force: true });
  }
});

test("all execution modes end-to-end: disabled, read-only, supervised, turbo", async () => {
  const wsDir = await mkdtemp(join(tmpdir(), "ps7-modes-"));
  try {
    // 1. disabled mode
    {
      const ref = {};
      const ctl = createMockController({ executionMode: "disabled" }, wsDir);
      const tools = await getToolMap(ref, ctl);
      try {
        const cfgRes = await tools.get_powershell7_config.implementation({}, makeToolCtx());
        assert.equal(cfgRes.ok, true);
        assert.equal(cfgRes.effectiveMode, "disabled");
        const diagRes = await tools.diagnose_powershell7.implementation({}, makeToolCtx());
        assert.equal(diagRes.executionHealthy, true);
        const execRes = await tools.shell_exec.implementation({ command: "Get-Date" }, makeToolCtx());
        assert.equal(execRes.ok, false);
        assert.equal(execRes.status, "policy_blocked");
      } finally {
        await ref.current?.dispose();
      }
    }

    // 2. read-only mode
    {
      const ref = {};
      const ctl = createMockController({ executionMode: "read-only" }, wsDir);
      const tools = await getToolMap(ref, ctl);
      try {
        assert.equal((await tools.shell_exec.implementation({ command: "Get-ChildItem" }, makeToolCtx())).ok, true);
        assert.equal((await tools.shell_exec.implementation({ command: 'Write-Output "hi"' }, makeToolCtx())).ok, true);
        // git status is allowed by read-only policy (fresh temp dir isn't a git repo, so check policy.decision === "allow")
        const gitStatus = await tools.shell_exec.implementation({ command: "git status" }, makeToolCtx());
        assert.equal(gitStatus.policy.decision, "allow");
        assert.notEqual(gitStatus.status, "policy_blocked");
        assert.equal((await tools.shell_exec.implementation({ command: "git --version" }, makeToolCtx())).ok, true);

        assert.equal((await tools.shell_exec.implementation({ command: 'Set-Content -Path .\\x.txt -Value "x"' }, makeToolCtx())).ok, false);
        assert.equal((await tools.shell_exec.implementation({ command: '"x" > .\\x.txt' }, makeToolCtx())).ok, false);
        assert.equal((await tools.shell_exec.implementation({ command: "$env:FOO = 'bar'" }, makeToolCtx())).ok, false);
        assert.equal((await tools.shell_exec.implementation({ command: 'python -c "print(1)"' }, makeToolCtx())).ok, false);
      } finally {
        await ref.current?.dispose();
      }
    }

    // 3. supervised mode
    {
      const ref = {};
      const ctl = createMockController({ executionMode: "supervised" }, wsDir);
      const tools = await getToolMap(ref, ctl);
      try {
        const pushRes = await tools.shell_exec.implementation({ command: "git push --force" }, makeToolCtx());
        assert.equal(pushRes.ok, false);
        assert.equal(pushRes.status, "approval_required");

        const outWrite = await tools.shell_exec.implementation(
          { command: 'Set-Content -Path "$env:TEMP\\sup_test.txt" -Value "x"' },
          makeToolCtx(),
        );
        assert.equal(outWrite.ok, false);
        assert.equal(outWrite.status, "approval_required");
      } finally {
        await ref.current?.dispose();
      }
    }

    // 4. turbo mode (downgraded & confirmed + tripwires)
    {
      const ref = {};
      const unconfirmedCtl = createMockController(
        { executionMode: "turbo", confirmUnsafeTurboMode: false },
        wsDir,
      );
      const toolsDown = await getToolMap(ref, unconfirmedCtl);
      try {
        const cfgRes = await toolsDown.get_powershell7_config.implementation({}, makeToolCtx());
        assert.equal(cfgRes.effectiveMode, "default");
        assert.equal(cfgRes.turboDowngraded, true);
        const tempBlocked = await toolsDown.shell_exec.implementation(
          { command: 'Set-Content -Path "$env:TEMP\\turbo_down.txt" -Value "x"' },
          makeToolCtx(),
        );
        assert.equal(tempBlocked.ok, false);
        assert.equal(tempBlocked.status, "policy_blocked");
      } finally {
        await ref.current?.dispose();
      }

      const ref2 = {};
      const confirmedCtl = createMockController(
        { executionMode: "turbo", confirmUnsafeTurboMode: true, disableCatastrophicTripwires: false },
        wsDir,
      );
      const toolsTurbo = await getToolMap(ref2, confirmedCtl);
      try {
        const inspectTemp = await toolsTurbo.shell_inspect_command.implementation(
          { command: 'Set-Content -Path "$env:TEMP\\turbo_ok.txt" -Value "x"' },
          makeToolCtx(),
        );
        assert.equal(inspectTemp.ok, true);
        assert.equal(inspectTemp.verdict.allowed, true);

        const formatBlocked = await toolsTurbo.shell_exec.implementation(
          { command: "Format-Volume -DriveLetter C" },
          makeToolCtx(),
        );
        assert.equal(formatBlocked.ok, false);
        assert.equal(formatBlocked.policy.riskLevel, "critical");

        // Verify no tool can mutate executionMode or confirmUnsafeTurboMode
        for (const name of Object.keys(toolsTurbo)) {
          const toolObj = toolsTurbo[name];
          const paramsKeys = Object.keys(toolObj.parameters ?? {});
          assert.ok(!paramsKeys.includes("executionMode"), `${name} must not expose executionMode`);
          assert.ok(!paramsKeys.includes("confirmUnsafeTurboMode"), `${name} must not expose confirmUnsafeTurboMode`);
        }
      } finally {
        await ref2.current?.dispose();
      }
    }
  } finally {
    await rm(wsDir, { recursive: true, force: true });
  }
});

test("prompt preprocessor appends guidance as trailing footnote to preserve chat titles", async () => {
  const ctl = createMockController({ executionMode: "default", injectShellGuidance: true }, "C:\\work");
  const out = await preprocessPrompt(ctl, "My Real Prompt Title");
  assert.ok(out.startsWith("My Real Prompt Title"), "User prompt must stay at the start for chat title generation");
  assert.ok(out.includes("[PS7-SHELL]"), "Guidance footnote must still be present");
  assert.ok(out.includes("diagnose_powershell7"), "Guidance must explicitly mention direct diagnostic tool");
  assert.ok(out.includes("get_powershell7_config"), "Guidance must explicitly mention direct config tool");
  assert.ok(out.includes("shell_inspect_command"), "Guidance must explicitly mention inspect tool");
  const footnote = out.slice(out.indexOf("[PS7-SHELL]"));
  // Rough conservative token estimate (chars / 3.5 <= 120)
  const approxTokens = Math.ceil(footnote.length / 3.5);
  assert.ok(approxTokens <= 120, `Footnote too large (~${approxTokens} tokens): ${footnote}`);
});

test("RC1 Test4 regression: blocked shell_exec('diagnose_powershell7') surfaces self-tool hint inside summary", async () => {
  const res = await executeShellExec(runtime, cfg, { command: "diagnose_powershell7" });
  assert.equal(res.ok, false);
  assert.equal(res.status, "policy_blocked");
  assert.match(res.summary, /Hint:/);
  assert.match(res.summary, /diagnose_powershell7/);
  assert.match(res.summary, /LM Studio tool/i);
});

test("RC1 zero-zombie lifecycle: dispose() kills AstParserWorker + persistent session + running background job PIDs", async () => {
  const zDir = await mkdtemp(join(tmpdir(), "ps7-zombie-"));
  const zCfg = loadRuntimeConfig({
    env: { POWERSHELL7_EXECUTION_MODE: "default" },
    workingDirectory: zDir,
  });
  const zRuntime = createPluginRuntime(() => zCfg, zDir);

  try {
    // 1. Warm up AST worker
    const astRes = await zRuntime.astWorker.parse("Get-Date");
    assert.equal(astRes.ok, true);
    const astPid = zRuntime.astWorker.getPid();

    // 2. Warm up persistent session
    const sessRes = await executeShellExec(zRuntime, zCfg, {
      sessionId: "zombie_sess",
      command: "Write-Output 'alive'",
    });
    assert.equal(sessRes.ok, true);
    const sessions = zRuntime.sessionManager.listSessions();
    const sessPid = sessions.find((s) => s.sessionId === "zombie_sess")?.pid ?? null;

    // 3. Start running background job
    const jobStart = await zRuntime.jobManager.startJob({
      command: "Start-Sleep -Seconds 60",
      sessionId: "zombie_job",
      cwd: zDir,
      timeoutSeconds: 60,
      yieldMs: 0,
    });
    const jobPid = jobStart.job.pid;

    const pids = [astPid, sessPid, jobPid].filter((p) => typeof p === "number" && p > 0);
    assert.equal(pids.length, 3, `Expected 3 live PIDs (ast=${astPid}, sess=${sessPid}, job=${jobPid})`);
    for (const pid of pids) {
      assert.equal(isPidAlive(pid), true, `Expected PID ${pid} to be alive before dispose()`);
    }

    await zRuntime.dispose();
    await new Promise((r) => setTimeout(r, 500));

    for (const pid of pids) {
      assert.equal(isPidAlive(pid), false, `Zombie PID ${pid} survived dispose()!`);
    }
  } finally {
    await zRuntime.dispose();
    await rm(zDir, { recursive: true, force: true });
  }
});

test("stripInternalWrapperStderr cleans internal $__ps7_sb frames and orphaned Line | ~~~ artifacts", () => {
  const raw = "Write-Error: \nLine |\n   4 |  . $__ps7_sb\n     |  ~~~~~~~~~~~\n     | harmless test error";
  const cleaned = stripInternalWrapperStderr(raw);
  assert.doesNotMatch(cleaned, /\$__ps7_sb/);
  assert.doesNotMatch(cleaned, /Line\s*\|/);
  assert.doesNotMatch(cleaned, /~{3,}/);
  assert.match(cleaned, /harmless test error/);

  // Orphaned empty Line | + | ~~~ (observed in live test5.md Step 2)
  const orphanRaw = "Write-Error: \nLine |\n     |  ~~~~~~~~~~~\n     | harmless test error";
  const orphanCleaned = stripInternalWrapperStderr(orphanRaw);
  assert.doesNotMatch(orphanCleaned, /Line\s*\|/);
  assert.doesNotMatch(orphanCleaned, /~{3,}/);
  assert.equal(orphanCleaned, "Write-Error: harmless test error");

  // Real user script error frame must stay untouched
  const userFrame = "Write-Error: \nLine |\n   4 |  Write-Error \"boom\"\n     |  ~~~~~~~~~~~~~~~~~~\n     | boom";
  assert.equal(stripInternalWrapperStderr(userFrame), userFrame);
});

test("RC2 Fix 1 hard-kill anti-orphan: abrupt Node host kill (without /T) triggers self-exit in AstParserWorker + default & read-only sessions", async () => {
  const hkDir = await mkdtemp(join(tmpdir(), "ps7-hardkill-"));
  const childScript = `
    const path = require("path");
    const { loadRuntimeConfig } = require(${JSON.stringify(join(process.cwd(), ".test-dist/src/config.js"))});
    const { createPluginRuntime, executeShellExec } = require(${JSON.stringify(join(process.cwd(), ".test-dist/src/toolsProvider.js"))});
    (async () => {
      const workDir = ${JSON.stringify(hkDir)};
      const cfg = loadRuntimeConfig({ env: { POWERSHELL7_EXECUTION_MODE: "default" }, workingDirectory: workDir });
      const roCfg = loadRuntimeConfig({ env: { POWERSHELL7_EXECUTION_MODE: "read-only" }, workingDirectory: workDir });
      const rt = createPluginRuntime(() => cfg, workDir);
      await rt.astWorker.parse("Get-Date");
      const astPid = rt.astWorker.getPid();
      await executeShellExec(rt, cfg, { sessionId: "hk_default", command: "Write-Output 'ok'" });
      await executeShellExec(rt, roCfg, { sessionId: "hk_ro", command: "Get-Date" });
      const sessions = rt.sessionManager.listSessions();
      const defaultPid = sessions.find((s) => s.sessionId === "hk_default")?.pid ?? null;
      const roPid = sessions.find((s) => s.sessionId === "hk_ro")?.pid ?? null;
      process.stdout.write(JSON.stringify({ nodePid: process.pid, astPid, defaultPid, roPid }) + "\\n");
      setInterval(() => {}, 60000);
    })().catch((err) => {
      process.stderr.write(String(err) + "\\n");
      process.exit(1);
    });
  `;

  try {
    const child = spawn(process.execPath, ["-e", childScript], {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });

    const infoLine = await new Promise((resolve, reject) => {
      let out = "";
      let err = "";
      const timer = setTimeout(() => reject(new Error(`Timed out waiting for child PIDs. out=${out} err=${err}`)), 20000);
      child.stdout.on("data", (d) => {
        out += d.toString("utf8");
        const nl = out.indexOf("\n");
        if (nl !== -1) {
          clearTimeout(timer);
          resolve(out.slice(0, nl).trim());
        }
      });
      child.stderr.on("data", (d) => { err += d.toString("utf8"); });
      child.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`Child exited early code=${code} out=${out} err=${err}`));
      });
    });

    const { nodePid, astPid, defaultPid, roPid } = JSON.parse(infoLine);
    assert.ok(astPid > 0 && defaultPid > 0 && roPid > 0, `Expected 3 live pwsh PIDs, got: ${infoLine}`);
    assert.equal(isPidAlive(astPid), true, `astPid ${astPid} should be alive`);
    assert.equal(isPidAlive(defaultPid), true, `defaultPid ${defaultPid} should be alive`);
    assert.equal(isPidAlive(roPid), true, `roPid ${roPid} should be alive`);

    // Hard-kill ONLY the Node host PID (NO /T flag!), simulating TerminateProcess / crash
    if (process.platform === "win32") {
      const killer = spawn("taskkill", ["/PID", String(nodePid), "/F"], { windowsHide: true });
      await new Promise((r) => killer.on("exit", r));
    } else {
      child.kill("SIGKILL");
    }

    // Poll up to 5 seconds for all 3 orphaned pwsh.exe workers to self-terminate
    const deadline = Date.now() + 5000;
    let astAlive = true;
    let defaultAlive = true;
    let roAlive = true;
    while (Date.now() < deadline) {
      astAlive = isPidAlive(astPid);
      defaultAlive = isPidAlive(defaultPid);
      roAlive = isPidAlive(roPid);
      if (!astAlive && !defaultAlive && !roAlive) break;
      await new Promise((r) => setTimeout(r, 150));
    }

    assert.equal(astAlive, false, `Orphan AstParserWorker PID ${astPid} survived hard-kill past 5s!`);
    assert.equal(defaultAlive, false, `Orphan default session PID ${defaultPid} survived hard-kill past 5s!`);
    assert.equal(roAlive, false, `Orphan read-only ConstrainedLanguage session PID ${roPid} survived hard-kill past 5s!`);
  } finally {
    await rm(hkDir, { recursive: true, force: true });
  }
});
