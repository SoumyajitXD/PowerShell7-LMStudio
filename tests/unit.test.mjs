import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const { buildSanitizedChildEnv, isWindowsPowerShell5Path, resolvePowerShellExecutable } = require("../.test-dist/src/powershellPath.js");
const { loadRuntimeConfig, resolveEffectiveExecutionMode } = require("../.test-dist/src/config.js");
const { OutputStore, stripAnsi, budgetHeadTail } = require("../.test-dist/src/outputStore.js");
const { redactSecrets, appendAuditLog } = require("../.test-dist/src/audit.js");
const { isPathInsideRoots } = require("../.test-dist/src/security/workspaceGuard.js");

test("env builder deduplicates Path/PATH case-insensitively and preserves non-empty value", () => {
  const { env, strippedKeys } = buildSanitizedChildEnv({
    sourceEnv: {
      Path: "C:\\Tools\\Python;C:\\Program Files\\PowerShell\\7",
      PATH: "",
      PATHEXT: ".EXE;.CMD",
      SystemRoot: "C:\\WINDOWS",
      SESSIONNAME: "Console",
      VIRTUAL_ENV: "C:\\venv",
      OPENAI_API_KEY: "sk-secret1234567890",
      GITHUB_TOKEN: "ghp_secret123456789012345678",
      LMS_PLUGIN_CLIENT_PASSKEY: "abc",
      MY_PASSWORD: "pw",
    },
    platform: "win32",
    pwshPath: "C:\\Program Files\\PowerShell\\7.7.1\\pwsh.exe",
  });

  const pathKeys = Object.keys(env).filter((k) => k.toLowerCase() === "path");
  assert.equal(pathKeys.length, 1, "Must emit exactly one Path/PATH key");
  assert.match(env[pathKeys[0]], /PowerShell\\7\.7\.1/i);
  assert.match(env[pathKeys[0]], /C:\\Tools\\Python/i);
  assert.equal(env.PATHEXT, ".EXE;.CMD");
  assert.equal(env.SystemRoot, "C:\\WINDOWS");
  assert.equal(env.SESSIONNAME, "Console", "Must NOT strip SESSIONNAME");
  assert.equal(env.VIRTUAL_ENV, "C:\\venv", "Must preserve VIRTUAL_ENV");
  assert.equal(env.PYTHONUTF8, "1");
  assert.equal(env.PYTHONIOENCODING, "utf-8");
  assert.equal(env.OPENAI_API_KEY, undefined);
  assert.equal(env.GITHUB_TOKEN, undefined);
  assert.equal(env.LMS_PLUGIN_CLIENT_PASSKEY, undefined);
  assert.equal(env.MY_PASSWORD, undefined);
  assert.ok(strippedKeys.includes("OPENAI_API_KEY"));
  assert.ok(strippedKeys.includes("GITHUB_TOKEN"));
});

test("env builder expands %VAR% references in Windows PATH", () => {
  const { env } = buildSanitizedChildEnv({
    sourceEnv: {
      SystemRoot: "C:\\WINDOWS",
      Path: "%SystemRoot%\\System32;%SystemRoot%",
    },
    platform: "win32",
  });
  assert.match(env.PATH, /C:\\WINDOWS\\System32/i);
});

test("PowerShell 5.x manual path is strictly rejected", async () => {
  assert.equal(isWindowsPowerShell5Path("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"), true);
  assert.equal(isWindowsPowerShell5Path("C:\\Program Files\\PowerShell\\7\\pwsh.exe"), false);

  const res = await resolvePowerShellExecutable({
    mode: "manual",
    manualPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  });
  assert.equal(res.ok, false);
  assert.equal(res.errorKind, "invalid");
  assert.match(res.error, /5\.x/i);
});

test("config enforces turbo double-opt-in and tripwire invariants", () => {
  const downgraded = resolveEffectiveExecutionMode("turbo", false);
  assert.equal(downgraded.effectiveMode, "default");
  assert.equal(downgraded.turboDowngraded, true);

  const confirmed = resolveEffectiveExecutionMode("turbo", true);
  assert.equal(confirmed.effectiveMode, "turbo");
  assert.equal(confirmed.turboDowngraded, false);

  const cfg = loadRuntimeConfig({
    env: {
      POWERSHELL7_EXECUTION_MODE: "turbo",
      POWERSHELL7_CONFIRM_UNSAFE_TURBO: "false",
      POWERSHELL7_MAX_SESSIONS: "99",
    },
    workingDirectory: "C:\\work",
  });
  assert.equal(cfg.executionMode, "turbo");
  assert.equal(cfg.confirmUnsafeTurboMode, false);
  assert.equal(cfg.disableCatastrophicTripwires, false);
  assert.equal(cfg.maxSessions, 6, "maxSessions must clamp to 6");
});

test("OutputStore strips ANSI, budgets head+tail, spills to disk, and paginates/greps", async () => {
  assert.equal(stripAnsi("\u001b[32mhello\u001b[0m"), "hello");
  const lines = Array.from({ length: 400 }, (_, i) => `line-${i + 1}: payload-${i % 7 === 0 ? "NEEDLE" : "normal"}`);
  const big = lines.join("\n");

  const b = budgetHeadTail(big, 2048, "r_test", "stdout");
  assert.equal(b.truncated, true);
  assert.match(b.text, /omitted from stdout/);
  assert.match(b.text, /line-1:/);
  assert.match(b.text, /line-400:/);

  const dir = await mkdtemp(join(tmpdir(), "ps7-out-"));
  try {
    const store = new OutputStore(dir, 5, 1024 * 1024);
    const res = await store.persistAndBudget("r_test1", big, "", 2048, true);
    assert.equal(res.truncated, true);
    assert.ok(res.outputRef?.stdoutPath);

    const slice = await store.readSlice({ runId: "r_test1", stream: "stdout", startLine: 10, maxLines: 5 });
    assert.equal(slice.ok, true);
    assert.equal(slice.returnedLines, 5);
    assert.match(slice.content, /line-10:/);

    const grepped = await store.readSlice({ runId: "r_test1", stream: "stdout", grep: "NEEDLE", maxLines: 10 });
    assert.equal(grepped.ok, true);
    assert.ok(grepped.matchedLines > 10);
    assert.match(grepped.content, /NEEDLE/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("audit logger redacts secrets", async () => {
  const sample = "curl -H 'Authorization: Bearer mySecretToken123' api_key=sk-1234567890abcdef1234 ghp_1234567890abcdefghij";
  const redacted = redactSecrets(sample);
  assert.doesNotMatch(redacted, /mySecretToken123/);
  assert.doesNotMatch(redacted, /sk-1234567890abcdef1234/);
  assert.doesNotMatch(redacted, /ghp_1234567890abcdefghij/);

  const dir = await mkdtemp(join(tmpdir(), "ps7-audit-"));
  const logFile = join(dir, "audit.jsonl");
  try {
    await appendAuditLog(logFile, {
      commandPreview: "echo password=supersecret",
      token: "should-be-hidden",
    });
    const text = await readFile(logFile, "utf8");
    assert.doesNotMatch(text, /supersecret/);
    assert.doesNotMatch(text, /should-be-hidden/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("workspace guard enforces canonical roots and blocks traversal", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ps7-ws-"));
  const sub = join(dir, "sub");
  await writeFile(join(dir, "ok.txt"), "ok");
  try {
    assert.equal(isPathInsideRoots("./ok.txt", dir, [dir]).inside, true);
    assert.equal(isPathInsideRoots("..\\outside.txt", dir, [dir]).inside, false);
    assert.equal(isPathInsideRoots("C:\\Windows\\System32\\cmd.exe", dir, [dir]).inside, false);
    assert.equal(isPathInsideRoots(sub, dir, [dir]).inside, true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("policyData module qualifier splitting and buildSummary hint surfacing", () => {
  const { normalizeCommandName, splitModuleQualifier } = require("../.test-dist/src/security/policyData.js");
  const { buildSummary } = require("../.test-dist/src/toolsProvider.js");
  const { getSensitivePsDrivePrefix } = require("../.test-dist/src/security/workspaceGuard.js");

  assert.deepEqual(splitModuleQualifier("Microsoft.PowerShell.Utility\\Invoke-Expression"), {
    moduleQualifier: "Microsoft.PowerShell.Utility",
    commandBase: "Invoke-Expression",
    isPathQualified: false,
  });
  assert.equal(normalizeCommandName("Microsoft.PowerShell.Utility\\iex"), "Invoke-Expression");
  assert.equal(splitModuleQualifier(".\\evil.ps1").isPathQualified, true);
  assert.equal(splitModuleQualifier("C:\\Windows\\System32\\cmd.exe").isPathQualified, true);

  assert.equal(getSensitivePsDrivePrefix("Env:\\PATH"), "env");
  assert.equal(getSensitivePsDrivePrefix("HKLM:\\Software"), "hklm");
  assert.equal(getSensitivePsDrivePrefix("Function:\\evil"), "function");
  assert.equal(getSensitivePsDrivePrefix(".\\local.txt"), undefined);

  const summary = buildSummary({
    ok: false,
    status: "policy_blocked",
    runId: "r_1",
    sessionId: "default",
    cwd: "C:\\work",
    exitCode: null,
    durationMs: 12,
    stdout: "",
    stderr: "",
    truncated: false,
    policy: {
      mode: "default",
      decision: "block",
      reason: "Unrecognized command 'diagnose_powershell7'.",
      hints: ["'diagnose_powershell7' is an LM Studio tool, not a PowerShell cmdlet. Call the 'diagnose_powershell7' tool directly."],
    },
  });
  assert.match(summary, /Hint: 'diagnose_powershell7' is an LM Studio tool/);
});
