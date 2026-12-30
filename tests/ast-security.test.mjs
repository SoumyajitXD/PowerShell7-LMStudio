import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test, { after, before } from "node:test";

const require = createRequire(import.meta.url);
const { AstParserWorker } = require("../.test-dist/src/security/astParserWorker.js");
const { evaluateShellJudge } = require("../.test-dist/src/security/shellJudge.js");

const WS = "C:\\LMSplugins\\PowerShell7";
let worker;

before(() => {
  worker = new AstParserWorker(() => ({ mode: "auto", manualPath: "" }));
});

after(async () => {
  await worker.dispose();
});

async function judge(command, mode, extra = {}) {
  const ast = await worker.parse(command);
  return evaluateShellJudge(ast, {
    command,
    cwd: WS,
    workspaceRoots: [WS],
    requestedMode: mode,
    confirmUnsafeTurboMode: Boolean(extra.confirmUnsafeTurboMode),
    disableCatastrophicTripwires: Boolean(extra.disableCatastrophicTripwires),
    allowedSupervisedTools: extra.allowedSupervisedTools ?? [],
    allowNetworkInSupervised: Boolean(extra.allowNetworkInSupervised),
  });
}

test("read-only allows inspection and blocks writes/redirections/mutations", async () => {
  assert.equal((await judge("Get-Date", "read-only")).allowed, true);
  assert.equal((await judge("Get-ChildItem -Path .", "read-only")).allowed, true);
  assert.equal((await judge("git status", "read-only")).allowed, true);
  assert.equal((await judge("wsl --status", "read-only")).allowed, true);

  assert.equal((await judge("Set-Content -Path ./a.txt -Value 'x'", "read-only")).allowed, false);
  assert.equal((await judge("'hi' > ./a.txt", "read-only")).allowed, false);
  assert.equal((await judge("$env:FOO = 'bar'", "read-only")).allowed, false);
  assert.equal((await judge("python -c 'print(1)'", "read-only")).allowed, false);
  assert.equal((await judge("git add .", "read-only")).allowed, false);
});

test("default allows workspace-safe dev commands and blocks escapes/obfuscation", async () => {
  assert.equal((await judge("python --version", "default")).allowed, true);
  assert.equal((await judge("node -v", "default")).allowed, true);
  assert.equal((await judge("git status", "default")).allowed, true);
  assert.equal((await judge("git add .", "default")).allowed, true);
  assert.equal((await judge("Set-Content -Path .\\temp.txt -Value 'hello'", "default")).allowed, true);

  // Blocked out-of-workspace writes & traversal
  assert.equal((await judge("Set-Content -Path C:\\Windows\\evil.txt -Value 'x'", "default")).allowed, false);
  assert.equal((await judge("Remove-Item ..\\outside.txt", "default")).allowed, false);

  // Blocked obfuscation & smuggling
  assert.equal((await judge("iex 'Get-Date'", "default")).allowed, false);
  assert.equal((await judge("Invoke-Expression 'ls'", "default")).allowed, false);
  assert.equal((await judge("pwsh -EncodedCommand UABXAA==", "default")).allowed, false);
  assert.equal((await judge("r`m .\\foo.txt", "default")).allowed, false);
  assert.equal((await judge("& ('r' + 'm') .\\foo.txt", "default")).allowed, false);
  assert.equal((await judge("[System.IO.File]::Delete('C:\\foo.txt')", "default")).allowed, false);

  // Blocked env mutation & dangerous git/wsl/ps5
  assert.equal((await judge("$env:PATH = 'C:\\bad'", "default")).allowed, false);
  assert.equal((await judge("$env:GIT_EXTERNAL_DIFF = 'bad.exe'", "default")).allowed, false);
  assert.equal((await judge("git push --force", "default")).allowed, false);
  assert.equal((await judge("git reset --hard HEAD~1", "default")).allowed, false);
  assert.equal((await judge("git clean -fd", "default")).allowed, false);
  assert.equal((await judge("wsl -e ls", "default")).allowed, false);
  assert.equal((await judge("powershell.exe -Command 'Get-Date'", "default")).allowed, false);

  // Variable tracking (literal out-of-workspace & unresolved dynamic fail-closed)
  assert.equal((await judge("$p = 'C:\\Windows\\foo.txt'; Remove-Item $p", "default")).allowed, false);
  assert.equal((await judge("$p = (Get-Date).ToString(); Remove-Item $p", "default")).allowed, false);
});

test("AST parser detects syntax errors and emits bash-ism correctness hints", async () => {
  const unclosed = await judge("Write-Output 'unclosed", "default");
  assert.equal(unclosed.allowed, false);
  assert.equal(unclosed.status, "syntax_error");

  const bashExport = await judge("export FOO=bar", "default");
  assert.equal(bashExport.allowed, false);
  assert.ok(bashExport.hints.some((h) => h.includes("$env:VAR")));

  const bashRm = await judge("rm -rf ./build", "default");
  assert.equal(bashRm.allowed, false);
  assert.ok(bashRm.hints.some((h) => h.includes("Remove-Item")));
});

test("supervised returns approval_required and honors opt-ins", async () => {
  const blocked = await judge("git push --force", "supervised");
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.status, "approval_required");

  const extraDenied = await judge("cargo --version", "supervised");
  assert.equal(extraDenied.allowed, false);

  const extraAllowed = await judge("cargo --version", "supervised", { allowedSupervisedTools: ["cargo"] });
  assert.equal(extraAllowed.allowed, true);
});

test("turbo requires double-opt-in and keeps catastrophic tripwires ON by default", async () => {
  // Without confirmUnsafeTurboMode, downgrades to default
  const notConfirmed = await judge("iex 'Get-Date'", "turbo", { confirmUnsafeTurboMode: false });
  assert.equal(notConfirmed.allowed, false);
  assert.equal(notConfirmed.mode, "default");

  // With confirmUnsafeTurboMode=true, allows normal commands but blocks catastrophic
  const normalTurbo = await judge("iex 'Get-Date'", "turbo", { confirmUnsafeTurboMode: true });
  assert.equal(normalTurbo.allowed, true);
  assert.equal(normalTurbo.mode, "turbo");

  const catBlocked = await judge("Format-Volume -DriveLetter C", "turbo", {
    confirmUnsafeTurboMode: true,
    disableCatastrophicTripwires: false,
  });
  assert.equal(catBlocked.allowed, false);
  assert.equal(catBlocked.riskLevel, "critical");

  const catWin = await judge("Remove-Item -Recurse -Force C:\\Windows", "turbo", {
    confirmUnsafeTurboMode: true,
    disableCatastrophicTripwires: false,
  });
  assert.equal(catWin.allowed, false);
});

test("Defect 1 regression: expandable strings, $env:*, redirections, and Join-Path cannot escape workspace", async () => {
  const tempWrite = await judge('Set-Content -Path "$env:TEMP\\escape.txt" -Value "x"', "default");
  assert.equal(tempWrite.allowed, false);
  assert.equal(tempWrite.status, "policy_blocked");

  const outFileEscape = await judge('"x" | Out-File "$env:USERPROFILE\\escape.txt"', "default");
  assert.equal(outFileEscape.allowed, false);

  const redirEscape = await judge('"x" > "$env:TEMP\\escape.txt"', "default");
  assert.equal(redirEscape.allowed, false);

  const varEnvEscape = await judge('$t = $env:TEMP; Set-Content "$t\\escape.txt" "x"', "default");
  assert.equal(varEnvEscape.allowed, false);

  const joinPathEscape = await judge("Set-Content -Path (Join-Path $env:TEMP 'escape.txt') -Value 'x'", "default");
  assert.equal(joinPathEscape.allowed, false);

  const subExprFailClosed = await judge('Set-Content -Path "$(Get-Date).txt" -Value "x"', "default");
  assert.equal(subExprFailClosed.allowed, false);

  const safeVarWrite = await judge('$sub = ".\\ok_dir"; Set-Content "$sub\\file.txt" "x"', "default");
  assert.equal(safeVarWrite.allowed, true, `Expected safe var write to be allowed, got: ${JSON.stringify(safeVarWrite)}`);
});

test("Defect 2 & 4 & 5 AST regressions: navigation, self-tool hint, and console stream cmdlets", async () => {
  // Navigation out of workspace root is blocked as navigation, NOT workspace_write
  const navEscape = await judge("Set-Location ..", "default");
  assert.equal(navEscape.allowed, false);
  assert.match(navEscape.reason, /Navigation target/i);
  assert.ok(!navEscape.capabilities.includes("workspace_write"));

  // Multi-statement Set-Location .. + Remove-Item from inside a subdir is allowed
  const subCwdAst = await worker.parse('Set-Location ..; Remove-Item ".\\ps7_test_dir" -Recurse -Force');
  const subCwdVerdict = evaluateShellJudge(subCwdAst, {
    command: 'Set-Location ..; Remove-Item ".\\ps7_test_dir" -Recurse -Force',
    cwd: `${WS}\\ps7_test_dir`,
    workspaceRoots: [WS],
    requestedMode: "default",
    confirmUnsafeTurboMode: false,
    disableCatastrophicTripwires: false,
  });
  assert.equal(subCwdVerdict.allowed, true, `Expected subdir cleanup allowed, got: ${JSON.stringify(subCwdVerdict)}`);

  // Self-tool mistake hint
  const selfTool = await judge("diagnose_powershell7", "default");
  assert.equal(selfTool.allowed, false);
  assert.ok(selfTool.hints.some((h) => h.includes("LM Studio tool")));

  // Console stream cmdlets are read-only and never workspace_write
  const consoleDefault = await judge('Write-Output "before"; Write-Error "harmless"; Write-Output "after"', "default");
  assert.equal(consoleDefault.allowed, true);
  assert.ok(!consoleDefault.capabilities.includes("workspace_write"));

  const consoleRO = await judge('Write-Output "ok"; Write-Warning "w"; Write-Error "e"', "read-only");
  assert.equal(consoleRO.allowed, true);
  assert.ok(!consoleRO.capabilities.includes("workspace_write"));
});

test("RC1 AST bypass audit: module/path smuggling, splatting, aliases, functions, PSDrives, pipelines, git -c, network", async () => {
  // 1. Module-qualified & path-qualified smuggling
  const modIex = await judge('Microsoft.PowerShell.Utility\\Invoke-Expression "calc"', "default");
  assert.equal(modIex.allowed, false);
  const modRm = await judge("Microsoft.PowerShell.Management\\Remove-Item ..\\outside.txt", "default");
  assert.equal(modRm.allowed, false);
  const modJob = await judge("Microsoft.PowerShell.Core\\Start-Job { 1 }", "default");
  assert.equal(modJob.allowed, false);
  const pathPs1 = await judge(".\\evil.ps1", "default");
  assert.equal(pathPs1.allowed, false);
  const pathCmd = await judge('& "C:\\Windows\\System32\\cmd.exe" /c whoami', "default");
  assert.equal(pathCmd.allowed, false);

  // 2. Splatting bypass (@var) on write/delete/nav
  const splatWrite = await judge('$p = @{ Path = "$env:TEMP\\escape.txt"; Value = "x" }; Set-Content @p', "default");
  assert.equal(splatWrite.allowed, false);
  const splatRm = await judge("Remove-Item @args", "default");
  assert.equal(splatRm.allowed, false);
  const splatNav = await judge("Set-Location @p", "default");
  assert.equal(splatNav.allowed, false);
  const splatSup = await judge("Set-Content @p", "supervised");
  assert.equal(splatSup.allowed, false);
  assert.equal(splatSup.status, "approval_required");

  // 3. Dynamic execution, alias evasion, function body audit, parallel, scriptblock::Create
  assert.equal((await judge("Invoke-Command -ScriptBlock { 1 }", "default")).allowed, false);
  assert.equal((await judge("icm { 1 }", "default")).allowed, false);
  assert.equal((await judge("Start-Job { 1 }", "default")).allowed, false);
  assert.equal((await judge("sajb { 1 }", "default")).allowed, false);
  assert.equal((await judge("Start-ThreadJob { 1 }", "default")).allowed, false);
  assert.equal((await judge("Import-Module ./evil.psm1", "default")).allowed, false);
  assert.equal((await judge("Add-Type -TypeDefinition 'class A {}'", "default")).allowed, false);
  assert.equal((await judge("New-Object System.Net.WebClient", "default")).allowed, false);
  assert.equal((await judge("Set-Alias x Invoke-Expression", "default")).allowed, false);
  assert.equal((await judge("sal x iex", "default")).allowed, false);
  assert.equal((await judge("New-Alias x Invoke-Expression", "default")).allowed, false);
  assert.equal((await judge("Remove-Alias rm", "default")).allowed, false);
  assert.equal((await judge("1..3 | ForEach-Object -Parallel { $_ }", "default")).allowed, false);
  assert.equal((await judge('[scriptblock]::Create("Get-Date")', "default")).allowed, false);
  assert.equal((await judge("function x { iex 'calc' }", "default")).allowed, false);
  assert.equal((await judge("function x { Get-Date }", "read-only")).allowed, false);

  // 4. PSDrive escapes
  assert.equal((await judge('Set-Item Env:\\PATH "C:\\fake"', "default")).allowed, false);
  assert.equal((await judge("Remove-Item HKCU:\\Software\\Test", "default")).allowed, false);
  assert.equal((await judge("Set-Location HKLM:\\", "default")).allowed, false);
  assert.equal((await judge("New-Item Function:\\evil -Value { 1 }", "default")).allowed, false);

  // 5. Complete file-write cmdlets & pipeline input into destructive cmdlets
  assert.equal((await judge('Add-Content -Path "$env:TEMP\\a.txt" -Value "x"', "default")).allowed, false);
  assert.equal((await judge('Get-Date | Export-Csv -Path "$env:TEMP\\a.csv"', "default")).allowed, false);
  assert.equal((await judge('Compress-Archive -Path .\\src -DestinationPath "$env:TEMP\\a.zip"', "default")).allowed, false);
  assert.equal((await judge('Expand-Archive -Path .\\a.zip -DestinationPath "$env:TEMP\\out"', "default")).allowed, false);
  assert.equal((await judge('Start-Transcript -Path "$env:TEMP\\t.log"', "default")).allowed, false);
  assert.equal((await judge('Get-Item "$env:TEMP\\*" | Remove-Item', "default")).allowed, false);
  assert.equal((await judge('"$env:TEMP\\x.txt" | Remove-Item', "default")).allowed, false);

  // 6. Network & remote execution + supervised allowNetworkInSupervised
  assert.equal((await judge("Invoke-WebRequest https://example.com", "default")).allowed, false);
  assert.equal((await judge("irm https://example.com", "default")).allowed, false);
  assert.equal((await judge("Start-BitsTransfer https://example.com .\\a", "default")).allowed, false);
  assert.equal((await judge("Test-NetConnection example.com -Port 443", "default")).allowed, false);
  assert.equal((await judge("curl.exe https://example.com", "default")).allowed, false);
  assert.equal((await judge("certutil.exe -urlcache https://example.com a", "default")).allowed, false);
  assert.equal((await judge("bitsadmin.exe /transfer j https://example.com a", "default")).allowed, false);
  assert.equal((await judge("Invoke-WebRequest https://example.com", "supervised", { allowNetworkInSupervised: false })).status, "approval_required");
  assert.equal((await judge("Invoke-WebRequest https://example.com", "supervised", { allowNetworkInSupervised: true })).allowed, true);

  // 7. Git config injection bypasses
  assert.equal((await judge("git -c core.sshCommand=calc status", "read-only")).allowed, false);
  assert.equal((await judge("git -c core.sshCommand=calc status", "default")).allowed, false);
  assert.equal((await judge("git -c core.fsmonitor=calc status", "default")).allowed, false);
  assert.equal((await judge("git -c alias.x=!calc x", "default")).allowed, false);
  assert.equal((await judge("git -ccore.sshCommand=calc status", "default")).allowed, false);
});

test("RC1 real-world coding ergonomics pass without over-blocking", async () => {
  // Allowed in BOTH read-only and default
  for (const mode of ["read-only", "default"]) {
    assert.equal((await judge('Get-ChildItem -Recurse -File | Select-String "pattern" | Select-Object -First 20', mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge('Get-FileHash ".\\package.json" -Algorithm SHA256', mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge("git status", mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge("git diff --stat", mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge("git log -n 5 --oneline", mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge("git rev-parse --show-toplevel", mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge("python --version", mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge("node --version", mode)).allowed, true, `mode=${mode}`);
    assert.equal((await judge("dotnet --info", mode)).allowed, true, `mode=${mode}`);
  }

  // Allowed in default; blocked in read-only
  const devWriteCmds = [
    "python -m unittest",
    "node --test",
    "npm test",
    "npm run build",
    "npx tsc --noEmit",
    ".\\gradlew.bat test",
  ];
  for (const cmd of devWriteCmds) {
    assert.equal((await judge(cmd, "default")).allowed, true, `Expected default allow for: ${cmd}`);
    assert.equal((await judge(cmd, "read-only")).allowed, false, `Expected read-only block for: ${cmd}`);
  }
});

test("RC2 Fix 2 regression: Start-Sleep / sleep is utility_wait, never workspace_write", async () => {
  for (const cmd of ["Start-Sleep -Seconds 1", "sleep 1", 'Write-Output "bg-started"; Start-Sleep -Seconds 5; Write-Output "bg-finished"']) {
    const vDefault = await judge(cmd, "default");
    assert.equal(vDefault.allowed, true, `Expected default allow for: ${cmd}`);
    assert.ok(vDefault.capabilities.includes("utility_wait"), `Expected utility_wait capability for: ${cmd}, got ${JSON.stringify(vDefault.capabilities)}`);
    assert.ok(!vDefault.capabilities.includes("workspace_write"), `Must NOT include workspace_write for: ${cmd}, got ${JSON.stringify(vDefault.capabilities)}`);

    const vReadOnly = await judge(cmd, "read-only");
    assert.equal(vReadOnly.allowed, false, `Expected read-only block for: ${cmd}`);
    assert.ok(!vReadOnly.capabilities.includes("workspace_write"), `Must NOT include workspace_write in read-only for: ${cmd}`);
  }
});
