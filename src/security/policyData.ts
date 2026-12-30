export const PS_ALIAS_MAP: Record<string, string> = {
  // Filesystem / read
  cat: "Get-Content",
  gc: "Get-Content",
  type: "Get-Content",
  ls: "Get-ChildItem",
  dir: "Get-ChildItem",
  gci: "Get-ChildItem",
  gi: "Get-Item",
  gp: "Get-ItemProperty",
  gl: "Get-Location",
  pwd: "Get-Location",
  sls: "Select-String",
  // Filesystem / write & delete
  rm: "Remove-Item",
  del: "Remove-Item",
  erase: "Remove-Item",
  rd: "Remove-Item",
  rmdir: "Remove-Item",
  ri: "Remove-Item",
  cp: "Copy-Item",
  copy: "Copy-Item",
  cpi: "Copy-Item",
  mv: "Move-Item",
  move: "Move-Item",
  mi: "Move-Item",
  ren: "Rename-Item",
  rni: "Rename-Item",
  ni: "New-Item",
  md: "mkdir",
  sc: "Set-Content",
  ac: "Add-Content",
  clc: "Clear-Content",
  sp: "Set-ItemProperty",
  rp: "Remove-ItemProperty",
  si: "Set-Item",
  // Navigation
  cd: "Set-Location",
  chdir: "Set-Location",
  sl: "Set-Location",
  pushd: "Push-Location",
  popd: "Pop-Location",
  // Execution / network / dangerous
  iex: "Invoke-Expression",
  icm: "Invoke-Command",
  irm: "Invoke-RestMethod",
  iwr: "Invoke-WebRequest",
  curl: "Invoke-WebRequest",
  wget: "Invoke-WebRequest",
  saps: "Start-Process",
  start: "Start-Process",
  sajb: "Start-Job",
  sal: "Set-Alias",
  nal: "New-Alias",
  ipmo: "Import-Module",
  // Process / inspection
  ps: "Get-Process",
  gps: "Get-Process",
  kill: "Stop-Process",
  spps: "Stop-Process",
  gcm: "Get-Command",
  gm: "Get-Member",
  gv: "Get-Variable",
  sv: "Set-Variable",
  rv: "Remove-Variable",
  gsv: "Get-Service",
  sasv: "Start-Service",
  spsv: "Stop-Service",
  rsv: "Restart-Service",
  gal: "Get-Alias",
  gmo: "Get-Module",
  // Output / pipeline helpers
  echo: "Write-Output",
  write: "Write-Output",
  "%": "ForEach-Object",
  foreach: "ForEach-Object",
  "?": "Where-Object",
  where: "Where-Object",
  ft: "Format-Table",
  fl: "Format-List",
  fw: "Format-Wide",
  sort: "Sort-Object",
  select: "Select-Object",
  group: "Group-Object",
  measure: "Measure-Object",
  compare: "Compare-Object",
  diff: "Compare-Object",
  tee: "Tee-Object",
  ogv: "Out-GridView",
  cls: "Clear-Host",
  clear: "Clear-Host",
  man: "Get-Help",
  help: "Get-Help",
  h: "Get-History",
  ghy: "Get-History",
  sleep: "Start-Sleep",
};

/**
 * Extract an explicit PowerShell module qualifier if present (e.g.
 * `Microsoft.PowerShell.Utility\Invoke-Expression` -> { module: 'Microsoft.PowerShell.Utility', cmdName: 'Invoke-Expression' }).
 * Does NOT match drive-letter paths (`C:\...`), relative paths (`.\...`), or UNC paths (`\\...`).
 */
export function splitModuleQualifier(raw: string): { moduleQualifier?: string; commandBase: string; isPathQualified: boolean } {
  const trimmed = raw.trim();
  const isDriveOrUncOrRel =
    /^[a-zA-Z]:[\\/]/.test(trimmed) ||
    trimmed.startsWith(".\\") ||
    trimmed.startsWith("./") ||
    trimmed.startsWith("..\\") ||
    trimmed.startsWith("../") ||
    trimmed.startsWith("\\\\") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/") ||
    trimmed.startsWith("\\");

  if (isDriveOrUncOrRel) {
    return { commandBase: trimmed, isPathQualified: true };
  }

  const modMatch = trimmed.match(/^([a-zA-Z0-9._-]+)\\([^\\/]+)$/);
  if (modMatch) {
    return {
      moduleQualifier: modMatch[1],
      commandBase: modMatch[2],
      isPathQualified: false,
    };
  }

  if (trimmed.includes("\\") || trimmed.includes("/")) {
    return { commandBase: trimmed, isPathQualified: true };
  }

  return { commandBase: trimmed, isPathQualified: false };
}

export function normalizeCommandName(raw: string): string {
  const { commandBase, isPathQualified } = splitModuleQualifier(raw);
  if (isPathQualified) {
    return commandBase.trim();
  }
  const trimmed = commandBase.trim().replace(/\.exe$/i, "");
  const lower = trimmed.toLowerCase();
  return PS_ALIAS_MAP[lower] ?? trimmed;
}

export const READ_ONLY_CMDLETS = new Set(
  [
    "Get-Date",
    "Get-Location",
    "Get-ChildItem",
    "Get-Item",
    "Get-ItemProperty",
    "Get-Content",
    "Select-String",
    "Select-Object",
    "Where-Object",
    "ForEach-Object",
    "Sort-Object",
    "Group-Object",
    "Measure-Object",
    "Compare-Object",
    "Format-Table",
    "Format-List",
    "Format-Wide",
    "Format-Hex",
    "Out-String",
    "Out-Null",
    "ConvertTo-Json",
    "ConvertFrom-Json",
    "ConvertTo-Csv",
    "ConvertFrom-Csv",
    "Write-Output",
    "Write-Host",
    "Write-Information",
    "Write-Warning",
    "Write-Error",
    "Write-Verbose",
    "Write-Debug",
    "Get-Command",
    "Get-Help",
    "Get-Member",
    "Get-Alias",
    "Get-Module",
    "Get-Process",
    "Get-Service",
    "Get-Variable",
    "Get-PSDrive",
    "Get-Host",
    "Get-Culture",
    "Get-TimeZone",
    "Get-FileHash",
    "Get-Acl",
    "Test-Path",
    "Resolve-Path",
    "Split-Path",
    "Join-Path",
    "Get-ComputerInfo",
    "Get-NetIPAddress",
    "Get-NetTCPConnection",
    "Get-CimInstance",
    "Get-History",
    "Get-Error",
    "hostname",
    "whoami",
    "ver",
    "findstr",
    "where.exe",
    "rg",
    "fd",
    "tree",
    "echo",
  ].map((s) => s.toLowerCase()),
);

export const NAVIGATION_CMDLETS = new Set(
  [
    "Set-Location",
    "Push-Location",
    "Pop-Location",
  ].map((s) => s.toLowerCase()),
);

export const WORKSPACE_WRITE_CMDLETS = new Set(
  [
    "New-Item",
    "mkdir",
    "Set-Content",
    "Add-Content",
    "Out-File",
    "Copy-Item",
    "Move-Item",
    "Rename-Item",
    "Remove-Item",
    "Clear-Content",
    "Set-Item",
    "Tee-Object",
    "Export-Csv",
    "Export-Clixml",
    "Export-Json",
    "Compress-Archive",
    "Expand-Archive",
    "Start-Transcript",
    "Stop-Transcript",
    "Set-Variable",
    "Remove-Variable",
    "New-Variable",
  ].map((s) => s.toLowerCase()),
);

export const UTILITY_WAIT_CMDLETS = new Set(
  [
    "Start-Sleep",
  ].map((s) => s.toLowerCase()),
);

export const NETWORK_CMDLETS = new Set(
  [
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "Start-BitsTransfer",
    "Test-NetConnection",
  ].map((s) => s.toLowerCase()),
);

export const ALWAYS_HIGH_RISK_CMDLETS = new Set(
  [
    "Invoke-Expression",
    "Invoke-Command",
    "Enter-PSSession",
    "New-PSSession",
    "Start-Job",
    "Start-ThreadJob",
    "Register-ScheduledJob",
    "New-Object",
    "Set-Alias",
    "New-Alias",
    "Remove-Alias",
    "Start-Service",
    "Stop-Service",
    "Restart-Service",
    "Set-Service",
    "New-Service",
    "Remove-Service",
    "New-ScheduledTask",
    "Register-ScheduledTask",
    "Unregister-ScheduledTask",
    "New-NetFirewallRule",
    "Set-NetFirewallRule",
    "Remove-NetFirewallRule",
    "Set-ExecutionPolicy",
    "Add-Type",
    "Import-Module",
    "Install-Module",
    "Install-Package",
    "Uninstall-Package",
    "Set-ItemProperty",
    "New-ItemProperty",
    "Remove-ItemProperty",
    "Stop-Computer",
    "Restart-Computer",
    "Format-Volume",
    "Clear-Disk",
    "Remove-Partition",
    "Initialize-Disk",
    "Set-Disk",
    "bcdedit",
    "diskpart",
    "reg",
    "regedit",
    "sc",
    "netsh",
    "schtasks",
    "takeown",
    "icacls",
    "cipher",
    "vssadmin",
    "wmic",
    "sfc",
    "dism",
    "Set-LocalUser",
    "New-LocalUser",
    "Remove-LocalUser",
    "Add-LocalGroupMember",
    "Remove-LocalGroupMember",
    "Set-MpPreference",
    "Add-MpPreference",
    "Start-Process",
    "Stop-Process",
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "Start-BitsTransfer",
    "Test-NetConnection",
  ].map((s) => s.toLowerCase()),
);

export const SHELL_ESCAPE_EXECUTABLES = new Set([
  "cmd",
  "powershell",
  "pwsh",
  "bash",
  "sh",
  "zsh",
  "wsl",
  "mshta",
  "rundll32",
  "regsvr32",
  "cscript",
  "wscript",
  "certutil",
  "bitsadmin",
]);

export const SENSITIVE_PS_DRIVES = new Set([
  "env",
  "hklm",
  "hkcu",
  "hkcr",
  "hku",
  "hkcc",
  "cert",
  "alias",
  "function",
  "variable",
  "wsman",
]);

export const DANGEROUS_ENV_VARS = new Set([
  "PATH",
  "PATHEXT",
  "COMSPEC",
  "SYSTEMROOT",
  "WINDIR",
  "PSMODULEPATH",
  "GIT_EXTERNAL_DIFF",
  "GIT_SSH_COMMAND",
  "GIT_CONFIG_GLOBAL",
  "GIT_CONFIG_SYSTEM",
  "GIT_EXEC_PATH",
  "NODE_OPTIONS",
  "PYTHONSTARTUP",
  "PYTHONPATH",
  "PYTHONHOME",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
]);

export const READ_ONLY_GIT_SUBCOMMANDS = new Set([
  "status",
  "diff",
  "log",
  "show",
  "rev-parse",
  "ls-files",
  "grep",
  "describe",
  "tag",
  "shortlog",
  "blame",
  "cat-file",
  "branch",
  "remote",
  "config",
  "version",
  "--version",
]);

export const WORKSPACE_WRITE_GIT_SUBCOMMANDS = new Set([
  "add",
  "commit",
  "switch",
  "checkout",
  "restore",
  "stash",
  "apply",
  "merge",
  "cherry-pick",
  "init",
  "mv",
  "rm",
]);

export const DANGEROUS_GIT_SUBCOMMANDS = new Set([
  "filter-branch",
  "gc",
  "fsck",
  "prune",
  "reflog",
  "update-ref",
  "push",
]);

export const CATASTROPHIC_PATTERNS: Array<{ pattern: RegExp; reason: string }> = [
  { pattern: /\b(format-volume|clear-disk|remove-partition|initialize-disk|diskpart|bcdedit)\b/i, reason: "Disk/boot destruction command" },
  { pattern: /\bremove-item\b[\s\S]*\b([a-z]:\\windows|[a-z]:\\program files|[a-z]:\\system volume information)\b/i, reason: "Targets critical Windows system directory" },
  { pattern: /\b(rm|del|rd|rmdir|remove-item)\b[\s\S]*(-recurse|-r|\/s)[\s\S]*(['"]?[a-z]:\\['"]?(\s|$)|\$env:userprofile\b['"]?(\s|$)|\$home\b['"]?(\s|$))/i, reason: "Recursive deletion targeting drive root or user profile" },
  { pattern: /\b(stop-computer|restart-computer|shutdown\s+\/[sr])/i, reason: "System shutdown/restart command" },
  { pattern: /\bformat\s+[a-z]:/i, reason: "Drive format command" },
];

export function detectBashisms(command: string): string[] {
  const hints: string[] = [];
  if (/^\s*export\s+[A-Za-z_][A-Za-z0-9_]*=/m.test(command)) {
    hints.push("Bash 'export VAR=val' detected; in PowerShell 7 use `$env:VAR = 'val'`.");
  }
  if (/\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r/i.test(command)) {
    hints.push("Bash 'rm -rf' detected; in PowerShell 7 use `Remove-Item -Recurse -Force -LiteralPath <path>`.");
  }
  if (/\b(head|tail)\s+-n\s*\d+/i.test(command)) {
    hints.push("Bash 'head/tail -n' detected; in PowerShell 7 use `Select-Object -First N` or `Select-Object -Last N`.");
  }
  if (/\btouch\s+\S+/i.test(command)) {
    hints.push("Bash 'touch' detected; in PowerShell 7 use `New-Item -ItemType File -Path <path> -Force`.");
  }
  if (/\bgrep\s+/i.test(command) && !/\brg\s+/i.test(command)) {
    hints.push("Bash 'grep' detected; in PowerShell 7 use `Select-String` or `rg`.");
  }
  if (/\bcat\s*<<\s*['"]?\w+/i.test(command)) {
    hints.push("Bash heredoc detected; in PowerShell 7 use a here-string `@' ... '@`.");
  }
  if (/\bsudo\s+/i.test(command)) {
    hints.push("Unix 'sudo' is not supported here and elevation is blocked in safe modes.");
  }
  return hints;
}
