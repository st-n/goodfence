<#
.SYNOPSIS
  Goodfence v0.17.0 Tier B Windows native E2E verification script.
.DESCRIPTION
  Runs an isolated end-to-end check against a built native goodfence.exe across
  cmd, powershell, pwsh, and git-bash hook generation plus setup consent,
  idempotency, hook test, skills install, doctor --install, and rollback.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$BinaryPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Goodfence {
  param(
    [Parameter(Mandatory = $true)]
    [string[]]$ArgsList,
    [int]$ExpectedExit = 0
  )
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $stdout = & $script:ResolvedBin @ArgsList 2>&1
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prevEap
  }
  if ($code -ne $ExpectedExit) {
    throw "goodfence $($ArgsList -join ' ') exited $code (expected $ExpectedExit): $($stdout -join "`n")"
  }
  return ($stdout -join "`n")
}

$script:ResolvedBin = (Resolve-Path -LiteralPath $BinaryPath).Path
$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("gf_win_e2e_" + [System.Guid]::NewGuid().ToString("N"))
$FakeHome = Join-Path $TempRoot "home"
$RepoDir = Join-Path $TempRoot "repo"
$StateDir = Join-Path $FakeHome ".local\state\goodfence"
$CodexDir = Join-Path $FakeHome ".codex"

$SavedEnv = @{}
foreach ($name in @("USERPROFILE", "HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "GOODFENCE_STATE_DIR", "CODEX_HOME", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT")) {
  $SavedEnv[$name] = [System.Environment]::GetEnvironmentVariable($name, "Process")
}

try {
  New-Item -ItemType Directory -Path $FakeHome, $RepoDir, $StateDir, $CodexDir -Force | Out-Null
  $env:USERPROFILE = $FakeHome
  $env:HOME = $FakeHome
  $env:XDG_CONFIG_HOME = Join-Path $FakeHome ".config"
  $env:XDG_STATE_HOME = Join-Path $FakeHome ".local\state"
  $env:XDG_CACHE_HOME = Join-Path $FakeHome ".cache"
  $env:GOODFENCE_STATE_DIR = $StateDir
  $env:CODEX_HOME = $CodexDir
  $env:GIT_CONFIG_NOSYSTEM = "1"
  $env:GIT_CONFIG_GLOBAL = "NUL"
  $env:GIT_TERMINAL_PROMPT = "0"

  # 1. Binary version check from outside repo.
  Push-Location $TempRoot
  try {
    $ver = Invoke-Goodfence -ArgsList @("--version")
    if ($ver -notmatch "goodfence") {
      throw "unexpected --version output: $ver"
    }

    # 2. Shell stop-config checks across cmd, powershell, pwsh, git-bash.
    foreach ($shell in @("cmd", "powershell", "pwsh", "git-bash")) {
      $cfgRaw = Invoke-Goodfence -ArgsList @("hook", "stop-config", "--host", "codex", "--shell", $shell)
      $cfgObj = $cfgRaw | ConvertFrom-Json
      $handler = $cfgObj.hooks.Stop[0].hooks[0]
      if ($handler.timeout -ne 30) {
        throw "codex timeout for shell=$shell expected 30, got $($handler.timeout)"
      }
      if (-not $handler.command) {
        throw "missing command for shell=$shell"
      }
      if ($shell -eq "cmd" -and -not $handler.commandWindows) {
        throw "expected commandWindows for codex on cmd shell"
      }
    }

    # 3. Read-only setup plan preview (must write zero files).
    $HooksJson = Join-Path $CodexDir "hooks.json"
    $planRaw = Invoke-Goodfence -ArgsList @("setup", "--host", "codex", "--json")
    $plan = $planRaw | ConvertFrom-Json
    if (Test-Path -LiteralPath $HooksJson) {
      throw "setup --json must not create $HooksJson"
    }
    $PlanSha = if ($plan.PSObject.Properties["plan_sha256"]) { $plan.plan_sha256 } else { $plan."plan-sha256" }
    if ($PlanSha -notmatch "^[0-9a-f]{64}$") {
      throw "invalid plan_sha256: $PlanSha"
    }

    # 4. Non-TTY apply without --accept-plan must exit 2 and write nothing.
    [void](Invoke-Goodfence -ArgsList @("setup", "--host", "codex", "--apply") -ExpectedExit 2)
    if (Test-Path -LiteralPath $HooksJson) {
      throw "unconsented setup --apply must not write $HooksJson"
    }

    # 5. Apply with matching digest, verify idempotency.
    [void](Invoke-Goodfence -ArgsList @("setup", "--host", "codex", "--apply", "--accept-plan", $PlanSha))
    if (-not (Test-Path -LiteralPath $HooksJson)) {
      throw "setup --apply did not create $HooksJson"
    }
    $firstBytes = [System.IO.File]::ReadAllBytes($HooksJson)
    $plan2Raw = Invoke-Goodfence -ArgsList @("setup", "--host", "codex", "--json")
    $plan2 = $plan2Raw | ConvertFrom-Json
    $Plan2Sha = if ($plan2.PSObject.Properties["plan_sha256"]) { $plan2.plan_sha256 } else { $plan2."plan-sha256" }
    [void](Invoke-Goodfence -ArgsList @("setup", "--host", "codex", "--apply", "--accept-plan", $Plan2Sha))
    $secondBytes = [System.IO.File]::ReadAllBytes($HooksJson)
    if ([System.Convert]::ToBase64String($firstBytes) -ne [System.Convert]::ToBase64String($secondBytes)) {
      throw "second setup --apply was not byte-idempotent"
    }

    # 6. Live transport test, skills install, and doctor --install.
    $hookTestOut = Invoke-Goodfence -ArgsList @("hook", "test", "--host", "codex")
    if ($hookTestOut -notmatch "transport-tested") {
      throw "hook test did not report transport-tested: $hookTestOut"
    }
    [void](Invoke-Goodfence -ArgsList @("skills", "install"))
    [void](Invoke-Goodfence -ArgsList @("doctor", "--install"))

    # 7. Rollback restores original absence.
    $rbPlanRaw = Invoke-Goodfence -ArgsList @("setup", "--host", "codex", "--rollback", "--plan", "--json")
    $rbPlan = $rbPlanRaw | ConvertFrom-Json
    $RbSha = if ($rbPlan.PSObject.Properties["plan_sha256"]) { $rbPlan.plan_sha256 } else { $rbPlan."plan-sha256" }
    [void](Invoke-Goodfence -ArgsList @("setup", "--host", "codex", "--rollback", "--accept-plan", $RbSha))
    if (Test-Path -LiteralPath $HooksJson) {
      throw "setup --rollback should remove originally absent $HooksJson"
    }

    Write-Output "Windows E2E PASSED: $($script:ResolvedBin)"
  }
  finally {
    Pop-Location
  }
}
finally {
  foreach ($entry in $SavedEnv.GetEnumerator()) {
    [System.Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, "Process")
  }
  if (Test-Path -LiteralPath $TempRoot) {
    Remove-Item -LiteralPath $TempRoot -Recurse -Force
  }
}
