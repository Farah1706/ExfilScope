<#
.SYNOPSIS
  Runs the ExfilScope tests and prints one line per suite.

.DESCRIPTION
  Without options it runs the quick checks (about one minute): the core unit tests and the
  agent tests. -Full also runs the real HTTP/HTTPS integration tests, the agent supervisor and
  the website tests (about 20 minutes). Results are kept under artifacts\tests-<time>\.
  The Docker deployment test is not included; see docs\SETUP.md.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\run-tests.ps1
  powershell -ExecutionPolicy Bypass -File scripts\run-tests.ps1 -Full
#>
param([switch]$Full)

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Core = ".venv\Scripts\python.exe"
$Agent = ".venv-agent\Scripts\python.exe"
if (-not (Test-Path $Core)) {
    Write-Host "ExfilScope is not installed yet. Double-click Start-ExfilScope.cmd once first." -ForegroundColor Red
    exit 1
}
$env:PYTHONUTF8 = "1"
$Out = "artifacts\tests-" + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
New-Item -ItemType Directory -Force $Out | Out-Null
$Results = @()

function Invoke-Suite([string]$Name, [string]$Exe, [string[]]$Arguments) {
    if (-not (Test-Path $Exe)) {
        $script:Results += [pscustomobject]@{ Suite = $Name; Result = "skipped (environment missing)" }
        return
    }
    Write-Host "Running: $Name" -ForegroundColor White
    $log = Join-Path $Out (($Name -replace '[^A-Za-z0-9]+', '-').ToLower() + ".log")
    & $Exe @Arguments *> $log
    $summary = (Get-Content $log | Where-Object { $_ -match '(passed|failed|^OK|^FAILED \()' } | Select-Object -Last 1)
    $state = if ($LASTEXITCODE -eq 0) { "passed" } else { "FAILED" }
    $script:Results += [pscustomobject]@{ Suite = $Name; Result = "$state  $summary" }
}

$Deselect = "--deselect", "tests/test_isolation.py::test_docker_deployment_validation"
if ($Full) {
    Invoke-Suite "Core (with real HTTP/HTTPS)" $Core (@("-m", "pytest", "-q", "-p", "no:cacheprovider", "tests", "--basetemp", "$Out\core") + $Deselect)
} else {
    Invoke-Suite "Core unit tests" $Core @("-m", "pytest", "-q", "-p", "no:cacheprovider", "tests", "-m", "not integration", "--basetemp", "$Out\unit")
}
Invoke-Suite "Agent" $Agent @("-m", "unittest", "agent.tests.test_agent")
if ($Full) {
    Invoke-Suite "Agent supervisor" $Core @("-m", "unittest", "agent.tests.test_supervisor")
    Invoke-Suite "Website" $Core @("-m", "pytest", "-q", "-p", "no:cacheprovider", "webapp/tests", "--basetemp", "$Out\web")
}

Write-Host ""
$Results | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "Logs: $Out"
if ($Results.Result -match "FAILED") { exit 1 }
