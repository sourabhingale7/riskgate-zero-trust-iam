<#
.SYNOPSIS
    Proves the engine lamp tracks the engine, rather than sampling it once.

.DESCRIPTION
    The defect this covers: RefreshEngineStatusAsync ran only from the window's
    Loaded event, so the lamp reported whatever was true in that instant and then
    stayed wrong. A container that restarted underneath a running client -- or a
    client opened while the stack was still coming up -- left "Policy Engine: NOT
    reachable ... start the stack" on screen against an engine that was up and
    answering on the very port named in the message.

    It reproduces exactly that: stop the engine, launch the client so it starts in
    the failed state, then bring the engine back and assert the lamp recovers on
    its own, with nothing clicked and no restart.

    Like the other UI harnesses this needs a real desktop session; it cannot run
    on a headless agent.
#>
[CmdletBinding()]
param(
    [string]$Repo,
    [int]$RecoverySeconds = 40,

    # Where to write the CSV, matching the other two UI harnesses. The recovery
    # checks are the hardest of the three to reproduce by hand -- they need the
    # engine stopped and restarted underneath a live window -- and so are the ones
    # most worth having an exported record of.
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'

# Resolved here rather than as a parameter default: $PSScriptRoot is not reliably
# populated while parameter defaults are being bound under -File.
if (-not $Repo) {
    $here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path $MyInvocation.MyCommand.Path -Parent }
    $Repo = Split-Path $here -Parent
}
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$exe = Join-Path $Repo 'src\RiskGate.Desktop\bin\Release\net8.0-windows\RiskGate.Desktop.exe'
if (-not (Test-Path $exe)) { throw "client not built: $exe" }

$pass = 0; $fail = 0
$results = New-Object Collections.Generic.List[object]
function Assert-That([string]$Label, [bool]$Condition, [string]$Detail = '') {
    if ($Condition) { $script:pass++; Write-Host "  [PASS] $Label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $Label $Detail" -ForegroundColor Red }

    $script:results.Add([pscustomobject]@{
        Check  = $Label
        Result = $(if ($Condition) { 'PASS' } else { 'FAIL' })
        Detail = $Detail
    })
}

function Get-StatusText($window) {
    $cond = New-Object Windows.Automation.PropertyCondition(
        [Windows.Automation.AutomationElement]::AutomationIdProperty, 'EngineStatusText')
    $el = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $cond)
    if (-not $el) { return $null }
    return $el.Current.Name
}

$client = $null
try {
    Write-Host "`n1. Stopping the engine so the client starts in the failed state"
    docker stop riskgate-risk-engine | Out-Null
    Start-Sleep -Seconds 2

    Write-Host "2. Launching the client"
    $client = Start-Process $exe -PassThru
    Start-Sleep -Seconds 12

    $root = [Windows.Automation.AutomationElement]::RootElement
    $cond = New-Object Windows.Automation.PropertyCondition(
        [Windows.Automation.AutomationElement]::ProcessIdProperty, $client.Id)
    $window = $root.FindFirst([Windows.Automation.TreeScope]::Children, $cond)
    if (-not $window) { throw 'the client window never appeared' }

    $before = Get-StatusText $window
    Write-Host "   status: $before"
    Assert-That 'starts by reporting the engine unreachable' ($before -match 'NOT reachable') "-- got '$before'"

    Write-Host "`n3. Bringing the engine back up -- nothing is clicked from here on"
    docker start riskgate-risk-engine | Out-Null

    $deadline = (Get-Date).AddSeconds($RecoverySeconds)
    $after = $before
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        $after = Get-StatusText $window
        if ($after -match 'Policy Engine: reachable') { break }
    }
    $elapsed = [int]($RecoverySeconds - ($deadline - (Get-Date)).TotalSeconds)
    Write-Host "   status after ~${elapsed}s: $after"

    Assert-That 'lamp recovers on its own, with no interaction' ($after -match 'Policy Engine: reachable') "-- still '$after'"
    Assert-That 'recovered message names the engine URL' ($after -match 'localhost:18000')
}
finally {
    if ($client -and -not $client.HasExited) { $client.CloseMainWindow() | Out-Null; Start-Sleep 2 }
    if ($client -and -not $client.HasExited) { $client | Stop-Process -Force -ErrorAction SilentlyContinue }
    docker start riskgate-risk-engine 2>&1 | Out-Null
}

Write-Host "`n$pass passed, $fail failed" -ForegroundColor $(if ($fail) { 'Red' } else { 'Green' })

if ($ReportPath) {
    $results | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8
    Write-Host ("  report: {0}" -f $ReportPath)
}

exit $(if ($fail) { 1 } else { 0 })
