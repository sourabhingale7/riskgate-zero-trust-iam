<#
.SYNOPSIS
    Runs every check the dissertation reports, in order, and reports one verdict.

.DESCRIPTION
    The same sequence as .github/workflows/ci.yml, runnable on a machine with no
    GitHub. A reproducibility claim that can only be exercised by a hosted runner is
    weaker than one anybody can run in front of you.

    Seven stages, each of which must pass:

      1. Solution build          0 warnings, 0 errors
      2. xUnit                   the model, the theorems, 236 derivation invariants
      3. Stack health            7 services, and every subsystem actually wired
      4. pytest                  the other implementation, same configuration file
      5. UAT                     the deployment, end to end
      6. Desktop client          every button and interaction, driven through the UI
      7. Demonstrations          the two novel claims, executed

    A document cross-check used to run here as stage 7, comparing every figure the
    dissertation and the derivation print against the configuration, the mathematics
    and the harness exports. Its harness read the submitted .docx and .pdf and lived
    in docs\thesis-work, which is no longer part of the source tree, so the stage has
    been removed rather than left to fail or -- worse -- to skip while the summary
    still counted eight. A skip is not a pass, and a stage that cannot run is not a
    stage.

.PARAMETER SkipStack
    Run only the stages that need no containers (1 and 2).

.EXAMPLE
    .\verify-all.ps1
#>

[CmdletBinding()]
param(
    [switch]$SkipStack,
    [int]$Seed = 17
)

# Deliberately NOT 'Stop'. In Windows PowerShell 5.1, merging a native executable's
# stderr into the pipeline wraps each line in an ErrorRecord, so `docker compose up`
# writing its ordinary progress to stderr would abort the stage that started the
# stack. Every stage below decides pass or fail by inspecting output and throwing
# explicitly, which is terminating regardless of this preference.
$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot

$env:RISKGATE_CONFIG = Join-Path $PSScriptRoot 'config\risk_config.yaml'

$compose = 'lab\docker-compose.yml'
$engine = if ($env:RISKGATE_ENGINE_URL) { $env:RISKGATE_ENGINE_URL } else { 'http://localhost:18000' }

$results = [ordered]@{}
$started = Get-Date

function Stage {
    param([string]$Name, [scriptblock]$Body)

    Write-Host ''
    Write-Host ('=' * 71)
    Write-Host "  $Name"
    Write-Host ('=' * 71)

    try {
        $detail = & $Body
        $script:results[$Name] = @{ Pass = $true; Detail = $detail }
        Write-Host "  PASS  $detail" -ForegroundColor Green
    }
    catch {
        $script:results[$Name] = @{ Pass = $false; Detail = $_.Exception.Message }
        Write-Host "  FAIL  $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ---------------------------------------------------------------------
Stage '1. Solution build' {
    $output = dotnet build RiskGate.sln -c Release 2>&1 | Out-String

    # TreatWarningsAsErrors is on, so a warning is a build failure by policy.
    if ($output -notmatch '0 Warning\(s\)' -or $output -notmatch '0 Error\(s\)') {
        throw 'the build did not complete with 0 warnings and 0 errors'
    }
    '0 warnings, 0 errors'
}

Stage '2. Model, theorems and derivation invariants' {
    $output = dotnet test tests\RiskGate.Tests -c Release --no-build 2>&1 | Out-String

    if ($output -notmatch 'Passed!\s+-\s+Failed:\s+0,\s+Passed:\s+(\d+)') {
        throw 'the xUnit suite did not pass cleanly'
    }
    "$($Matches[1]) xUnit tests passed"
}

if ($SkipStack) {
    Write-Host ''
    Write-Host '  -- stages 3 to 8 skipped (-SkipStack) --' -ForegroundColor Yellow
}
else {
    # -----------------------------------------------------------------
    Stage '3. The stack, and every declared subsystem actually wired' {
        # No stderr redirection: compose reports progress there, and merging it would
        # be read as failure. Health is judged below, which is the real signal anyway.
        docker compose -f $compose up -d | Out-Null

        $deadline = (Get-Date).AddSeconds(420)
        $healthy = 0
        while ((Get-Date) -lt $deadline) {
            $healthy = (docker compose -f $compose ps --format '{{.Status}}' |
                        Select-String 'healthy').Count
            if ($healthy -ge 7) { break }
            Start-Sleep -Seconds 10
        }
        if ($healthy -lt 7) { throw "only $healthy of 7 services became healthy" }

        $subsystems = (Invoke-RestMethod "$engine/health" -ErrorAction Stop).subsystems

        # A service that is started, healthy, and never called is the failure mode
        # this check exists for. It is invisible to every unit test.
        if ($subsystems.decision_cache.backend -ne 'redis') {
            throw "the decision cache is '$($subsystems.decision_cache.backend)', not redis"
        }
        if (-not $subsystems.audit_shipper.enabled) { throw 'the audit shipper is not enabled' }
        if (-not $subsystems.certification_authority.reachable) { throw 'step-ca is not reachable' }
        if (-not $subsystems.token_verifier.enabled) { throw 'token verification is not configured' }
        if ($null -ne $subsystems.token_verifier.infrastructure_error) {
            throw "the token verifier reports a fault: $($subsystems.token_verifier.infrastructure_error)"
        }

        '7/7 healthy; cache, shipper, authority and token verification all live'
    }

    Stage '4. The Policy Engine suite' {
        $output = docker compose -f $compose exec -T risk-engine pytest tests/ -q 2>&1 | Out-String

        if ($output -notmatch '(\d+) passed' -or $output -match 'failed') {
            throw 'the pytest suite did not pass cleanly'
        }
        "$($Matches[1]) pytest tests passed"
    }

    Stage '5. The deployment, end to end' {
        # --csv is passed here rather than left to the operator: the runner has always
        # been able to export, nothing invoked it, and the exported file drifted to
        # seventy-two checks while the suite grew to eighty-two. Evidence that is only
        # written when someone remembers to ask for it is evidence that goes stale.
        $output = dotnet run --project tests\RiskGate.Uat -c Release --no-build -- `
            --seed $Seed --csv docs\results\uat-results.csv 2>&1 | Out-String

        if ($output -notmatch '(\d+) passed, (\d+) failed, (\d+) skipped') {
            throw 'the acceptance suite produced no summary'
        }

        $passed, $failed, $skipped = $Matches[1], $Matches[2], $Matches[3]

        # A skip is not a pass. A green run that quietly tested nothing is worse
        # than a red one.
        if ($failed -ne '0') { throw "$failed acceptance checks failed" }
        if ($skipped -ne '0') { throw "$skipped acceptance checks were skipped" }

        "$passed acceptance checks passed, 0 skipped"
    }

    Stage '6. The desktop client, driven through its own interface' {
        # The other five stages never press a button. Five real defects lived in the
        # client's wiring and survived every one of them: a startup crash, a blank
        # window, a cross-thread control read that failed three studies, two dead
        # buttons that reported a 401 as "the engine is not reachable", and an engine
        # lamp that sampled the engine once at startup and then reported "NOT
        # reachable -- start the stack" against a stack that was up and answering.
        # None was reachable from a unit test, because the only thing that exercises
        # a WPF handler is a click -- and the last of them needed something to change
        # underneath a window that was already open.
        $exe = 'src\RiskGate.Desktop\bin\Release\net8.0-windows\RiskGate.Desktop.exe'
        if (-not (Test-Path $exe)) { throw "the client is not built at $exe" }

        Get-Process RiskGate.Desktop -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep -Seconds 2

        $client = Start-Process -FilePath $exe -PassThru
        Start-Sleep -Seconds 14

        if (-not (Get-Process -Id $client.Id -ErrorAction SilentlyContinue)) {
            throw 'the client exited during startup'
        }

        try {
            $buttons = & powershell -ExecutionPolicy Bypass -File .\tests\ui-smoke-test.ps1 `
                -ReportPath docs\results\ui-smoke-test.csv 2>&1
            $buttonsOk = $LASTEXITCODE -eq 0

            $interactions = & powershell -ExecutionPolicy Bypass -File .\tests\ui-interaction-test.ps1 `
                -ReportPath docs\results\ui-interaction-test.csv 2>&1
            $interactionsOk = $LASTEXITCODE -eq 0

            $buttonLine = ($buttons | Select-String 'actions\)$' | Select-Object -Last 1).ToString().Trim()
            $interactionLine = ($interactions | Select-String 'interactions\)$' | Select-Object -Last 1).ToString().Trim()

            if (-not $buttonsOk) { throw "button test failed: $buttonLine" }
            if (-not $interactionsOk) { throw "interaction test failed: $interactionLine" }
        }
        finally {
            Get-Process -Id $client.Id -ErrorAction SilentlyContinue | Stop-Process -Force
            Start-Sleep -Seconds 2
        }

        # The watchdog harness runs last and on its own: it stops the engine, opens a
        # client against the failure, and restarts the engine underneath it. It must
        # not share a window with the two harnesses above, whose assertions assume a
        # reachable engine.
        $watch = & powershell -ExecutionPolicy Bypass -File .\tests\ui-engine-watchdog-test.ps1 `
            -ReportPath docs\results\ui-watchdog-test.csv 2>&1
        $watchOk = $LASTEXITCODE -eq 0
        $watchLine = ($watch | Select-String '^\d+ passed' | Select-Object -Last 1)
        $watchLine = if ($watchLine) { "$($watchLine.ToString().Trim()) (engine watchdog)" } else { 'engine watchdog produced no summary' }
        if (-not $watchOk) { throw "engine watchdog failed: $watchLine" }

        "$buttonLine; $interactionLine; $watchLine"
    }

    Stage '7. The two novel claims, demonstrated' {
        $mount = "$PSScriptRoot\lab"

        $continuous = docker run --rm --network riskgate_riskgate `
            -v riskgate_nginx-certs:/certs -v "${mount}:/lab" `
            alpine:3.20 sh /lab/demo-continuous-verification.sh 2>&1 | Out-String

        if ($continuous -notmatch 'revocation_deny_floor') {
            throw 'revoking a certificate did not deny the very next request'
        }

        $graded = docker run --rm --network riskgate_riskgate `
            -v riskgate_nginx-certs:/certs -v "${mount}:/lab" `
            alpine:3.20 sh /lab/demo-graded-pki-signals.sh 2>&1 | Out-String

        if ($graded -notmatch 'expiry_stepup_floor') {
            throw 'a near-expiry certificate was not stepped up'
        }

        'revoke -> deny on the next request; near-expiry -> step-up'
    }
}

# ---------------------------------------------------------------------
$elapsed = (Get-Date) - $started
$failedStages = @($results.Values | Where-Object { -not $_.Pass })

Write-Host ''
Write-Host ('=' * 71)
Write-Host '  VERDICT'
Write-Host ('=' * 71)

foreach ($name in $results.Keys) {
    $r = $results[$name]
    $mark = if ($r.Pass) { 'PASS' } else { 'FAIL' }
    $colour = if ($r.Pass) { 'Green' } else { 'Red' }
    Write-Host ("  {0}  {1,-52} {2}" -f $mark, $name, $r.Detail) -ForegroundColor $colour
}

Write-Host ''
Write-Host ("  {0} of {1} stages passed in {2:mm}m {2:ss}s" -f `
    ($results.Count - $failedStages.Count), $results.Count, $elapsed)
Write-Host ''

exit $(if ($failedStages.Count -eq 0) { 0 } else { 1 })


