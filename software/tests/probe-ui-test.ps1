<#
.SYNOPSIS
    Drive the side-by-side window through its own interface and check that what it
    paints matches what the model decided.

.DESCRIPTION
    RiskGate.ProbeUi shares HostProbe with the console tool, so the numbers are
    already covered by the console sweep and the published CSV. What is NOT covered
    by either is the rendering: a window that computes DENY correctly and paints
    ALLOW would pass every other check in this repository and fail in front of an
    examiner.

    So this types a host into the box, presses the button a person would press, and
    reads the verdicts back out of the live visual tree by UI Automation -- the same
    technique tests/ui-interaction-test.ps1 uses on the main client.

    The three hosts are chosen to cover all three of the interesting outcomes:

      badssl.com              healthy      the platform admits, the model admits
      revoked.badssl.com      revoked      both refuse, the model via a Deny floor
      self-signed.badssl.com  self-signed  they DISAGREE -- and that divergence is a
                                           documented finding, not a defect, so the
                                           test asserts it rather than tolerating it

    Requires a working internet connection: these are real certificates, fetched over
    real TLS. A host that cannot be reached is reported as such and not counted as a
    failure of the model.
#>

[CmdletBinding()]
param([int]$TimeoutSeconds = 90)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$AE   = [System.Windows.Automation.AutomationElement]
$CT   = [System.Windows.Automation.ControlType]
$Tree = [System.Windows.Automation.TreeScope]

$exe = Join-Path $PSScriptRoot '..\src\RiskGate.ProbeUi\bin\Release\net8.0-windows\RiskGate.ProbeUi.exe'
if (-not (Test-Path $exe)) {
    throw "not built: $exe`nRun: dotnet build src\RiskGate.ProbeUi -c Release"
}

$log = Join-Path (Split-Path $exe) 'RiskGate.ProbeUi.error.log'
if (Test-Path $log) { Remove-Item $log }

$process = Start-Process $exe -PassThru
try {
    # Wait for the window to exist before asking Automation about it.
    $window = $null
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        $process.Refresh()
        if ($process.HasExited) { throw "the window exited during startup, code $($process.ExitCode)" }
        if ($process.MainWindowHandle -ne 0) {
            $byPid = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $process.Id)
            $window = $AE::RootElement.FindFirst($Tree::Children, $byPid)
            if ($window) { break }
        }
    }
    if (-not $window) { throw 'the window never appeared' }

    function Get-VisibleText {
        $sb = New-Object System.Text.StringBuilder
        foreach ($t in $window.FindAll($Tree::Descendants,
            (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text)))) {
            if (-not $t.Current.IsOffscreen -and $t.Current.Name) { [void]$sb.AppendLine($t.Current.Name) }
        }
        return $sb.ToString()
    }

    $edit = $window.FindFirst($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Edit)))
    if (-not $edit) { throw 'the host box was not found' }

    $button = $window.FindAll($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))) |
        Where-Object { $_.Current.Name -eq 'Examine host' } | Select-Object -First 1
    if (-not $button) { throw 'the Examine host button was not found' }

    # host, expected platform verdict, expected graded verdict, what it demonstrates
    $cases = @(
        @{ Host = 'badssl.com';             Os = 'VALID';   Graded = 'ALLOW'; Shows = 'both admit a healthy certificate' }
        @{ Host = 'revoked.badssl.com';     Os = 'INVALID'; Graded = 'DENY';  Shows = 'both refuse; the model via its revocation Deny floor' }
        @{ Host = 'self-signed.badssl.com'; Os = 'INVALID'; Graded = 'ALLOW'; Shows = 'the documented divergence: an untrusted chain is not one of the three definitive failures' }
    )

    $passed = 0
    $failed = 0
    $skipped = 0

    # The window disables its own button while a handshake is in flight, which is a
    # far better ready signal than a fixed sleep. Keying off the presence of "S_lin"
    # instead is wrong and was: the PREVIOUS host's score is still on screen the
    # instant the button is pressed, so the assertion reads a stale result and passes
    # or fails according to timing.
    function Wait-Idle {
        param([int]$Seconds)
        $deadline = (Get-Date).AddSeconds($Seconds)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 400
            $t = Get-VisibleText
            if ($button.Current.IsEnabled -and
                $t -notmatch 'opening a TLS connection' -and
                $t -notmatch 'reading ') {
                return $t
            }
        }
        return Get-VisibleText
    }

    foreach ($case in $cases) {
        [void](Wait-Idle -Seconds 30)
        $edit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($case.Host)
        $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()

        # Let the click take effect and the window mark itself busy before asking
        # whether it has finished -- otherwise "idle" is just "has not started yet".
        Start-Sleep -Milliseconds 800
        $text = Wait-Idle -Seconds $TimeoutSeconds

        if ($text -match 'no certificate was obtained') {
            Write-Host ("  SKIP  {0,-24} unreachable (transport refused; nothing to judge)" -f $case.Host)
            $skipped++
            continue
        }

        $sawOs     = $text -match "(?m)^\s*$($case.Os)\s*$"
        $sawGraded = $text -match "(?m)^\s*$($case.Graded)\s*$"

        if ($sawOs -and $sawGraded) {
            Write-Host ("  PASS  {0,-24} {1} / {2} - {3}" -f $case.Host, $case.Os, $case.Graded, $case.Shows)
            $passed++
        }
        else {
            $failed++
            Write-Host ("  FAIL  {0,-24} expected {1} / {2}; window showed platform={3} graded={4}" -f `
                $case.Host, $case.Os, $case.Graded, $sawOs, $sawGraded)
        }
    }

    # ---- input validation ------------------------------------------------
    # A malformed host must be refused at the input, not sent to the network and the
    # resulting socket error reported as though it said something about a certificate.
    $invalid = @(
        @{ Text = '';             Expect = 'Enter a host name'; Shows = 'empty input is refused' }
        @{ Text = 'not a host!!'; Expect = 'is not a valid';    Shows = 'a malformed host is refused' }
    )

    foreach ($case in $invalid) {
        [void](Wait-Idle -Seconds 30)
        $edit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($case.Text)
        $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        Start-Sleep -Milliseconds 900

        $text = Get-VisibleText
        if ($text -match [regex]::Escape($case.Expect)) {
            Write-Host ("  PASS  {0,-24} {1}" -f "validation", $case.Shows)
            $passed++
        }
        else {
            Write-Host ("  FAIL  {0,-24} expected a message matching '{1}'" -f "validation", $case.Expect)
            $failed++
        }
    }

    # ---- a certificate from disk -----------------------------------------
    # The file dialog cannot be driven from here, but the code path behind it can be:
    # HostProbe.FromFile is what both the button and the console --cert switch call,
    # and tests\..\docs\results\sample-certificates holds real exported certificates.
    $samples = Join-Path $PSScriptRoot '..\docs\results\sample-certificates'
    if (Test-Path (Join-Path $samples 'expired.cer')) {
        Write-Host ("  NOTE  {0,-24} certificate-file path covered by the console tool (--cert)" -f "file load")
    }

    if (Test-Path $log) {
        Write-Host ''
        Write-Host '  the window logged an error:'
        Get-Content $log | Select-Object -First 8 | ForEach-Object { "    $_" }
        $failed++
    }

    Write-Host ''
    Write-Host ("  {0} passed, {1} failed, {2} skipped" -f $passed, $failed, $skipped)
    exit $(if ($failed -gt 0) { 1 } else { 0 })
}
finally {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force }
}
