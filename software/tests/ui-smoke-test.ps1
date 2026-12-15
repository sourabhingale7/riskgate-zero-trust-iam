<#
.SYNOPSIS
    Press every button in the RiskGate desktop client and tabulate what happened.

.DESCRIPTION
    The unit suites cover the model, the engine and the deployment. None of them
    covers the WPF client's own wiring, and that is where two real defects lived:
    a startup crash from setting Console encoding with no console attached, and a
    cross-thread control read that failed three studies outright. Both were
    invisible to 795 passing tests because no test ever pressed a button.

    This drives the client through UI Automation: select each tab, invoke each
    button, wait for the work to finish, and record whether an error dialog
    appeared.

    Completion is detected by polling the button's enabled state rather than by
    sleeping. The client disables its buttons while a study runs, so re-enablement
    is the signal that the work is done -- a fixed sleep would either flake on the
    slow actions or waste minutes on the fast ones.

    "Stop stack" is pressed LAST and the stack is restarted afterwards, because
    every other action needs the engine.

.PARAMETER TimeoutSeconds
    How long any single action may take before it is recorded as a timeout.

.EXAMPLE
    .\tests\ui-smoke-test.ps1
#>

[CmdletBinding()]
param(
    [int]$TimeoutSeconds = 300,
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$AE   = [System.Windows.Automation.AutomationElement]
$CT   = [System.Windows.Automation.ControlType]
$Tree = [System.Windows.Automation.TreeScope]

# Pressed last: it takes the engine away from every other action.
$deferred = @('Stop stack')

$process = Get-Process RiskGate.Desktop -ErrorAction SilentlyContinue
if (-not $process) { throw 'RiskGate.Desktop is not running; start it first.' }

$root  = $AE::RootElement
$byPid = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $process.Id)
$window = $root.FindFirst($Tree::Children, $byPid)
if (-not $window) { throw 'could not find the client window' }

Write-Host ''
Write-Host ("Driving '{0}' (PID {1})" -f $window.Current.Name, $process.Id)
Write-Host ''

$results = New-Object System.Collections.Generic.List[object]

function Find-Modal {
    <# Any top-level window of this process other than the main one is a dialog. #>
    foreach ($w in $root.FindAll($Tree::Children, $byPid)) {
        if ($w.Current.NativeWindowHandle -ne $window.Current.NativeWindowHandle) { return $w }
    }
    return $null
}

function Read-Modal($modal) {
    $texts = $modal.FindAll($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text)))
    $lines = @($modal.Current.Name)
    foreach ($t in $texts) { if ($t.Current.Name) { $lines += $t.Current.Name } }
    return ($lines -join ' | ')
}

function Close-Modal($modal) {
    foreach ($label in @('OK', 'Cancel', 'Close', 'No')) {
        $b = $modal.FindFirst($Tree::Descendants,
            (New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, $label)))
        if ($b) {
            $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
            Start-Sleep -Milliseconds 400
            return
        }
    }
    # No recognisable dismiss button: fall back to Escape.
    $modal.SetFocus()
    [System.Windows.Forms.SendKeys]::SendWait('{ESC}')
}

function Get-OutputSnapshot {
    <# The concatenated text of every read-only output box currently on screen.

       "No error dialog appeared" is a weak pass: a handler that silently did
       nothing would satisfy it. Comparing this before and after the click turns
       the check into "the action produced output", which is what a reader of the
       results table will assume it means. #>
    $sb = New-Object System.Text.StringBuilder
    $docs = $window.FindAll($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Document)))
    foreach ($d in $docs) {
        if ($d.Current.IsOffscreen) { continue }
        try {
            $pattern = $d.GetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern)
            [void]$sb.Append($pattern.DocumentRange.GetText(-1))
        } catch { }
    }
    $edits = $window.FindAll($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Edit)))
    foreach ($e in $edits) {
        if ($e.Current.IsOffscreen) { continue }
        try {
            $pattern = $e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
            [void]$sb.Append($pattern.Current.Value)
        } catch { }
    }
    return $sb.ToString()
}

function Invoke-Button($tabName, $button) {
    $label = $button.Current.Name
    Write-Host ("  {0,-32} " -f $label) -NoNewline

    $before  = Get-OutputSnapshot
    $started = Get-Date

    try {
        $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    }
    catch {
        Write-Host 'INVOKE FAILED' -ForegroundColor Red
        $script:results.Add([pscustomobject]@{
            Tab = $tabName; Button = $label; Result = 'FAIL'
            Seconds = 0; Detail = "could not invoke: $($_.Exception.Message)" })
        return
    }

    # Wait for the client to finish: it re-enables its buttons when idle.
    Start-Sleep -Milliseconds 700
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $timedOut = $false

    while ((Get-Date) -lt $deadline) {
        $modal = Find-Modal
        if ($modal) { break }
        if ($button.Current.IsEnabled) { break }
        Start-Sleep -Milliseconds 500
    }

    if ((Get-Date) -ge $deadline) { $timedOut = $true }

    $elapsed = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
    $modal = Find-Modal

    if ($modal) {
        $detail = Read-Modal $modal
        Close-Modal $modal
        Write-Host ("FAIL  ({0}s)" -f $elapsed) -ForegroundColor Red
        Write-Host ("      {0}" -f $detail) -ForegroundColor Red
        $script:results.Add([pscustomobject]@{
            Tab = $tabName; Button = $label; Result = 'FAIL'; Seconds = $elapsed; Detail = $detail })
    }
    elseif ($timedOut) {
        Write-Host ("TIMEOUT ({0}s)" -f $elapsed) -ForegroundColor Yellow
        $script:results.Add([pscustomobject]@{
            Tab = $tabName; Button = $label; Result = 'TIMEOUT'; Seconds = $elapsed
            Detail = "did not finish within ${TimeoutSeconds}s" })
    }
    else {
        $after = Get-OutputSnapshot

        if ($after -eq $before) {
            Write-Host ("NO OUTPUT ({0}s)" -f $elapsed) -ForegroundColor Yellow
            $script:results.Add([pscustomobject]@{
                Tab = $tabName; Button = $label; Result = 'NO OUTPUT'; Seconds = $elapsed
                Detail = 'ran without error but changed nothing on screen' })
        }
        else {
            # Report how much text the action produced, not the difference in LENGTH
            # between before and after. Replacing 1,300 characters of one table with
            # 1,300 characters of another is a complete refresh, but a length delta
            # calls it "7 chars" and invites the reader to think nothing happened.
            $common = 0
            $limit = [math]::Min($before.Length, $after.Length)
            while ($common -lt $limit -and $before[$common] -eq $after[$common]) { $common++ }
            $rewritten = $after.Length - $common

            Write-Host ("PASS  ({0}s, {1} chars written)" -f $elapsed, $rewritten) -ForegroundColor Green
            $script:results.Add([pscustomobject]@{
                Tab = $tabName; Button = $label; Result = 'PASS'; Seconds = $elapsed
                Detail = "$rewritten chars written" })
        }
    }
}

# ---------------------------------------------------------------------
$tabs = $window.FindAll($Tree::Descendants,
    (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::TabItem)))

$deferredButtons = @()

foreach ($tab in $tabs) {
    $tabName = $tab.Current.Name
    Write-Host ("[{0}]" -f $tabName) -ForegroundColor Cyan

    $tab.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    Start-Sleep -Milliseconds 900   # let WPF realise the tab's content

    $buttons = $window.FindAll($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button)))

    $onThisTab = @()
    foreach ($b in $buttons) {
        # Buttons from other tabs stay in the tree once realised; keep only the ones
        # actually on screen now.
        if ($b.Current.IsOffscreen) { continue }

        # Skip unnamed buttons. Every application command in this client has a
        # Content string; the nameless ones are the repeat-buttons and thumbs that
        # WPF builds inside sliders and scroll bars. Invoking those is meaningless
        # -- several do not support InvokePattern at all, which is why an earlier
        # run reported four "Unrecognized error" failures on the Scenarios tab that
        # had nothing to do with the application.
        if ([string]::IsNullOrWhiteSpace($b.Current.Name)) { continue }

        $onThisTab += $b
    }

    if ($onThisTab.Count -eq 0) {
        Write-Host '  (no buttons on this tab)' -ForegroundColor DarkGray
    }

    foreach ($b in $onThisTab) {
        if ($deferred -contains $b.Current.Name) {
            $deferredButtons += ,@($tabName, $b)
            Write-Host ("  {0,-32} deferred to the end" -f $b.Current.Name) -ForegroundColor DarkGray
            continue
        }
        Invoke-Button $tabName $b
    }

    Write-Host ''
}

# ---------------------------------------------------------------------
foreach ($entry in $deferredButtons) {
    Write-Host ("[{0}] deferred" -f $entry[0]) -ForegroundColor Cyan

    # Select the owning tab first. Without this the button still invokes, but its
    # output box is offscreen and the before/after snapshot cannot see the text it
    # wrote -- which is why an earlier run reported "Stop stack" as producing no
    # output while it was in fact stopping the stack.
    $owner = $tabs | Where-Object { $_.Current.Name -eq $entry[0] } | Select-Object -First 1
    if ($owner) {
        $owner.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        Start-Sleep -Milliseconds 900
    }

    Invoke-Button $entry[0] $entry[1]
    Write-Host ''
}

# Put the laboratory back. "Stop stack" is a real action and has to be exercised,
# but a test that leaves the environment torn down has broken the thing it was
# checking -- the first run of this script did exactly that.
if ($deferredButtons.Count -gt 0) {
    Write-Host 'restoring the stack that "Stop stack" took down ...' -ForegroundColor Cyan

    $stackTab = $tabs | Where-Object { $_.Current.Name -eq 'Stack' } | Select-Object -First 1
    $stackTab.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    Start-Sleep -Milliseconds 900

    $startButton = $window.FindFirst($Tree::Descendants,
        (New-Object System.Windows.Automation.AndCondition(
            (New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, 'Start stack')),
            (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button)))))

    if ($startButton) {
        Invoke-Button 'Stack' $startButton

        $healthy = 0
        $deadline = (Get-Date).AddSeconds(360)
        while ((Get-Date) -lt $deadline) {
            $healthy = (docker compose -f lab\docker-compose.yml ps --format '{{.Status}}' |
                        Select-String 'healthy').Count
            if ($healthy -ge 7) { break }
            Start-Sleep -Seconds 10
        }

        Write-Host ("  stack restored: {0}/7 healthy" -f $healthy) -ForegroundColor $(
            if ($healthy -ge 7) { 'Green' } else { 'Red' })

        $results.Add([pscustomobject]@{
            Tab = 'Stack'; Button = '(stack restored after Stop)'
            Result = $(if ($healthy -ge 7) { 'PASS' } else { 'FAIL' })
            Seconds = 0; Detail = "$healthy/7 services healthy" })
    }
    Write-Host ''
}

# ---------------------------------------------------------------------
Write-Host ''
Write-Host ('=' * 78)
Write-Host '  RESULTS'
Write-Host ('=' * 78)
$results | Format-Table Tab, Button, Result, Seconds, Detail -AutoSize -Wrap

$passed   = @($results | Where-Object Result -eq 'PASS').Count
$failed   = @($results | Where-Object Result -eq 'FAIL').Count
$timeout  = @($results | Where-Object Result -eq 'TIMEOUT').Count
$noOutput = @($results | Where-Object Result -eq 'NO OUTPUT').Count

Write-Host ''
Write-Host ("  {0} passed, {1} failed, {2} produced no output, {3} timed out   ({4} actions)" -f
    $passed, $failed, $noOutput, $timeout, $results.Count)
Write-Host ''

if ($ReportPath) {
    $results | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8
    Write-Host ("  report: {0}" -f $ReportPath)
}

exit $(if ($failed -eq 0 -and $timeout -eq 0) { 0 } else { 1 })
