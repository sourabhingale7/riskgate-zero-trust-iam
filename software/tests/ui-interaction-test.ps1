<#
.SYNOPSIS
    Exercise the client's non-button interactions: the scenario presets and the
    feature sliders on the Scenarios tab.

.DESCRIPTION
    The button smoke test presses every Click handler. It cannot reach the two
    interactions that are not buttons:

      * the scenario preset dropdown (SelectionChanged), and
      * the eleven feature sliders (ValueChanged).

    Both call the engine. The slider path is the one that raced: a drag raises
    ValueChanged many times a second, each starting an HTTP round trip, and replies
    could land out of order and paint a decision belonging to an earlier slider
    position.

    This selects every preset in turn and checks the decision that appears matches
    the one the scenario declares it expects -- which is the real assertion, because
    a stale reply shows up as the wrong verdict.
#>

[CmdletBinding()]
param(
    [int]$SettleMilliseconds = 1500,

    # Where to write the CSV. Optional, and matching the button harness: without it
    # these interactions passed on screen and left nothing behind, so the exported
    # evidence covered the buttons only and read as though the suite were smaller
    # than it is.
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$AE   = [System.Windows.Automation.AutomationElement]
$CT   = [System.Windows.Automation.ControlType]
$Tree = [System.Windows.Automation.TreeScope]

$process = Get-Process RiskGate.Desktop -ErrorAction SilentlyContinue
if (-not $process) { throw 'RiskGate.Desktop is not running' }

$root   = $AE::RootElement
$byPid  = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $process.Id)
$window = $root.FindFirst($Tree::Children, $byPid)

$tab = $window.FindAll($Tree::Descendants,
    (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::TabItem))) |
    Where-Object { $_.Current.Name -eq 'Scenarios' } | Select-Object -First 1

$tab.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
Start-Sleep -Milliseconds 900

$results = New-Object System.Collections.Generic.List[object]

function Get-VisibleText {
    $sb = New-Object System.Text.StringBuilder
    foreach ($t in $window.FindAll($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text)))) {
        if (-not $t.Current.IsOffscreen -and $t.Current.Name) { [void]$sb.AppendLine($t.Current.Name) }
    }
    return $sb.ToString()
}

# ---- the preset dropdown -------------------------------------------------
$combo = $window.FindFirst($Tree::Descendants,
    (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::ComboBox)))

if (-not $combo) { throw 'the scenario preset dropdown was not found' }

$expand = $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
$expand.Expand(); Start-Sleep -Milliseconds 500

$items = $combo.FindAll($Tree::Descendants,
    (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::ListItem)))
$expand.Collapse(); Start-Sleep -Milliseconds 300

Write-Host ''
Write-Host ("scenario presets found: {0}" -f $items.Count)
Write-Host ''

foreach ($item in $items) {
    $name = $item.Current.Name
    if ($name -like '*custom*') { continue }

    $expand.Expand(); Start-Sleep -Milliseconds 400
    $item.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    Start-Sleep -Milliseconds $SettleMilliseconds

    $text = Get-VisibleText

    # The preset label declares the verdict the scenario expects; the decision panel
    # shows what the engine actually returned. They must agree.
    $expected = if ($name -match 'expects (\w[\w-]*)') { $Matches[1] } else { $null }
    $shown = if ($text -match '(?m)^(ALLOW|STEP-UP|DENY)\s*$') { $Matches[1] } else { '(none)' }
    $local = $text -match 'LOCAL model'

    $ok = $expected -and ($shown -replace '-', '') -ieq ($expected -replace '-', '')

    $status = if (-not $expected) { 'SKIP' } elseif ($local) { 'FAIL' } elseif ($ok) { 'PASS' } else { 'FAIL' }
    $colour = switch ($status) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'DarkGray' } }

    Write-Host ("  {0,-52} expected {1,-8} shown {2,-8} {3}" -f
        $name.Substring(0, [Math]::Min(52, $name.Length)), $expected, $shown, $status) -ForegroundColor $colour

    $results.Add([pscustomobject]@{
        Interaction = 'preset'
        Item        = $name
        Expected    = $expected
        Shown       = $shown
        Result      = $status
        Detail      = $(if ($local) { 'decided by the LOCAL fallback, not the engine' } else { '' })
    })
}

# ---- the sliders ---------------------------------------------------------
# Drive one slider hard, to provoke the out-of-order reply the cancellation and
# generation guards exist to prevent, then confirm the decision on screen matches
# the final position rather than an earlier one.
Write-Host ''
$sliders = $window.FindAll($Tree::Descendants,
    (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Slider)))

Write-Host ("feature sliders found: {0}" -f $sliders.Count)

if ($sliders.Count -gt 0) {
    $slider = $sliders[0]
    $value = $slider.GetCurrentPattern([System.Windows.Automation.RangeValuePattern]::Pattern)

    # A rapid sweep: many ValueChanged events, many overlapping requests.
    foreach ($v in 0.1, 0.3, 0.5, 0.7, 0.9, 1.0, 0.0, 1.0) {
        $value.SetValue($v)
        Start-Sleep -Milliseconds 120
    }

    Start-Sleep -Milliseconds 2500
    $text = Get-VisibleText
    $shown = if ($text -match '(?m)^(ALLOW|STEP-UP|DENY)\s*$') { $Matches[1] } else { '(none)' }
    $stale = $text -match 'LOCAL model'

    # revocation_status is the first feature; at 1.0 its Deny floor fires.
    $status = if ($stale) { 'FAIL' } elseif ($shown -eq 'DENY') { 'PASS' } else { 'FAIL' }
    $colour = if ($status -eq 'PASS') { 'Green' } else { 'Red' }

    Write-Host ("  rapid sweep, settled at 1.0        expected DENY    shown {0,-8} {1}" -f
        $shown, $status) -ForegroundColor $colour

    $results.Add([pscustomobject]@{
        Interaction = 'slider sweep'; Item = 'first feature, 8 rapid changes'
        Expected = 'DENY'; Shown = $shown; Result = $status
        Detail = $(if ($stale) { 'fell back to the LOCAL model' } else { 'final position honoured' })
    })
}

# ---- report --------------------------------------------------------------
Write-Host ''
Write-Host ('=' * 78)
$results | Format-Table Interaction, Item, Expected, Shown, Result, Detail -AutoSize -Wrap

$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Host ("  {0} passed, {1} failed   ({2} interactions)" -f
    (@($results | Where-Object Result -eq 'PASS').Count), $failed, $results.Count)

if ($ReportPath) {
    $results | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8
    Write-Host ("  report: {0}" -f $ReportPath)
}

Write-Host ''

exit $(if ($failed -eq 0) { 0 } else { 1 })
