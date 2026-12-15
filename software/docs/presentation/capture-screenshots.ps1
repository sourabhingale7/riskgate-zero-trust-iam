<#
.SYNOPSIS
    Capture one image of the desktop client per tab, populated, for the presentation.

.DESCRIPTION
    Two decisions worth stating.

    PrintWindow, not CopyFromScreen. CopyFromScreen reads the desktop at a set of
    coordinates, so it captures whatever is on top of them; Windows also refuses
    SetForegroundWindow to a background process much of the time, so "raise it first"
    is not a fix -- the capture silently records the wrong thing, including whatever
    else the operator has open. PrintWindow asks the window to render itself into a
    bitmap we own, so it cannot capture another window's pixels.

    Each tab is driven to a state worth photographing first. An empty pane is a true
    picture of the client and a useless one for a presentation: the subject is the
    output, not the chrome. Invoke works on a background window, so none of this
    requires the window to be raised or the machine to be left alone.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory = "docs\presentation\screenshots",
    [int]$SettleMilliseconds = 2200
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing

Add-Type @"
using System;
using System.Drawing;
using System.Runtime.InteropServices;

public class WindowShot {
    [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }

    // 2 = PW_RENDERFULLCONTENT, required for WPF and other composited windows.
    public static bool Save(IntPtr handle, string path) {
        RECT r;
        if (!GetWindowRect(handle, out r)) return false;
        int w = r.R - r.L, h = r.B - r.T;
        if (w <= 0 || h <= 0) return false;
        using (Bitmap bmp = new Bitmap(w, h))
        using (Graphics g = Graphics.FromImage(bmp)) {
            IntPtr dc = g.GetHdc();
            bool ok = PrintWindow(handle, dc, 2);
            g.ReleaseHdc(dc);
            if (!ok) return false;
            bmp.Save(path, System.Drawing.Imaging.ImageFormat.Png);
        }
        return true;
    }
}
"@ -ReferencedAssemblies System.Drawing

$AE   = [System.Windows.Automation.AutomationElement]
$CT   = [System.Windows.Automation.ControlType]
$Tree = [System.Windows.Automation.TreeScope]

# The one action per tab that produces the output worth showing.
$Populate = @{
    'Stack'        = 'Status'
    'Evaluation'   = 'Run evaluation'
    'PKI signals'  = 'Weak RSA-1024'
    'Ablation'     = 'Run ablation'
    'Verification' = 'Verify'
    'Audit'        = 'Recent records'
}

function Invoke-Named($root, $label, $waitSeconds) {
    $condition = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button)),
        (New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, $label)))
    $button = $root.FindFirst($Tree::Descendants, $condition)
    if (-not $button) { Write-Host "    no button '$label'"; return }

    try {
        $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        Write-Host "    pressed '$label'"
    } catch { Write-Host "    could not press '$label'"; return }

    # The client re-enables the button when it goes idle; that is the completion signal.
    Start-Sleep -Milliseconds 900
    $deadline = (Get-Date).AddSeconds($waitSeconds)
    while ((Get-Date) -lt $deadline -and -not $button.Current.IsEnabled) { Start-Sleep -Milliseconds 500 }
    Start-Sleep -Milliseconds 1400
}

function Select-RevokedPreset($root) {
    $combo = $root.FindFirst($Tree::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::ComboBox)))
    if (-not $combo) { return }
    try {
        $expand = $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
        $expand.Expand(); Start-Sleep -Milliseconds 700
        $items = $combo.FindAll($Tree::Descendants,
            (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::ListItem)))
        foreach ($item in $items) {
            if ($item.Current.Name -match 'revoked') {
                $item.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
                Write-Host "    selected preset 'revoked'"
                break
            }
        }
        try { $expand.Collapse() } catch { }
    } catch { }
    Start-Sleep -Milliseconds 3000
}

function Get-ClientWindow($processName, $seconds = 40) {
    $deadline = (Get-Date).AddSeconds($seconds)
    do {
        $p = Get-Process $processName -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($p -and $p.MainWindowHandle -ne 0) { return $p.MainWindowHandle }
        Start-Sleep -Milliseconds 800
    } while ((Get-Date) -lt $deadline)
    throw "no window for $processName"
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$handle = Get-ClientWindow 'RiskGate.Desktop'
$window = $AE::FromHandle($handle)
Start-Sleep -Milliseconds $SettleMilliseconds

$tabs = $window.FindAll($Tree::Descendants,
    (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::TabItem)))
Write-Host "tabs found: $($tabs.Count)"

$captured = 0
for ($i = 0; $i -lt $tabs.Count; $i++) {
    $tab   = $tabs[$i]
    $label = $tab.Current.Name
    Write-Host "  $label"

    try { $tab.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() } catch { }
    Start-Sleep -Milliseconds $SettleMilliseconds

    if ($Populate.ContainsKey($label))   { Invoke-Named $window $Populate[$label] 180 }
    elseif ($label -match 'Scenario')    { Select-RevokedPreset $window }

    $safe = ($label -replace '[^\w\- ]', '' -replace '\s+', '-').ToLower()
    $file = Join-Path $OutputDirectory ("client-{0:d2}-{1}.png" -f ($i + 1), $safe)
    if ([WindowShot]::Save($handle, $file)) { $captured++; Write-Host "    saved $(Split-Path $file -Leaf)" }
    else { Write-Host "    FAILED to save" }
}

Write-Host ""
Write-Host "$captured images written to $OutputDirectory"
