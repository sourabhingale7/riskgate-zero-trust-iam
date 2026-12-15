<#
.SYNOPSIS
    Package the source tree into one archive for the installer to carry.

.DESCRIPTION
    An examiner who installs RiskGate gets four running executables and no way to
    read what produced them. This puts the source in the same package, so the
    artefact is self-describing: install it, and the code, the configuration, the
    test suites and the reproduction instructions are all on the machine.

    Everything that can be rebuilt is excluded. bin, obj and artifacts are outputs;
    shipping them would triple the archive and hand the reader a stale copy of what
    the installer already installed properly. __pycache__, .vs and .user files are
    machine-local noise, as are Word's ~$ owner-lock files, which outlive the
    document they belonged to and carry the editing account's name.

    Deliberately a zip rather than several hundred globbed files: one payload, one
    component, and an examiner can copy it somewhere and unpack it without an
    installer in the loop.
#>

[CmdletBinding()]
param(
    [string]$Root,
    [string]$Output
)

$ErrorActionPreference = 'Stop'

# Resolved here rather than as parameter defaults: $PSScriptRoot is not reliably
# populated while the param block is being bound under Windows PowerShell 5.1.
#
# The installer sits beside the source tree rather than inside it, so this script's
# parent holds BOTH: software\ and installer\. Archiving that parent keeps the two
# halves together -- an examiner who unpacks the archive gets the applications and
# the packaging that produces them, which is what "every line of source" has to mean
# once the two live in separate folders.
#
# The output still lands inside software\artifacts\, because that is the directory
# the .wixproj reads its payload from and because 'artifacts' is excluded below --
# so the archive can never end up inside itself.
$here = Split-Path $MyInvocation.MyCommand.Path -Parent
if (-not $Root)   { $Root   = Split-Path $here -Parent }
if (-not $Output) { $Output = Join-Path $Root 'software\artifacts\source\RiskGate-source.zip' }

# refwork is a scratch directory used to stage published papers for reading while
# writing the comparison in S6.11. Those papers are copyrighted and are not part of
# this artefact; an archive that shipped them inside a submission package would be
# redistributing them. Excluded here as well as deleted, so that re-creating the
# directory cannot quietly put them back into a deliverable.
$excluded = '\\(bin|obj|artifacts|\.git|\.vs|__pycache__|node_modules|TestResults|refwork)\\'

$files = Get-ChildItem -Path $Root -Recurse -File -Force |
    Where-Object {
        $_.FullName -notmatch $excluded -and
        $_.Extension -notin '.user', '.suo' -and
        $_.Name -ne 'RiskGate.ProbeUi.error.log' -and
        $_.Name -ne 'RiskGate-source.zip' -and
        $_.Name -notlike '~$*' -and
        # Figures are redrawn from docs\results\*.csv by docs\figures\make_figures.py,
        # with matplotlib pinned so the same data gives the same image. They are output,
        # not source -- the script and the CSVs it reads are archived, the PNGs it emits
        # are not. The rendered copies ship in the delivery package under 05-Results.
        -not ($_.Extension -eq '.png' -and $_.DirectoryName -like '*\docs\figures')
    }

$outDir = Split-Path $Output -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
if (Test-Path $Output) { Remove-Item $Output -Force }

# Staged through a temporary tree so the archive keeps its relative paths. Compress-Archive
# flattens a plain file list, which would put 155 files in one directory and lose the
# structure that makes the source readable at all.
$stage = Join-Path ([IO.Path]::GetTempPath()) ("riskgate-src-" + [Guid]::NewGuid().ToString('N'))
try {
    foreach ($f in $files) {
        $relative = $f.FullName.Substring($Root.Length).TrimStart('\')
        $target   = Join-Path $stage $relative
        $dir      = Split-Path $target -Parent
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Copy-Item $f.FullName $target -Force
    }

    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $Output -CompressionLevel Optimal

    $size = (Get-Item $Output).Length / 1MB
    "  packaged {0} source files into {1} ({2:N1} MB)" -f $files.Count, (Split-Path $Output -Leaf), $size
}
finally {
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
}
