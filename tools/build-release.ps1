[CmdletBinding()]
param(
    [string]$Manifest = "",
    [string]$DistDir = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$entry = Join-Path $PSScriptRoot "build_release.py"
$python = (Get-Command python -CommandType Application -ErrorAction Stop).Source
$arguments = @($entry)
if ($Manifest.Length -gt 0) {
    $arguments += @("--manifest", $Manifest)
}
if ($DistDir.Length -gt 0) {
    $arguments += @("--dist-dir", $DistDir)
}

& $python @arguments
exit $LASTEXITCODE
