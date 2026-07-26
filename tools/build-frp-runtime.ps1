[CmdletBinding()]
param(
    [switch]$BootstrapDependencies,
    [switch]$ValidateOnly,
    [ValidateNotNullOrEmpty()]
    [string]$OutputDir = "build/frp/windows-amd64"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$ExpectedVersion = "0.69.1"
$ExpectedTag = "v$ExpectedVersion"
$ExpectedCommit = "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb"
$ExpectedTarget = "windows-amd64"

function Get-NormalizedAbsolutePath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$BasePath
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }

    return [System.IO.Path]::GetFullPath((Join-Path -Path $BasePath -ChildPath $Path))
}

function Test-PathWithin {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Candidate,
        [Parameter(Mandatory = $true)]
        [string]$Parent
    )

    $separator = [System.IO.Path]::DirectorySeparatorChar
    $normalizedCandidate = [System.IO.Path]::GetFullPath($Candidate).TrimEnd('\', '/')
    $normalizedParent = [System.IO.Path]::GetFullPath($Parent).TrimEnd('\', '/')

    return $normalizedCandidate.Equals(
        $normalizedParent,
        [System.StringComparison]::OrdinalIgnoreCase) -or
        $normalizedCandidate.StartsWith(
            $normalizedParent + $separator,
            [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-NoReparsePointInPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $currentPath = [System.IO.Path]::GetFullPath($Path)
    while ($true) {
        $attributes = $null
        try {
            # GetAttributes inspects the path entry itself, including junctions
            # and symbolic links, without requiring the entry to be a directory.
            $attributes = [System.IO.File]::GetAttributes($currentPath)
        }
        catch [System.IO.FileNotFoundException] {
            # A missing component is expected for a not-yet-created output path.
        }
        catch [System.IO.DirectoryNotFoundException] {
            # Continue walking upward until an existing ancestor is reached.
        }
        catch {
            throw "Unable to inspect output path component '$currentPath'; refusing to write through an unverified path.`n$($_.Exception.Message)"
        }

        if ($null -ne $attributes -and
            ($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to write FRP runtime artifacts through reparse point: $currentPath"
        }

        $parent = [System.IO.Directory]::GetParent($currentPath)
        if ($null -eq $parent -or
            $parent.FullName.Equals($currentPath, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $currentPath = $parent.FullName
    }
}

function Get-ApplicationPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [Parameter(Mandatory = $true)]
        [string]$InstallHint
    )

    $command = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -eq $command) {
        throw "$Name was not found on PATH. $InstallHint"
    }

    return $command.Source
}

function Invoke-CheckedNativeCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$FailureMessage,
        [switch]$EchoOutput
    )

    $savedErrorActionPreference = $ErrorActionPreference
    try {
        # PowerShell 5.1 can promote native stderr records to terminating errors
        # under Stop, which would hide the native exit code and diagnostic text.
        $ErrorActionPreference = "Continue"
        $commandOutput = @(& $FilePath @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
    $outputText = $commandOutput -join [System.Environment]::NewLine

    if ($EchoOutput -and $outputText.Length -gt 0) {
        Write-Host $outputText
    }
    if ($exitCode -ne 0) {
        if ($outputText.Length -gt 0) {
            throw "$FailureMessage (exit code $exitCode).`n$outputText"
        }
        throw "$FailureMessage (exit code $exitCode)."
    }

    return $outputText
}

function Assert-CleanGitWorktree {
    param(
        [Parameter(Mandatory = $true)]
        [string]$GitPath,
        [Parameter(Mandatory = $true)]
        [string[]]$GitPrefix
    )

    $status = Invoke-CheckedNativeCommand `
        -FilePath $GitPath `
        -Arguments ($GitPrefix + @("status", "--porcelain", "--untracked-files=all")) `
        -FailureMessage "Unable to inspect the FRP submodule worktree"
    if ($status.Trim().Length -ne 0) {
        throw "FRP submodule has local changes. The pinned runtime must be built from an unmodified worktree.`n$status"
    }
}

function Get-Sha256Hex {
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$Bytes
    )

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha256.ComputeHash($Bytes)
        return (($hashBytes | ForEach-Object { $_.ToString("x2") }) -join "")
    }
    finally {
        $sha256.Dispose()
    }
}

function New-ManifestFileEntry {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Kind,
        [Parameter(Mandatory = $true)]
        [int]$ResourceId,
        [Parameter(Mandatory = $true)]
        [string]$FileName,
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Expected FRP output is missing: $Path"
    }

    $file = Get-Item -LiteralPath $Path
    if ($file.Length -le 0) {
        throw "Expected FRP output is empty: $Path"
    }

    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    return [pscustomobject][ordered]@{
        kind = $Kind
        resource_id = $ResourceId
        file_name = $FileName
        size = [long]$file.Length
        sha256 = $hash
    }
}

$SourceRoot = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath "..")).Path
$FrpSourceDir = [System.IO.Path]::GetFullPath(
    (Join-Path -Path $SourceRoot -ChildPath "third_party/frp"))
$AbsoluteOutputDir = Get-NormalizedAbsolutePath -Path $OutputDir -BasePath $SourceRoot
$DistDir = [System.IO.Path]::GetFullPath((Join-Path -Path $SourceRoot -ChildPath "dist"))

if (-not [System.IO.Path]::IsPathRooted($SourceRoot) -or
    -not [System.IO.Path]::IsPathRooted($AbsoluteOutputDir)) {
    throw "FRP source and output paths must resolve to absolute filesystem paths."
}
if (Test-PathWithin -Candidate $AbsoluteOutputDir -Parent $DistDir) {
    throw "Refusing to write FRP runtime artifacts into the repository dist directory: $AbsoluteOutputDir"
}
Assert-NoReparsePointInPath -Path $AbsoluteOutputDir
if (Test-Path -LiteralPath $AbsoluteOutputDir -PathType Leaf) {
    throw "FRP output path is an existing file, not a directory: $AbsoluteOutputDir"
}

if (-not (Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath ".gitmodules") -PathType Leaf) -or
    -not (Test-Path -LiteralPath (Join-Path -Path $FrpSourceDir -ChildPath ".git"))) {
    throw "third_party/frp is not an initialized Git submodule. Run 'git submodule update --init --recursive'."
}

$GitPath = Get-ApplicationPath -Name "git" -InstallHint "Install Git for Windows and retry."
$gitPrefix = @("-c", "safe.directory=$FrpSourceDir", "-C", $FrpSourceDir)
$actualTopLevel = Invoke-CheckedNativeCommand `
    -FilePath $GitPath `
    -Arguments ($gitPrefix + @("rev-parse", "--show-toplevel")) `
    -FailureMessage "Unable to inspect the FRP submodule"
$actualTopLevel = [System.IO.Path]::GetFullPath($actualTopLevel.Trim())
if (-not $actualTopLevel.Equals($FrpSourceDir, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "third_party/frp is not a standalone Git worktree (top level: $actualTopLevel)."
}

$actualCommit = (Invoke-CheckedNativeCommand `
    -FilePath $GitPath `
    -Arguments ($gitPrefix + @("rev-parse", "HEAD")) `
    -FailureMessage "Unable to read the FRP submodule commit").Trim()
if ($actualCommit -cne $ExpectedCommit) {
    throw "FRP commit mismatch: expected $ExpectedCommit, got $actualCommit."
}

$actualTag = (Invoke-CheckedNativeCommand `
    -FilePath $GitPath `
    -Arguments ($gitPrefix + @("describe", "--tags", "--exact-match", "HEAD")) `
    -FailureMessage "FRP HEAD is not at the pinned tag $ExpectedTag").Trim()
if ($actualTag -cne $ExpectedTag) {
    throw "FRP tag mismatch: expected $ExpectedTag, got $actualTag."
}

Assert-CleanGitWorktree -GitPath $GitPath -GitPrefix $gitPrefix

$GoModPath = Join-Path -Path $FrpSourceDir -ChildPath "go.mod"
if (-not (Test-Path -LiteralPath $GoModPath -PathType Leaf)) {
    throw "Pinned FRP go.mod is missing: $GoModPath"
}
$goMod = [System.IO.File]::ReadAllText($GoModPath)
if ($goMod -notmatch "(?m)^go 1\.25\.0\r?$") {
    throw "FRP go.mod no longer requires exactly Go 1.25.0."
}

# Pin every caller-controlled Go setting that can select another toolchain,
# workspace, target baseline, compiler experiment, crypto mode, network
# routing exception, or implicit build flag.
# Disable automatic VCS stamping so the enclosing repository revision and
# dirty state cannot change binaries built from the pinned submodule commit.
# These must be set before even querying `go version`.
$env:GOTOOLCHAIN = "local"
$env:GOWORK = "off"
$env:GOENV = "off"
$env:GOAMD64 = "v1"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
$env:GOFLAGS = "-buildvcs=false"
$env:GOEXPERIMENT = ""
$env:GOFIPS140 = "off"
$env:GOPRIVATE = ""
$env:GONOPROXY = "none"
$env:GONOSUMDB = "none"
$env:GOINSECURE = ""

if (-not $BootstrapDependencies) {
    # Prevent both proxy and checksum-database network access in offline mode.
    $env:GOPROXY = "off"
    $env:GOSUMDB = "off"
}

$GoPath = Get-ApplicationPath -Name "go" -InstallHint "Install Go 1.25.x for windows/amd64 and retry."
$goVersion = (Invoke-CheckedNativeCommand `
    -FilePath $GoPath `
    -Arguments @("version") `
    -FailureMessage "Unable to query the Go toolchain version").Trim()
if ($goVersion -notmatch "^go version go1\.25\.\d+ windows/amd64$") {
    throw "Go toolchain mismatch: expected 'go version go1.25.x windows/amd64', got '$goVersion'."
}

Write-Host "FRP source: $FrpSourceDir"
Write-Host "FRP output: $AbsoluteOutputDir"
Write-Host "FRP commit: $actualCommit"
Write-Host "Go toolchain: $goVersion"

Push-Location -LiteralPath $FrpSourceDir
try {
    if ($BootstrapDependencies) {
        [void](Invoke-CheckedNativeCommand `
            -FilePath $GoPath `
            -Arguments @("mod", "download") `
            -FailureMessage "Failed to bootstrap the pinned FRP Go modules" `
            -EchoOutput)
        Assert-CleanGitWorktree -GitPath $GitPath -GitPrefix $gitPrefix
    }

    if ($ValidateOnly) {
        Write-Host "FRP dependency contract validation succeeded for $ExpectedTarget."
        return
    }

    Assert-NoReparsePointInPath -Path $AbsoluteOutputDir
    [System.IO.Directory]::CreateDirectory($AbsoluteOutputDir) | Out-Null
    Assert-NoReparsePointInPath -Path $AbsoluteOutputDir
    $frpcPath = Join-Path -Path $AbsoluteOutputDir -ChildPath "frpc.exe"
    $frpsPath = Join-Path -Path $AbsoluteOutputDir -ChildPath "frps.exe"
    $manifestPath = Join-Path -Path $AbsoluteOutputDir -ChildPath "frp-manifest.json"

    # A failed rebuild must never leave an old manifest describing stale binaries.
    if (Test-Path -LiteralPath $manifestPath) {
        Assert-NoReparsePointInPath -Path $manifestPath
        Remove-Item -LiteralPath $manifestPath -Force
    }

    try {
        Assert-NoReparsePointInPath -Path $frpcPath
        [void](Invoke-CheckedNativeCommand `
            -FilePath $GoPath `
            -Arguments @(
                "build", "-mod=readonly", "-trimpath", "-ldflags", "-s -w",
                "-tags", "frpc,noweb", "-o", $frpcPath, "./cmd/frpc") `
            -FailureMessage "Failed to build the pinned FRP client" `
            -EchoOutput)
        Assert-NoReparsePointInPath -Path $frpsPath
        [void](Invoke-CheckedNativeCommand `
            -FilePath $GoPath `
            -Arguments @(
                "build", "-mod=readonly", "-trimpath", "-ldflags", "-s -w",
                "-tags", "frps,noweb", "-o", $frpsPath, "./cmd/frps") `
            -FailureMessage "Failed to build the pinned FRP server" `
            -EchoOutput)
    }
    catch {
        if (-not $BootstrapDependencies) {
            throw "Offline FRP build failed. If the diagnostic below reports missing modules, run this script once with -BootstrapDependencies while network access is permitted, then retry.`n$($_.Exception.Message)"
        }
        throw
    }

    $frpcVersion = (Invoke-CheckedNativeCommand `
        -FilePath $frpcPath `
        -Arguments @("--version") `
        -FailureMessage "Unable to verify frpc.exe --version").Trim()
    if ($frpcVersion -cne $ExpectedVersion) {
        throw "frpc.exe version mismatch: expected $ExpectedVersion, got '$frpcVersion'."
    }
    Write-Host "frpc.exe --version: $frpcVersion"

    $frpsVersion = (Invoke-CheckedNativeCommand `
        -FilePath $frpsPath `
        -Arguments @("--version") `
        -FailureMessage "Unable to verify frps.exe --version").Trim()
    if ($frpsVersion -cne $ExpectedVersion) {
        throw "frps.exe version mismatch: expected $ExpectedVersion, got '$frpsVersion'."
    }
    Write-Host "frps.exe --version: $frpsVersion"

    $files = @(
        (New-ManifestFileEntry `
            -Kind "frpc" `
            -ResourceId 50110 `
            -FileName "frpc.exe" `
            -Path $frpcPath),
        (New-ManifestFileEntry `
            -Kind "frps" `
            -ResourceId 50111 `
            -FileName "frps.exe" `
            -Path $frpsPath)
    )

    $bundleInput = (($files |
        Sort-Object -Property kind |
        ForEach-Object {
            "{0}:{1}:{2}`n" -f $_.kind, $_.size, $_.sha256
        }) -join "")
    $bundleHash = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($bundleInput))

    $manifest = [ordered]@{
        schema_version = 1
        frp_version = $ExpectedVersion
        upstream_commit = $ExpectedCommit
        target = $ExpectedTarget
        bundle_sha256 = $bundleHash
        files = $files
    }
    $manifestJson = ($manifest | ConvertTo-Json -Depth 4) + "`n"
    Assert-NoReparsePointInPath -Path $manifestPath
    [System.IO.File]::WriteAllText(
        $manifestPath,
        $manifestJson,
        [System.Text.UTF8Encoding]::new($false))

    Write-Host "FRP manifest: $manifestPath"
    Write-Host "FRP bundle SHA-256: $bundleHash"
}
finally {
    Pop-Location
}
