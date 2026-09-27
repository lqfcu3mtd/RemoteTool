[CmdletBinding()]
param(
    [string]$BuildTree = (Join-Path $PSScriptRoot "..\build\msvc\x64-debug"),
    [string]$CTestPath = "D:\tools\mingw64\bin\ctest.exe",
    [ValidateRange(1, 1440)]
    [int]$DurationMinutes = 30
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$buildRoot = (Resolve-Path -LiteralPath $BuildTree).Path
if (-not (Test-Path -LiteralPath $CTestPath -PathType Leaf)) {
    throw "CTest executable not found: $CTestPath"
}

$testNames = @(
    "frp_config_generator_test",
    "control_frame_test",
    "control_request_ledger_test",
    "relay_grant_test",
    "frp_auth_plugin_test",
    "frp_auth_plugin_loopback_test",
    "windows_relay_crypto_test",
    "identity_binding_test",
    "pairing_workflow_test",
    "stage_e_pairing_loopback_test",
    "identity_repository_test",
    "windows_long_term_identity_provider_test",
    "windows_tls_identity_test"
)
$testPattern = "^($($testNames -join '|'))$"
$processNames = $testNames
$runId = [Guid]::NewGuid().ToString("N")
$logPath = Join-Path $buildRoot "stage_e_stability_$runId.log"
$duration = [TimeSpan]::FromMinutes($DurationMinutes)
$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$rounds = 0
$passedTests = 0
$failedTests = 0
$peakWorkingSet = 0L
$resourceSamples = 0
$minuteStats = @{}

function Write-LogLine([string]$Message) {
    Add-Content -LiteralPath $logPath -Value $Message -Encoding UTF8
}

Write-LogLine "Stage E stability start UTC=$([DateTime]::UtcNow.ToString('o')) duration_minutes=$DurationMinutes build_tree=$buildRoot expected_tests=$($testNames.Count)"
while ($stopwatch.Elapsed -lt $duration) {
    $rounds++
    $stdoutPath = Join-Path $buildRoot "stage_e_stability_$runId`_$rounds.stdout.tmp"
    $stderrPath = Join-Path $buildRoot "stage_e_stability_$runId`_$rounds.stderr.tmp"
    $arguments = @(
        "--test-dir", $buildRoot,
        "-R", $testPattern,
        "--output-on-failure",
        "--timeout", "120"
    )
    $roundWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $testProcess = Start-Process -FilePath $CTestPath -ArgumentList $arguments `
        -WorkingDirectory $repoRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath

    while ($true) {
        $testProcess.Refresh()
        if ($testProcess.HasExited) { break }

        $runningTests = @(Get-Process -Name $processNames -ErrorAction SilentlyContinue)
        if ($runningTests.Count -gt 0) {
            $sampleBytes = [long](($runningTests |
                Measure-Object -Property WorkingSet64 -Sum).Sum)
            $peakWorkingSet = [Math]::Max($peakWorkingSet, $sampleBytes)
            $resourceSamples++
            $minute = [int][Math]::Floor($stopwatch.Elapsed.TotalMinutes)
            if (-not $minuteStats.ContainsKey($minute)) {
                $minuteStats[$minute] = @{ Samples = 0; PeakBytes = 0L }
            }
            $minuteStats[$minute].Samples++
            $minuteStats[$minute].PeakBytes = [Math]::Max(
                $minuteStats[$minute].PeakBytes, $sampleBytes)
        }
        Start-Sleep -Milliseconds 200
    }
    $testProcess.WaitForExit()
    $roundWatch.Stop()
    $roundExit = [int]$testProcess.ExitCode
    $output = ""
    if (Test-Path -LiteralPath $stdoutPath) {
        $output += Get-Content -LiteralPath $stdoutPath -Raw
    }
    if (Test-Path -LiteralPath $stderrPath) {
        $output += Get-Content -LiteralPath $stderrPath -Raw
    }
    $summary = $output.Contains(
        "100% tests passed, 0 tests failed out of $($testNames.Count)")
    if ($roundExit -eq 0 -and $summary) {
        $passedTests += $testNames.Count
        Write-LogLine "round=$rounds exit_code=$roundExit tests=$($testNames.Count) passed=$($testNames.Count) failed=0 elapsed_ms=$([int]$roundWatch.Elapsed.TotalMilliseconds)"
    } else {
        $failedTests++
        Write-LogLine "round=$rounds exit_code=$roundExit tests=$($testNames.Count) passed=UNKNOWN failed=1 elapsed_ms=$([int]$roundWatch.Elapsed.TotalMilliseconds)"
        Write-LogLine $output.TrimEnd()
    }
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue

    if ($failedTests -gt 0) { break }
}

$stopwatch.Stop()
foreach ($minute in ($minuteStats.Keys | Sort-Object)) {
    $stats = $minuteStats[$minute]
    Write-LogLine "resource_minute=$minute samples=$($stats.Samples) peak_working_set_bytes=$($stats.PeakBytes)"
}
$exitCode = if ($failedTests -eq 0 -and $stopwatch.Elapsed -ge $duration) { 0 } else { 1 }
Write-LogLine "Stage E stability end UTC=$([DateTime]::UtcNow.ToString('o')) elapsed_seconds=$([int]$stopwatch.Elapsed.TotalSeconds) rounds=$rounds tests_passed=$passedTests failures=$failedTests resource_samples=$resourceSamples peak_working_set_bytes=$peakWorkingSet exit_code=$exitCode"
Write-Output "Stage E stability: rounds=$rounds tests_passed=$passedTests failures=$failedTests elapsed_seconds=$([int]$stopwatch.Elapsed.TotalSeconds) resource_samples=$resourceSamples peak_working_set_bytes=$peakWorkingSet exit_code=$exitCode"
Write-Output "Log: $logPath"
exit $exitCode
