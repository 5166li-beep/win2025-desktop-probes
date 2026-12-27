[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildStatus,
    [string]$Binary = 'target\x86_64-pc-windows-msvc\release\win-probes.exe'
)
$ErrorActionPreference = 'Stop'
$env:WIN_PROBE_DISPOSABLE = '1'
$rows = [ordered]@{}
$report = [ordered]@{
    schema = 1
    commit = $env:GITHUB_SHA
    run = $env:GITHUB_RUN_ID
    attempt = $env:GITHUB_RUN_ATTEMPT
    utc = [DateTime]::UtcNow.ToString('o')
    image = $env:ImageOS
    image_version = $env:ImageVersion
    os = [Environment]::OSVersion.VersionString
    arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    toolchain = $env:RUSTUP_TOOLCHAIN
    build = $BuildStatus
    binary_sha256 = $null
    status = 'FAIL'
    checks = $rows
}
$checks = @('dependencies','codec','desktop','hotkeys','capsule','privacy','clipboard','uipi')
foreach ($check in $checks) {
    $rows[$check] = [ordered]@{status='BLOCKED'; data='Prerequisite unavailable'}
}

function Invoke-Probe([string]$Name) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Resolve-Path -LiteralPath $Binary).Path
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.ArgumentList.Add($Name)
    $process = [Diagnostics.Process]::Start($start)
    try {
        $read = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(30000)) {
            $process.Kill($true)
            throw "Timeout in $Name after 30 seconds"
        }
        $value = $read.GetAwaiter().GetResult() | ConvertFrom-Json -AsHashtable
        if (!$value -or $value -isnot [Collections.IDictionary]) { throw "Missing $Name JSON" }
        if ($process.ExitCode -ne 0 -or $value.Contains('error')) {
            throw "Exit $($process.ExitCode) $($value.error)"
        }
        $valid = switch ($Name) {
            'codec' { $value.crt_static -and $value.decoder -and $value.version -like 'libopus *' }
            'desktop' { $value.input_desktop -and $value.foreground -and $value.edit_caret }
            'hotkeys' {
                $value.nativeMachine -eq 0x8664 -and $value.unhooked -and
                $value.events.mask_before_release -and $value.events.sc_keymenu -eq 0 -and
                $value.events.alt_swallowed -eq 2 -and $value.events.caps_swallowed -eq 2 -and
                $value.events.shift_caps_passed -and $value.events.caps_restored -and $value.events.focus_losses -eq 0
            }
            'capsule' {
                $value.clicks -eq 10 -and $value.samples.Count -eq 10 -and
                $value.losses -eq 0 -and $value.rss_mb -gt 0 -and $value.draw_rss_mb -gt 0 -and
                $value.renderer -eq 'GDI+' -and $value.draw_samples -eq 100 -and
                $value.draw_p95_ms -gt 0 -and $value.draw_p95_ms -lt 1 -and $value.draw_under_1ms
            }
            'privacy' {
                $value.fields.Count -eq 2 -and $value.fields[0].denied -and $value.fields[1].denied -eq $false -and
                $value.fields[0].ms -lt 180 -and $value.fields[1].ms -lt 180 -and
                $value.process_test -and $value.title_test -and $value.exact -and $value.password_empty -and
                $value.credential.child_match -and $value.credential.deleted -and
                $value.credential.read_after_delete -eq 'ERROR_NOT_FOUND'
            }
            'uipi' {
                $value.self_rid -eq 8192 -and $value.target_rid -eq 12288 -and
                $value.lookup_samples -eq 100 -and $value.lookup_p95_ms -gt 0 -and $value.lookup_p95_ms -lt 0.1 -and
                $value.foreground_hook -and $value.same_il_control -and $value.sendinput_count -eq 0 -and
                $value.target_empty -and $value.uipi_blocked_sendinput
            }
            'clipboard' {
                $flags = $value.clipboard.isolation
                $image = $value.clipboard.image
                $value.samples -eq 100 -and $null -ne $value.max_ms -and $value.max_ms -lt 50 -and
                $value.clipboard.restored -and $value.clipboard.stale_restore_refused -and
                $value.clipboard.sequence_changed -and $value.clipboard.final_verified -and
                $flags.ExcludeClipboardContentFromMonitorProcessing -eq 1 -and
                $flags.CanIncludeInClipboardHistory -eq 0 -and $flags.CanUploadToCloudClipboard -eq 0 -and
                $image.dib_bytes -eq 10485760 -and $image.dib_sha256_before -match '^[0-9a-f]{64}$' -and
                $image.dib_sha256_before -ceq $image.dib_sha256_after -and $image.byte_equal -and
                $image.isolation_cleared -and $image.paste_verified -and $image.fence_ok -and
                $image.fence_timeout_ms -eq 120 -and $image.reader_interval_ms -eq 3 -and $image.reader_reads -ge 5 -and
                $image.reader_busy -gt 0 -and $image.reader_mean_ms -gt 0
            }
        }
        if (!$valid) {
            $rows[$Name].data = $value
            throw "Incomplete or out-of-range evidence from $Name"
        }
        return $value
    } finally { $process.Dispose() }
}

function Write-Reports {
    $dir = New-Item -ItemType Directory -Path reports -Force
    $report | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath (Join-Path $dir 'report.json') -Encoding utf8
    $md = @(
        "# Windows 2025 / $($report.status)"
        ""
        "Commit $($report.commit) · Run $($report.run) / $($report.attempt) · $($report.utc)"
        ""
        "$($report.os) · $($report.arch) · $($report.image) $($report.image_version) · $($report.toolchain)"
        ""
        "Build $BuildStatus · SHA-256 $($report.binary_sha256)"
        ""
        '| Check | Status | Evidence |'
        '|---|---|---|'
        foreach ($name in $checks) {
            $row = $rows[$name]
            $evidence = ConvertTo-Json -InputObject $row.data -Depth 12 -Compress
            $safe = [Net.WebUtility]::HtmlEncode($evidence.Replace('|','/'))
            "| $name | $($row.status) | <code>$safe</code> |"
        }
    )
    $md | Set-Content -LiteralPath (Join-Path $dir 'report.md') -Encoding utf8
    if ($env:GITHUB_STEP_SUMMARY) { $md | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8 }
}

try {
    if ($BuildStatus -eq 'success') {
        $report.binary_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $Binary).Hash
        foreach ($name in $checks) {
            try {
                if ($name -eq 'dependencies') {
                    & "$PSScriptRoot/check-dependencies.ps1" -SelfTest
                    $data = @(& "$PSScriptRoot/check-dependencies.ps1" -Binary $Binary)
                } else {
                    $data = Invoke-Probe $name
                }
                $rows[$name] = [ordered]@{status='PASS'; data=$data}
            } catch {
                $state = if ($name -eq 'desktop') {'BLOCKED'} else {'FAIL'}
                if ($rows[$name].data -is [Collections.IDictionary]) {
                    $rows[$name].status = $state
                    $rows[$name]['error'] = $_.Exception.Message
                } else {
                    $rows[$name] = [ordered]@{status=$state; data=$_.Exception.Message}
                }
                if ($name -in 'dependencies','codec','desktop') { break }
            }
        }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Binary).Hash -ne $report.binary_sha256) {
            throw 'Binary changed during verification'
        }
        $states = @($rows.Values | ForEach-Object { $_.status })
        if ($states -contains 'FAIL') { $report.status = 'FAIL' }
        elseif ($states -contains 'BLOCKED') { $report.status = 'BLOCKED' }
        else { $report.status = 'PASS' }
    }
} catch {
    $report['error'] = $_.Exception.Message
} finally {
    Write-Reports
}
if ($report.status -ne 'PASS') { throw "Verification $($report.status). See report.json." }
