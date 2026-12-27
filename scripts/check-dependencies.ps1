[CmdletBinding()]
param(
    [string]$Binary,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'

function Test-Imports([string[]]$Lines) {
    # Match the complete English /dependents sections including delay loads.
    $allowed = @(
        'advapi32.dll', 'bcrypt.dll', 'bcryptprimitives.dll', 'comctl32.dll',
        'd3d11.dll', 'dxgi.dll', 'comdlg32.dll', 'crypt32.dll', 'dbghelp.dll', 'dwmapi.dll', 'gdi32.dll',
        'gdiplus.dll', 'imm32.dll', 'iphlpapi.dll', 'kernel32.dll', 'kernelbase.dll',
        'mswsock.dll', 'ncrypt.dll', 'ntdll.dll', 'ole32.dll', 'oleaut32.dll',
        'powrprof.dll', 'propsys.dll', 'psapi.dll', 'rpcrt4.dll', 'secur32.dll',
        'shell32.dll', 'shlwapi.dll', 'user32.dll',
        'userenv.dll', 'uxtheme.dll', 'version.dll', 'winmm.dll', 'winspool.drv',
        'ws2_32.dll', 'wtsapi32.dll', 'normaliz.dll', 'wintrust.dll',
        'api-ms-win-core-synch-l1-2-0.dll', 'api-ms-win-core-synch-l1-1-0.dll',
        'api-ms-win-core-winrt-l1-1-0.dll', 'api-ms-win-core-winrt-error-l1-1-0.dll',
        'api-ms-win-core-winrt-string-l1-1-0.dll'
    )
    $inSection = $false
    $summary = $false
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $Lines) {
        $item = $line.Trim()
        if ($item -match '^Image has the following (delay load )?dependencies:$') {
            $inSection = $true
            continue
        }
        if ($item -eq 'Summary') { $summary = $true; $inSection = $false; continue }
        if (!$item) { continue }
        if (!$inSection) {
            if ($item -match '\.(dll|drv|ocx)$') { throw 'Unparsed import outside section' }
            continue
        }
        if ($item -notin $allowed) {
            throw "Forbidden or unrecognized import: $item"
        }
        $names.Add($item.ToLowerInvariant())
    }
    if (!$summary -or $names.Count -eq 0 -or $names -notcontains 'kernel32.dll') {
        throw 'Missing or truncated dumpbin output'
    }
    $names | Sort-Object -Unique
}

if ($SelfTest) {
    $good = @('Image has the following dependencies:', '', '    KERNEL32.dll', ' user32.DLL')
    $actual = @(Test-Imports ($good + 'Summary'))
    if ($actual.Count -ne 2) { throw 'System imports rejected' }
    foreach ($bad in 'opus.dll','libopus-0.dll','VCRUNTIME140_1.dll','MSVCP140.dll',
        'ucrtbase.dll','api-ms-win-crt-runtime-l1-1-0.dll','api-ms-win-core-fake-l1-1-0.dll',
        'other.dll','extra module.dll','plugin.ocx') {
        $rejected = $false
        try { Test-Imports ($good + @('Image has the following delay load dependencies:', $bad, 'Summary')) | Out-Null }
        catch { $rejected = $true }
        if (!$rejected) { throw "Unexpected import accepted: $bad" }
    }
    foreach ($case in @(@('Summary'), $good)) {
        $rejected = $false
        try { Test-Imports $case | Out-Null } catch { $rejected = $true }
        if (!$rejected) { throw 'Malformed dump accepted' }
    }
    Write-Host 'Dependency parser tests passed'
    return
}

$env:VSLANG = '1033'
$lines = & dumpbin.exe /nologo /dependents $Binary
if ($LASTEXITCODE -ne 0) { throw "dumpbin failed ($LASTEXITCODE)" }
$imports = @(Test-Imports $lines)
foreach ($name in $imports) {
    if ($name -notlike 'api-ms-*' -and !(Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) $name) -PathType Leaf)) {
        throw "Not installed in System32: $name"
    }
    if (Test-Path -LiteralPath (Join-Path (Split-Path $Binary) $name)) {
        throw "Local DLL shadows system dependency: $name"
    }
}
$imports
