# One bounded process per independent desktop experiment.
function Invoke-JsonProcess([string]$File, [string[]]$Parameters, [int]$Seconds, [string]$Application) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Resolve-Path -LiteralPath $File).Path
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    foreach ($item in $Parameters) { $start.ArgumentList.Add($item) }
    if ($Application) { $start.Environment['PROBE_BROWSER'] = $Application }
    [void]$start.Environment.Remove('WIN_PROBE_CHILD_DIR')
    if ($script:childDir -and $File -eq $Binary) { $start.Environment['WIN_PROBE_CHILD_DIR'] = $script:childDir }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $read = $process.StandardOutput.ReadToEndAsync()
        $discard = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(1000*$Seconds)) {
            $process.Kill($true)
            throw "Timeout after $Seconds seconds"
        }
        if (!$read.Wait(2000)) { throw 'Output pipe timeout' }
        try { $value = $read.Result | ConvertFrom-Json -AsHashtable -Depth 32 }
        catch { throw 'Malformed probe JSON' }
        if ($value -isnot [Collections.IDictionary]) { throw 'Missing probe JSON' }
        if ($process.ExitCode -ne 0 -or $value.Contains('error')) {
            throw "Exit $($process.ExitCode) $($value.error)"
        }
        return $value
    } finally { $process.Dispose() }
}

function Initialize-Observer([string]$Directory, [string]$Source, [string]$ExpectedHash) {
    $system = [Environment]::SystemDirectory
    $privileges = & "$system\whoami.exe" /priv /fo csv /nh 2>$null
    $available = @{exit_code=$LASTEXITCODE}
    foreach ($name in 'SeAssignPrimaryTokenPrivilege','SeIncreaseQuotaPrivilege','SeImpersonatePrivilege') {
        if (!$available.exit_code) { $available[$name] = [bool]($privileges -match ('^\s*"?{0}"?,' -f $name)) }
    }
    $context['privileges'] = $available
    function Set-ProbeAcl([string]$Target, [string[]]$Options) {
        & "$system\icacls.exe" $Target @Options 2>&1 | Out-Null
        if ($LASTEXITCODE) { throw "ACL operation failed ($LASTEXITCODE)" }
    }
    # Keep writable temporary data separate from both executable search directories.
    Set-ProbeAcl $Source @('/verify')
    Set-ProbeAcl $Directory @('/grant:r','*S-1-5-18:(OI)(CI)F','*S-1-5-32-544:(OI)(CI)F','*S-1-5-11:(OI)(CI)RX')
    Set-ProbeAcl $Directory @('/inheritance:r')
    $scratch = [IO.Directory]::CreateDirectory((Join-Path $Directory 'scratch')).FullName
    Set-ProbeAcl $scratch @('/grant:r','*S-1-5-11:(OI)(CI)M')
    Set-ProbeAcl $scratch @('/setintegritylevel','(OI)(CI)M')
    $image = Join-Path $Directory 'observer.exe'
    [IO.File]::WriteAllBytes($image,[IO.File]::ReadAllBytes($Source))
    Set-ProbeAcl $image @('/verify')
    $pin = [IO.File]::OpenRead($image)
    try {
        $hash = (Get-FileHash -InputStream $pin -Algorithm SHA256).Hash
        if ($hash -cne $ExpectedHash) { throw 'Child image mismatch' }
        $context['child_sha256'] = $hash
        $script:childDir = $Directory
        return $pin
    } catch { $pin.Dispose(); throw }
}

function New-Facts {
    $result = [ordered]@{}
    foreach ($i in 1..12) { $result["K$i"] = @{status='BLOCKED'; reason='Prerequisite unavailable'} }
    $result
}
function Get-Sample([string]$Name, [string]$Application) {
    try {
        if ($Name -in 'ole','wpf','document','sheet','capture') {
            $shell = (Get-Command powershell.exe -ErrorAction Stop).Source
            $arguments = @('-STA','-NoProfile','-NonInteractive','-File',"$PSScriptRoot/formats.ps1",'-Kind',$Name)
            return Invoke-JsonProcess $shell $arguments 30
        }
        $timeout = if ($Name -eq 'browser') {90} else {45}
        Invoke-JsonProcess $Binary @($Name) $timeout $Application
    } catch {
        $state = if ($Name -in 'document','sheet','capture','editor') {'BLOCKED'} else {'FAIL'}
        $reason = $_.Exception.Message
        if ($reason -notmatch '^(Timeout after|Exit [0-9]+ |Missing probe|Malformed probe|Output pipe)') { $reason = 'process unavailable' }
        @{status=$state; reason=$reason}
    }
}

function Find-Browsers {
    $publisher = (Get-Item -LiteralPath "$env:SystemRoot\System32\user32.dll").VersionInfo.CompanyName
    $seen = @{}
    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)})
    $clients = @(Get-ChildItem 'HKLM:\SOFTWARE\Clients\StartMenuInternet' -ErrorAction SilentlyContinue |
        ForEach-Object { Get-Item -LiteralPath "$($_.PSPath)\shell\open\command" -ErrorAction SilentlyContinue } |
        ForEach-Object { $_.GetValue('') })
    foreach ($root in $roots) {
        if (!$root) { continue }
        # Use installed application registrations, never take a command line from the user profile.
        foreach ($file in Get-ChildItem "$root\*\*\Application\*.exe" -File -ErrorAction SilentlyContinue) {
            $key = "HKLM:\SOFTWARE\Classes\Applications\$($file.Name)\shell\open\command"
            $registered = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
            $pattern = '^\s*"?' + [regex]::Escape($file.FullName) + '"?(?:\s|$)'
            $client = [bool]($clients -match $pattern)
            if (!$client -and (!$registered -or $registered.GetValue('') -notmatch $pattern)) { continue }
            if ($seen.Contains($file.Name)) { continue }
            $seen[$file.Name] = $true
            [pscustomobject]@{ path=$file.FullName; version=(@($file.VersionInfo.FileMajorPart,$file.VersionInfo.FileMinorPart,$file.VersionInfo.FileBuildPart,$file.VersionInfo.FilePrivatePart) -join '.')
                client=$client; system=($publisher -and $file.VersionInfo.CompanyName -eq $publisher) }
        }
    }
}
function Get-CombinedStatus($Parts) {
    $states = @($Parts | ForEach-Object { $_.status })
    if (!$states.Count -or @($states | Where-Object { $_ -notin 'PASS','BLOCKED','MEASURED' }).Count) { return 'FAIL' }
    if ($states -contains 'BLOCKED' -and $states -notcontains 'MEASURED' -and $states -notcontains 'PASS') { return 'BLOCKED' }
    'MEASURED'
}
function Get-BurstStatus($Samples, [switch]$Medium, [int]$Target) {
    if ($Samples -is [Collections.IDictionary] -and $Samples.status -in 'FAIL','BLOCKED') { return $Samples.status }
    if ($Medium -and !$Samples.Count) { return 'BLOCKED' }
    if ($Samples.Count -ne 4 -or ($Samples.units -join ',') -ne '32,80,160,320') { return 'FAIL' }
    $status = 'PASS'
    foreach ($s in $Samples) {
        if ($Medium) {
            if ($s.sender_rid -ne 8192 -or !$Target -or $s.target_rid -ne $Target) { return 'FAIL' }
            if ($s.status -eq 'MEASURED' -and $s.injection_rejected -and $s.sent -eq 0 -and
                $s.received_units -eq 0 -and $null -ne $s.send_us -and $s.observed_ms -ge 350) {
                $status = 'MEASURED'
                continue
            }
        }
        if ($null -eq $s.send_us -or $s.status -ne 'PASS' -or !$s.exact -or $s.sent -ne 2*$s.units -or $s.received_units -ne $s.units -or
            $s.missing_units -ne 0 -or $s.extra_units -ne 0 -or $s.reordered -or $null -eq $s.first_exact_ms) { return 'FAIL' }
    }
    $status
}
function Get-Page([object]$App) {
    if (!$App) { return @{status='BLOCKED'; reason='no registered browser candidate'} }
    $v = Get-Sample 'browser' $App.path
    $v['version'] = $App.version
    if ($v.K6 -or $v.K8) {
        foreach ($key in 'K6','K8') {
            if ($v[$key].status -in 'MEASURED','PASS' -and
                (!(Test-Peer $v.identity) -or !$v.clean_exit -or $v.sender_rid -ne 12288)) {
                $v[$key].status = 'FAIL'
                $v[$key]['error'] = 'Unverified browser peer'
            }
        }
    }
    try { $v['image_sha256'] = (Get-FileHash -LiteralPath $App.path -Algorithm SHA256).Hash }
    catch { $v['status']='FAIL'; $v['reason']='browser hash unavailable' }
    $v
}
function Get-Part($Group,[string]$Name) {
    if ($Group[$Name]) { return $Group[$Name] }
    if ($Group.status -in 'FAIL','BLOCKED') { return $Group }
    @{status='FAIL';reason="missing $Name"}
}
function Invoke-Kernel {
    $cross = Get-Sample 'cross'
    foreach ($id in 'K1','K2','K3','K4','K5','K7') {
        $row = Get-Part $cross $id
        if ($row.status -in 'PASS','MEASURED' -and (!(Test-Peer $cross.identity) -or !(Test-CrossRow $id $row))) {
            $row.status = 'FAIL'
            $row['error'] = 'Incomplete or inconsistent observation'
        }
        $facts[$id] = $row
    }
    $context['cross'] = $cross.identity
    if ($cross.identity -and (!$cross.clean_exit -or !(Test-Peer $cross.identity))) { $context['peer_failure'] = $true }

    $native = Get-Sample 'native'
    $large = Get-Sample 'dib'
    $ole = Get-Sample 'ole'
    $wpf = Get-Sample 'wpf'
    $doc = Get-Sample 'document'
    $sheet = Get-Sample 'sheet'
    if ($large.status -eq 'PASS' -and ($large.pixel_bytes -ne 33177600 -or $large.dib_bytes -ne 33177640 -or
        !$large.byte_equal -or $large.sha256_before -notmatch '^[a-f0-9]{64}$' -or $large.sha256_before -cne $large.sha256_after)) {
        $large.status = 'FAIL'
    }
    $capture = @{status='BLOCKED';reason='capture not started'}
    $facts.K10 = [ordered]@{status=(Get-CombinedStatus @($large,$ole,$wpf,$doc,$sheet,$capture))
        dib=$large; ole=$ole; wpf=$wpf; document=$doc; sheet=$sheet; capture=$capture}
    $layout = Get-Sample 'layouts'
    if ($layout.clean_exit -eq $false) { $layout['status']='FAIL' }
    if (!$layout.status) {
        $layout['status'] = if (!$layout.restored) {'FAIL'} else {Get-CombinedStatus @($layout['00000411'],$layout['00000412'])}
    }
    $facts.K11 = $layout
    $screen = Get-Sample 'screen'
    try { $apps = @(Find-Browsers | Sort-Object client -Descending -Stable) } catch { $apps = @(); $context['discovery_error'] = $_.Exception.HResult }
    $page = Get-Page ($apps | Where-Object system | Select-Object -First 1)
    $second = Get-Page ($apps | Where-Object { !$_.system } | Select-Object -First 1)
    foreach ($pair in @(@('system_browser',$page),@('additional_browser',$second))) {
        $current = $pair[1]
        $context[$pair[0]] = [ordered]@{version=$current.version; image_sha256=$current.image_sha256
            pid=$current.browser_pid; rid=$current.browser_rid; sender_rid=$current.sender_rid; identity=$current.identity; clean_exit=$current.clean_exit}
        if ($current.clean_exit -eq $false) { $context['peer_failure'] = $true }
    }
    $primaryPaste = Get-Part $page 'K6'
    $otherPaste = Get-Part $second 'K6'
    $pasteState = if ($otherPaste.status -eq 'FAIL') { 'FAIL' } else { $primaryPaste.status }
    $facts.K6 = [ordered]@{status=$pasteState; system=$primaryPaste; additional=$otherPaste}
    $editor = Get-Command code.cmd -ErrorAction SilentlyContinue
    $optional = if ($editor) {
        $exe = Join-Path (Split-Path (Split-Path $editor.Source)) 'Code.exe'
        if (Test-Path -LiteralPath $exe -PathType Leaf) { Get-Sample 'editor' $exe }
        else { @{status='BLOCKED';reason='editor binary unavailable'} }
    } else { @{status='BLOCKED';reason='editor launcher unavailable'} }
    $uia = Get-Part $page 'K8'
    $uiaState = if ($uia.status -eq 'MEASURED' -and $uia.full_page.status -ne 'MEASURED') { 'BLOCKED' } else { $uia.status }
    $facts.K8 = [ordered]@{status=$uiaState; browser=$uia; additional=(Get-Part $second 'K8'); editor=$optional}
    $edit = if ($native.samples) { @($native.samples | Where-Object { !$_.medium_sender }) } else { $native }
    $text = if ($page.K9) { $page.K9.textarea } else { $page }
    $rich = if ($page.K9) { $page.K9.contenteditable } else { $page }
    $statuses = @((Get-BurstStatus $edit),(Get-BurstStatus $text),(Get-BurstStatus $rich))
    $state = if ('FAIL' -in $statuses) {'FAIL'} elseif ('BLOCKED' -in $statuses) {'BLOCKED'} else {'PASS'}
    $middle = @($native.samples | Where-Object medium_sender)
    $mediumStates = @((Get-BurstStatus $middle -Medium -Target 12288),
        (Get-BurstStatus $page.K9.medium.textarea -Medium -Target $page.browser_rid),
        (Get-BurstStatus $page.K9.medium.contenteditable -Medium -Target $page.browser_rid))
    if ('FAIL' -in $mediumStates -or ($middle.Count -and (!(Test-Peer $native.identity) -or $native.target_rid -ne 12288)) -or
        ($page.K9.medium -and (!(Test-Peer $page.identity) -or !$page.clean_exit))) { $state = 'FAIL' }
    if ($state -eq 'PASS' -and 'BLOCKED' -in $mediumStates) { $state = 'BLOCKED' }
    if ($state -eq 'PASS' -and 'MEASURED' -in $mediumStates) { $state = 'MEASURED' }
    $facts.K9 = [ordered]@{status=$state; native=$native; textarea=$text; contenteditable=$rich; medium_browser=$page.K9.medium}
    $f11 = Get-Part $page 'K12'
    $facts.K12 = [ordered]@{status=(Get-CombinedStatus @((Get-Part $screen 'borderless'),(Get-Part $screen 'exclusive'),$f11))
        native=$screen; f11=$f11}
    $capture = Get-Sample 'capture'
    $facts.K10.capture = $capture
    $facts.K10.status = Get-CombinedStatus @($large,$ole,$wpf,$doc,$sheet,$capture)
}

function Show-Bursts($List) {
    if ($List -is [Collections.IDictionary]) { return "$($List.status) $($List.reason)" }
    if (!$List.Count) { return 'BLOCKED' }
    ($List | ForEach-Object {
        if ($_.sent -eq 0 -and $_.received_units -eq 0) { "$($_.units) injection rejected ($($_.send_us)us)" }
        elseif ($null -eq $_.received_units) { "$($_.units) $($_.status)" }
        else { "$($_.units)→$($_.received_units) missing=$($_.missing_units) extra=$($_.extra_units) reordered=$($_.reordered) send=$($_.send_us)us exact=$($_.first_exact_ms)ms" }
    }) -join ', '
}
function Format-Fact([string]$Id,$Row) {
    if ($Row.reason) { return $Row.reason }
    if ($Row.error) { return $Row.error }
    switch ($Id) {
        'K1' { "down/up · target $($Row.target_down_up -join '/') · LL $($Row.ll_down_up -join '/') · async $($Row.async_transitions_down_up -join '/') in $($Row.async_samples) polls · raw $($Row.raw_down_up -join '/') · raw errors $($Row.raw_errors) · high raw $($Row.high_control.raw_down_up -join '/')" }
        'K2' { "registered=$($Row.registered) · injected=$($Row.sendinput_count) · WM_HOTKEY=$($Row.wm_hotkey_count) · received=$($Row.received)" }
        'K3' { "foreground $($Row.win_event_count) (registered=$($Row.win_event_registered)) · shell $($Row.shell_count) (registered=$($Row.shell_registered))" }
        'K4' { "above=$($Row.above) · down/up $($Row.down_up -join '/') · focus losses $($Row.losses)" }
        'K5' { "renders $($Row.render_count) · PID $($Row.events.pid -join ',') · high=$($Row.opener_is_high) · text=$($Row.text_match) · restored=$($Row.restored)" }
        'K6' {
            foreach ($name in 'system','additional') {
                $r = $Row[$name]
                if (!$r.events) { "$name $($r.status) $($r.reason) $($r.error)" }
                else { "$name $($r.status) · PID top/focus $($r.top_pid)/$($r.focus_pid) · DOM pastes $($r.dom_pastes) · renders $($r.render_count) · PID $($r.events.pid -join ',') ($($r.events.to_top -join ',')/$($r.events.to_focus -join ',')) · intervals ms $(@($r.events | Select-Object -Skip 1 | ForEach-Object interval_ms) -join ',') · sampled opens $($r.observed_opens.Count) · title=$($r.title_exact) in $($r.first_exact_ms) ms · read metric $($r.browser_reads.status) $($r.browser_reads.count) intervals ms $($r.browser_reads.interval_ms -join ',') · total API reads $($r.total_read_calls.status)" }
            }
        }
        'K7' { "packet $($Row.packet_time_before)/$($Row.packet_time_after) · pending/reply/dispatch/readback $($Row.pending_us)/$($Row.reply_observed_us)/$($Row.dispatch_start_us)/$($Row.readback_us) us · early=$($Row.returned_before_dispatch)" }
        'K8' {
            $r = $Row.browser
            "browser $($r.status) $($r.reason) · password=$($r.focused.IsPassword) · type $($r.focused.ControlType) · rect $($r.focused.BoundingRectangle -join ',') · live $($r.live_events_before)/$($r.live_events_after) · WM_GETOBJECT $($r.wm_getobject) · page $($r.full_page.status) $($r.full_page.web_enabled_transition) · editor $($Row.editor.status)"
        }
        'K9' {
            if ($Row.native.reason) { "EDIT $($Row.native.status) $($Row.native.reason)" }
            "EDIT $(Show-Bursts @($Row.native.samples | Where-Object { !$_.medium_sender }))"
            "EDIT medium $(Show-Bursts @($Row.native.samples | Where-Object medium_sender))"
            "textarea $(Show-Bursts $Row.textarea)"
            "contenteditable $(Show-Bursts $Row.contenteditable)"
            if ($Row.medium_browser) {
                "textarea medium $(Show-Bursts $Row.medium_browser.textarea)"
                "contenteditable medium $(Show-Bursts $Row.medium_browser.contenteditable)"
            }
        }
        'K10' {
            "DIB $($Row.dib.status) $($Row.dib.reason) · $($Row.dib.pixel_bytes) pixel bytes · $($Row.dib.dib_bytes) total · equal=$($Row.dib.byte_equal) · SHA-256 $($Row.dib.sha256_before) / $($Row.dib.sha256_after)"
            foreach ($name in 'ole','wpf','document','sheet','capture') {
                $s = $Row[$name]
                if ($s.before) { "$name $($s.status) · $($s.before.ids -join ',') → $($s.after.ids -join ',') · DataObject $($s.before.data_object)/$($s.after.data_object) · flush $($s.flush_hresult)" }
                else { "$name $($s.status) $($s.reason) $($s.observed.ids -join ',')" }
            }
        }
        'K11' {
            foreach ($id in '00000411','00000412') {
                $s = $Row[$id]
                "$id $($s.status) active=$($s.active) error=$($s.load_error)"
                foreach ($t in $s.trials) {
                    $events = @($t.events | ForEach-Object { "$($_.vkCode)/$($_.scanCode)/$($_.flags)" })
                    "scan=$($t.scan) extended=$($t.extended) · vk/scan/flags $($events -join ',') · paired=$($t.keyup_complete) · medium events $($t.medium_events.Count)"
                }
            }
        }
        'K12' {
            foreach ($name in 'borderless','exclusive','f11') {
                $s = if ($name -eq 'f11') { $Row.f11 } else { Get-Part $Row.native $name }
                "$name $($s.status) $($s.reason) · high=$($s.state) medium=$($s.medium.state) bounds=$($s.bounds -join ',')"
            }
        }
    }
}

function Test-Peer($Identity) {
    if (!$Identity.launch_attempts.Count) { return $false }
    $last = $Identity.launch_attempts[-1]
    $api = switch ($Identity.launch_path) {
        { $_ -in 'A-safer','C-lua' } { 'CreateProcessAsUserW' }
        { $_ -in 'B-shell','C-linked' } { 'CreateProcessWithTokenW' }
    }
    $api -and $api -eq $Identity.launcher -and $last.api -eq $api -and $last.path -eq $Identity.launch_path -and
        $last.status -eq 'VERIFIED' -and $last.pid -eq $Identity.child_pid -and $last.token_rid -eq 8192 -and
        $last.process_rid -eq 8192 -and $Identity.process_rid -eq 8192 -and $Identity.parent_rid -eq 12288 -and
        $Identity.desktop_verified -and $Identity.image_rx -and $Identity.temp_rw -and
        $Identity.child_integrity_rid -eq 8192 -and $Identity.parent_high_target_rid -eq 12288 -and
        $Identity.child_pid -gt 0 -and $Identity.target_pid -gt 0 -and $Identity.child_pid -ne $Identity.target_pid
}
function Test-CrossRow([string]$Id, $Record) {
    switch ($Id) {
        'K1' {
            $Record.sendinput_count -eq 6 -and ($Record.target_down_up -join ',') -eq '3,3' -and
                $Record.ll_registered -and $Record.raw_registered -and $Record.raw_errors -eq 0 -and
                $Record.async_samples -gt 0 -and $Record.async_transitions_down_up.Count -eq 2 -and
                $Record.ll_down_up.Count -eq 2 -and $Record.raw_down_up.Count -eq 2
        }
        'K2' {
            $Record.registered -and $Record.sendinput_count -eq 2 -and
                $Record.wm_hotkey_count -ge 0 -and $Record.received -is [bool] -and
                $Record.received -eq ($Record.wm_hotkey_count -gt 0)
        }
        'K3' {
            $Record.win_event_registered -and $Record.shell_registered -and
                $Record.win_event_count -ge 0 -and $Record.shell_count -ge 0 -and
                $Record.win_event_received -eq ($Record.win_event_count -gt 0) -and
                $Record.shell_received -eq ($Record.shell_count -gt 0)
        }
        'K4' {
            $Record.above -and $Record.overlap -and $Record.owned -and $Record.losses -eq 0 -and
                ($Record.down_up -join ',') -eq '10,10' -and $Record.samples.Count -eq 10 -and
                !@($Record.samples | Where-Object { !$_.hit -or !$_.focused -or
                    $_.foreground -ne $Record.target -or $_.focus -ne $Record.edit }).Count
        }
        'K5' {
            $Record.render_count -gt 0 -and $Record.events.Count -eq $Record.render_count -and
                $Record.events[0].rendered -and $Record.text_match -and $Record.restored
        }
        'K7' {
            $Record.returned_before_dispatch -and $Record.empty_at_reply -and $Record.delivered -and
                $Record.send_message_timeout.returned -and $null -ne $Record.packet_time_before -and
                $Record.packet_time_before -eq $Record.packet_time_after -and
                $Record.pending_us -le $Record.reply_observed_us -and $Record.reply_observed_us -le $Record.dispatch_start_us -and
                $Record.dispatch_start_us -le $Record.readback_us
        }
        default { $false }
    }
}
