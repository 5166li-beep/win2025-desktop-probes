$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/kernel.ps1"
$identity = @{child_integrity_rid=8192;parent_high_target_rid=12288;child_pid=2;target_pid=1
    process_rid=8192;parent_rid=12288;desktop_verified=$true;image_rx=$true;temp_rw=$true
    launcher='CreateProcessAsUserW';launch_path='A-safer'
    launch_attempts=@(@{path='A-safer';api='CreateProcessAsUserW';status='VERIFIED';pid=2;token_rid=8192;process_rid=8192})}
if (!(Test-Peer $identity)) { throw 'Identity rejected' }
foreach ($field in 'parent_rid','process_rid','child_pid','target_pid','image_rx','temp_rw','desktop_verified','launch_attempts') {
    $wrong = $identity.Clone()
    $wrong.Remove($field)
    if (Test-Peer $wrong) { throw "Missing $field accepted" }
}
$identity.launch_attempts[0].process_rid = 12288
if (Test-Peer $identity) { throw 'Unmatched process accepted' }
$identity.launch_attempts[0].process_rid = 8192
$identity.child_integrity_rid = 12288
if (Test-Peer $identity) { throw 'High observer accepted' }
$identity.child_integrity_rid = 8192
if ((Get-Page $null).status -ne 'BLOCKED') { throw 'Absent optional browser accepted' }
& {
    function Get-Sample {
        @{identity=$identity;clean_exit=$true;sender_rid=12288
          K6=@{status='MEASURED'};K8=@{status='MEASURED'}}
    }
    $candidate = @{path=$PSCommandPath;version='0'}
    $valid = Get-Page $candidate
    if ($valid.K6.status -ne 'MEASURED' -or $valid.K8.status -ne 'MEASURED') { throw 'Browser peer rejected' }
    $identity = $identity.Clone()
    $identity.parent_rid = 8192
    $invalid = Get-Page $candidate
    if ($invalid.K6.status -ne 'FAIL' -or $invalid.K8.status -ne 'FAIL') { throw 'Unverified browser accepted' }
}
$missing = New-Facts
if ($missing.Count -ne 12 -or (Get-CombinedStatus $missing.Values) -ne 'BLOCKED') { throw 'Missing facts accepted' }
$missing.K2.status = 'FAIL'
if ((Get-CombinedStatus $missing.Values) -ne 'FAIL') { throw 'Failure hidden by blocked facts' }
$key = @{registered=$true; sendinput_count=2; wm_hotkey_count=0; received=$false}
if (!(Test-CrossRow 'K2' $key)) { throw 'Negative observation rejected' }
$key.received = $true
if (Test-CrossRow 'K2' $key) { throw 'Missing hotkey accepted' }
$key.wm_hotkey_count = 1
if (!(Test-CrossRow 'K2' $key)) { throw 'Positive observation rejected' }
$key.sendinput_count = 0
if (Test-CrossRow 'K2' $key) { throw 'Missing input accepted' }
$sizes = @(32,80,160,320 | ForEach-Object {
    @{units=$_; sent=(2*$_); received_units=$_; send_us=1; exact=$true; first_exact_ms=1
      missing_units=0; extra_units=0; reordered=$false; status='PASS'}
})
if ((Get-BurstStatus $sizes) -ne 'PASS') { throw 'Complete burst rejected' }
$sizes[3].reordered = $true
if ((Get-BurstStatus $sizes) -ne 'FAIL') { throw 'Reordered burst accepted' }
if ((Get-BurstStatus $sizes[0..2]) -ne 'FAIL') { throw 'Incomplete burst accepted' }
$rejected = @(32,80,160,320 | ForEach-Object {
    @{units=$_;sent=0;received_units=0;send_us=5;injection_rejected=$true;observed_ms=351
        status='MEASURED';sender_rid=8192;target_rid=12288}
})
if ((Get-BurstStatus $null -Medium -Target 12288) -ne 'BLOCKED') { throw 'Missing observation accepted' }
if ((Get-BurstStatus $rejected -Medium -Target 12288) -ne 'MEASURED') { throw 'Rejection lost' }
if ((Get-BurstStatus $rejected -Medium -Target 8192) -ne 'FAIL') { throw 'Wrong target accepted' }
$rejected[0].sender_rid = 12288
if ((Get-BurstStatus $rejected -Medium -Target 12288) -ne 'FAIL') { throw 'Wrong sender accepted' }
$rejected[0].sender_rid = 8192
$rejected[1].Remove('sent')
if ((Get-BurstStatus $rejected -Medium -Target 12288) -ne 'FAIL') { throw 'Missing send count accepted' }
foreach ($id in 'K1','K2','K3','K4','K5','K7') {
    if (Test-CrossRow $id @{}) { throw "Empty $id accepted" }
}
Write-Host 'Evidence parser tests passed'
