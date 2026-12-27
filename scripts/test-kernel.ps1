$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/kernel.ps1"
$identity = @{child_integrity_rid=8192;parent_high_target_rid=12288;child_pid=2;target_pid=1}
if (!(Test-Peer $identity)) { throw 'Identity rejected' }
$identity.child_integrity_rid = 12288
if (Test-Peer $identity) { throw 'High observer accepted' }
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
foreach ($id in 'K1','K2','K3','K4','K5','K7') {
    if (Test-CrossRow $id @{}) { throw "Empty $id accepted" }
}
Write-Host 'Evidence parser tests passed'
