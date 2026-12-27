# Run only in an isolated STA. Never serialize clipboard contents or application identifiers.
param([ValidateSet('ole','wpf','document','sheet','capture')][string]$Kind)
$ErrorActionPreference = 'Stop'
if ($env:WIN_PROBE_DISPOSABLE -ne '1') { throw 'Disposable desktop required' }
Add-Type -AssemblyName PresentationCore
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Collections.Generic;
public static class Formats {
    [DllImport("ole32.dll")] public static extern int OleInitialize(IntPtr p);
    [DllImport("ole32.dll")] public static extern void OleUninitialize();
    [DllImport("ole32.dll")] public static extern int OleSetClipboard([MarshalAs(UnmanagedType.Interface)] IDataObject data);
    [DllImport("ole32.dll")] public static extern int OleFlushClipboard();
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr h);
    [DllImport("user32.dll")] public static extern bool CloseClipboard();
    [DllImport("user32.dll")] public static extern bool EmptyClipboard();
    [DllImport("kernel32.dll")] static extern void SetLastError(uint code);
    [DllImport("user32.dll", SetLastError=true)] static extern uint EnumClipboardFormats(uint n);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern uint RegisterClipboardFormat(string s);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk,byte scan,uint flags,UIntPtr tag);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags,int x,int y,uint data,UIntPtr tag);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    public static uint[] List(){
        if (!OpenClipboard(IntPtr.Zero)) throw new InvalidOperationException();
        try {
            var ids=new List<uint>();
            uint f=0;
            for (;;) {
                SetLastError(0);
                f=EnumClipboardFormats(f);
                if (f==0) break;
                ids.Add(f);
            }
            if (Marshal.GetLastWin32Error()!=0) throw new InvalidOperationException();
            return ids.ToArray();
        } finally { CloseClipboard(); }
    }
    public static bool ClearIfCurrent(uint seq) {
        if (!OpenClipboard(IntPtr.Zero)) return false;
        try { return seq!=0 && GetClipboardSequenceNumber()==seq && EmptyClipboard(); }
        finally {CloseClipboard();}
    }
}
'@
function Read-Formats {
    $ids = [Formats]::List()
    [ordered]@{ids=$ids; data_object=($ids -contains $objectId); sequence=[Formats]::GetClipboardSequenceNumber()}
}
function Invoke-Capture {
    Add-Type -AssemblyName System.Windows.Forms
    $panel = New-Object Windows.Forms.Form
    $panel.FormBorderStyle = 'None'
    $panel.StartPosition = 'Manual'
    $panel.Bounds = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    $panel.TopMost = $true
    $cursor = [Windows.Forms.Cursor]::Position
    try {
        $panel.Show()
        $panel.Activate()
        [Windows.Forms.Application]::DoEvents()
        if ([Formats]::GetForegroundWindow() -ne $panel.Handle) { throw 'foreground' }
        foreach ($key in 91,16,83) { [Formats]::keybd_event($key,0,0,[UIntPtr]::Zero) }
        foreach ($key in 83,16,91) { [Formats]::keybd_event($key,0,2,[UIntPtr]::Zero) }
        Start-Sleep -Milliseconds 1800
        [Windows.Forms.Application]::DoEvents()
        $overlay = [Formats]::GetForegroundWindow()
        if ($overlay -eq $panel.Handle -or $overlay -eq [IntPtr]::Zero) { throw 'no overlay' }
        [Windows.Forms.Cursor]::Position = New-Object Drawing.Point(120,180)
        [Formats]::mouse_event(2,0,0,0,[UIntPtr]::Zero)
        try {
            Start-Sleep -Milliseconds 150
            [Windows.Forms.Cursor]::Position = New-Object Drawing.Point(220,260)
            Start-Sleep -Milliseconds 150
        } finally { [Formats]::mouse_event(4,0,0,0,[UIntPtr]::Zero) }
        Start-Sleep -Milliseconds 1600
        $sample = Read-Formats
        if (!(2 -in $sample.ids -or 8 -in $sample.ids -or 17 -in $sample.ids)) { throw 'no image' }
        $sample
    } finally {
        [Windows.Forms.Cursor]::Position = $cursor
        $panel.Dispose()
    }
}
function Invoke-Formats {
    $app = $null
    $doc = $null
    $owned = 0
    $stage = 'initial'
    try {
        $baseline = Read-Formats
        if ($baseline.ids.Count) { return @{status='BLOCKED'; reason='nonempty clipboard preserved'} }
        if ($Kind -eq 'capture') {
            $stage = 'region capture unavailable'
            $snapshot = Invoke-Capture
            $owned = $snapshot.sequence
            return @{status='MEASURED'; observed=$snapshot; synthesis=@{status='BLOCKED';reason='enumeration cannot establish provenance'}}
        }
        if ($Kind -in 'document','sheet') {
            $stage = 'automation unavailable'
            $ext = if ($Kind -eq 'document') {'.docx'} else {'.xlsx'}
            $association = (Get-Item -LiteralPath "HKLM:\SOFTWARE\Classes\$ext").GetValue('')
            $prog = $association.Split('.')[0] + '.Application'
            if (!(Test-Path -LiteralPath "HKLM:\SOFTWARE\Classes\$prog\CLSID")) { throw 'missing class' }
            $app = New-Object -ComObject $prog
            $stage = 'copy unavailable'
            if ($Kind -eq 'document') {
                $doc = $app.Documents.Add()
                $doc.Content.Text = 'sample'
                $doc.Content.Copy()
            } else {
                $doc = $app.Workbooks.Add()
                $cell = $doc.Worksheets.Item(1).Cells.Item(1,1)
                $cell.Value2 = 'sample'
                $cell.Copy() | Out-Null
            }
        } else {
            $stage = 'publish'
            $data = New-Object Windows.DataObject
            $data.SetText('sample')
            if ($Kind -eq 'ole') {
                $hr = [Formats]::OleSetClipboard($data)
                if ($hr -ne 0) { return @{status='FAIL'; set_hresult=$hr} }
            } else { [Windows.Clipboard]::SetDataObject($data,$false) }
        }
        $before = Read-Formats
        if (!$before.ids.Count -or $before.sequence -eq $baseline.sequence) { throw 'empty copy' }
        $owned = $before.sequence
        $flush = [Formats]::OleFlushClipboard()
        $after = Read-Formats
        $owned = $after.sequence
        $state = if (!$after.ids.Count -or ($flush -ne 0 -and $Kind -in 'ole','wpf')) {'FAIL'} else {'MEASURED'}
        return [ordered]@{status=$state; before=$before; after=$after; flush_hresult=$flush
            owner_local=($Kind -in 'ole','wpf'); data_object_id=$objectId}
    } catch {
        $state = if ($Kind -in 'ole','wpf') {'FAIL'} else {'BLOCKED'}
        return @{status=$state; reason=$stage; hresult=$_.Exception.HResult}
    } finally {
        if ($owned) { [void][Formats]::ClearIfCurrent($owned) }
        if ($doc) { $doc.Close($false) | Out-Null }
        if ($app) { $app.Quit() | Out-Null }
    }
}
if ([Formats]::OleInitialize([IntPtr]::Zero) -lt 0) { throw 'STA initialization' }
try {
    $objectId = [Formats]::RegisterClipboardFormat('DataObject')
    Invoke-Formats | ConvertTo-Json -Compress -Depth 8
} finally { [Formats]::OleUninitialize() }
