use crate::desktop::*;
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    io::{self, BufRead, BufReader, Read, Write},
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    System::{SystemServices::*, Threading::*},
    UI::{Accessibility::*, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub unsafe fn sample_integrity(root: HWND) -> Result<(u32, [Duration; 100])> {
    let mut times = [Duration::ZERO; 100];
    let mut rid = 0;
    for elapsed in &mut times {
        let start = Instant::now();
        let sample = integrity(root)?;
        *elapsed = start.elapsed();
        ensure!(
            sample != 0 && (rid == 0 || rid == sample),
            "integrity level changed"
        );
        rid = sample;
        drain();
    }
    times.sort_unstable();
    Ok((rid, times))
}

unsafe fn integrity(root: HWND) -> Result<u32> {
    let foreground = GetForegroundWindow();
    ensure!(foreground == root, "foreground changed");
    let mut pid = 0;
    ensure!(
        GetWindowThreadProcessId(foreground, &mut pid) != 0,
        "PID lookup"
    );
    let process = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
    ensure!(!process.0.is_null(), "OpenProcess");
    process_rid(process.0)
}

unsafe fn process_rid(process: HANDLE) -> Result<u32> {
    let mut token = null_mut();
    ensure!(
        OpenProcessToken(process, TOKEN_QUERY, &mut token) != 0,
        "OpenProcessToken"
    );
    let token = Handle(token);
    let mut buffer = [0usize; 64]; // aligned storage for TOKEN_MANDATORY_LABEL and its SID
    let mut bytes = 0;
    ensure!(
        GetTokenInformation(
            token.0,
            TokenIntegrityLevel,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut bytes
        ) != 0,
        "TokenIntegrityLevel"
    );
    let sid = (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
    ensure!(!sid.is_null() && IsValidSid(sid) != 0, "integrity SID");
    let count = *GetSidSubAuthorityCount(sid);
    ensure!(count > 0, "empty integrity SID");
    Ok(*GetSidSubAuthority(sid, count as u32 - 1))
}

unsafe fn medium_token() -> Result<Handle> {
    let mut source = null_mut();
    ensure!(
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &mut source
        ) != 0,
        "open current token: {}",
        io::Error::last_os_error()
    );
    let source = Handle(source);
    let mut primary = null_mut();
    let access = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    ensure!(
        DuplicateTokenEx(
            source.0,
            access,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary
        ) != 0,
        "duplicate primary: {}",
        io::Error::last_os_error()
    );
    let primary = Handle(primary);
    #[repr(C)]
    #[derive(Default)]
    struct Label {
        info: TOKEN_MANDATORY_LABEL,
        sid: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
    }
    let mut label = Label::default();
    let mut bytes = size_of_val(&label.sid) as u32;
    let sid = label.sid.as_mut_ptr().cast();
    ensure!(
        CreateWellKnownSid(WinMediumLabelSid, null_mut(), sid, &mut bytes) != 0,
        "medium SID"
    );
    label.info.Label = SID_AND_ATTRIBUTES {
        Sid: sid,
        Attributes: SE_GROUP_INTEGRITY as u32,
    };
    ensure!(
        SetTokenInformation(
            primary.0,
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32 + bytes
        ) != 0,
        "set medium IL: {}",
        io::Error::last_os_error()
    );
    // A restricted copy of our own token does not require SeAssignPrimaryTokenPrivilege.
    let mut restricted = null_mut();
    ensure!(
        CreateRestrictedToken(
            primary.0,
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut restricted
        ) != 0,
        "restrict token: {}",
        io::Error::last_os_error()
    );
    Ok(Handle(restricted))
}

unsafe fn launch(host: &Host, output: HANDLE) -> Result<Handle> {
    let token = medium_token()?;
    let exe: Vec<u16> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut cmd = wide(&format!(
        "probe uipi-child {} {} {}",
        GetCurrentProcessId(),
        host.root as usize,
        host.edit as usize
    ));

    // Inherit only the report pipe, never arbitrary handles from the elevated runner.
    let mut bytes = 0;
    InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes);
    ensure!(bytes > 0, "attribute list size");
    let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let list = storage.as_mut_ptr().cast();
    ensure!(
        SetHandleInformation(output, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) != 0
            && InitializeProcThreadAttributeList(list, 1, 0, &mut bytes) != 0,
        "handle list"
    );
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdOutput: output,
            hStdError: output,
            ..Default::default()
        },
        lpAttributeList: list,
    };
    let mut pi = PROCESS_INFORMATION::default();
    let ok = UpdateProcThreadAttribute(
        list,
        0,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        (&raw const output).cast(),
        size_of::<HANDLE>(),
        null_mut(),
        null(),
    ) != 0
        && CreateProcessAsUserW(
            token.0,
            exe.as_ptr(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
            null(),
            null(),
            &startup.StartupInfo,
            &mut pi,
        ) != 0;
    let error = io::Error::last_os_error();
    DeleteProcThreadAttributeList(list);
    ensure!(ok, "CreateProcessAsUserW: {error}");
    CloseHandle(pi.hThread);
    Ok(Handle(pi.hProcess))
}

thread_local! { static FOREGROUND: Cell<HWND> = const { Cell::new(null_mut()) }; }
unsafe extern "system" fn switched(
    _: HWINEVENTHOOK,
    _: u32,
    hwnd: HWND,
    _: i32,
    _: i32,
    _: u32,
    _: u32,
) {
    FOREGROUND.set(hwnd);
}

fn marker() -> [INPUT; 2] {
    [
        key(0, b'X' as u16, KEYEVENTF_UNICODE),
        key(0, b'X' as u16, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
    ]
}

pub unsafe fn child() -> Result<Value> {
    let mut args = std::env::args().skip(2);
    let pid: u32 = args.next().unwrap_or_default().parse()?;
    let root = args.next().unwrap_or_default().parse::<usize>()? as HWND;
    let edit = args.next().unwrap_or_default().parse::<usize>()? as HWND;
    let self_rid = process_rid(GetCurrentProcess())?;
    ensure!(
        self_rid == SECURITY_MANDATORY_MEDIUM_RID as u32,
        "child RID {self_rid}"
    );
    let mut owner = 0;
    let tid = GetWindowThreadProcessId(root, &mut owner);
    ensure!(
        tid != 0 && owner == pid && IsChild(root, edit) != 0 && GetForegroundWindow() != root,
        "expected inactive parent editor"
    );
    let hook = SetWinEventHook(
        EVENT_SYSTEM_FOREGROUND,
        EVENT_SYSTEM_FOREGROUND,
        null_mut(),
        Some(switched),
        pid,
        tid,
        WINEVENT_OUTOFCONTEXT,
    );
    ensure!(
        !hook.is_null(),
        "foreground hook: {}",
        io::Error::last_os_error()
    );
    println!("ready");
    io::stdout().flush()?;
    let start = Instant::now();
    while FOREGROUND.get() != root && start.elapsed() < Duration::from_secs(5) {
        pump(2);
    }
    ensure!(
        UnhookWinEvent(hook) != 0 && FOREGROUND.get() == root,
        "missed foreground switch"
    );

    let (target_rid, times) = sample_integrity(root)?;
    ensure!(
        target_rid == SECURITY_MANDATORY_HIGH_RID as u32,
        "target RID {target_rid}"
    );
    let mut info = GUITHREADINFO {
        cbSize: size_of::<GUITHREADINFO>() as u32,
        ..Default::default()
    };
    ensure!(
        GetGUIThreadInfo(tid, &mut info) != 0
            && info.hwndFocus == edit
            && GetForegroundWindow() == root,
        "target lost focus before SendInput"
    );
    let input = marker();
    let sent = SendInput(
        input.len() as u32,
        input.as_ptr(),
        size_of::<INPUT>() as i32,
    );
    ensure!(
        GetForegroundWindow() == root,
        "foreground moved during SendInput"
    );
    Ok(
        json!({"self_rid":self_rid, "target_rid":target_rid, "lookup_samples":times.len(),
        "lookup_p95_ms":times[94].as_secs_f64()*1000.0, "lookup_max_ms":times[99].as_secs_f64()*1000.0,
        "foreground_hook":true, "sendinput_count":sent}),
    )
}

unsafe fn empty_edit(edit: HWND) -> bool {
    SetLastError(0);
    GetWindowTextLengthW(edit) == 0 && GetLastError() == 0
}

pub unsafe fn run(host: &Host) -> Result<Value> {
    let rid = integrity(host.root)?;
    ensure!(
        rid == SECURITY_MANDATORY_HIGH_RID as u32,
        "High IL required, got {rid}"
    );
    // Positive control: same target, same UTF-16 input, same desktop.
    host.focused()?;
    inject(&marker())?;
    pump(100);
    let mut text = [0u16; 3];
    ensure!(
        GetWindowTextW(host.edit, text.as_mut_ptr(), 3) == 1
            && text[0] == b'X' as u16
            && SetWindowTextW(host.edit, wide("").as_ptr()) != 0,
        "same-IL input control"
    );
    ensure!(empty_edit(host.edit), "control did not clear");
    let _other = Host::open()?;
    let (reader, writer) = io::pipe()?;
    let process = launch(host, writer.as_raw_handle())?;
    drop(writer);
    let mut reader = BufReader::new(reader);
    let mut ready = String::new();
    reader.read_line(&mut ready)?;
    ensure!(ready.trim() == "ready", "child startup: {ready}");
    SetForegroundWindow(host.root);
    SetFocus(host.edit);
    host.focused()?;
    let initial_losses = losses(); // The deliberate switch deactivated the other editor.
    let start = Instant::now();
    loop {
        let wait = WaitForSingleObject(process.0, 0);
        if wait == WAIT_OBJECT_0 {
            break;
        }
        ensure!(
            wait == WAIT_TIMEOUT && start.elapsed() < Duration::from_secs(8),
            "child wait failed or timed out"
        );
        pump(2);
    }
    pump(100);
    let mut report = String::new();
    reader.read_to_string(&mut report)?;
    let mut status = 0;
    ensure!(
        GetExitCodeProcess(process.0, &mut status) != 0 && status == 0,
        "child: {report}"
    );
    let mut data: Value = serde_json::from_str(&report)?;
    host.focused()?;
    ensure!(losses() == initial_losses, "focus changed during input");
    let empty = empty_edit(host.edit);
    data["same_il_control"] = json!(true);
    data["target_empty"] = json!(empty);
    data["uipi_blocked_sendinput"] = json!(empty && data["sendinput_count"] == 0);
    Ok(data)
}
