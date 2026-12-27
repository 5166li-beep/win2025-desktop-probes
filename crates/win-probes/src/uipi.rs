use crate::desktop::*;
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    System::{SystemServices::*, Threading::*},
    UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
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

pub unsafe fn process_rid(process: HANDLE) -> Result<u32> {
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
    // Disable nonessential privileges on the lowered primary token.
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

fn marker() -> [INPUT; 2] {
    [
        key(0, b'X' as u16, KEYEVENTF_UNICODE),
        key(0, b'X' as u16, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
    ]
}

pub unsafe fn window_pid(hwnd: HWND) -> u32 {
    let mut pid = 0;
    if !hwnd.is_null() {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    pid
}

pub unsafe fn window_rid(hwnd: HWND) -> Result<u32> {
    let p = Handle(OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION,
        0,
        window_pid(hwnd),
    ));
    ensure!(!p.0.is_null(), "query target process");
    process_rid(p.0)
}

// Only these two anonymous pipe ends cross the boundary. No inherited handles,
// shared files, environment dump or assumptions about standard streams.
struct Channel {
    tx: File,
    rx: Receiver<String>,
}
impl Channel {
    fn new(read: File, tx: File) -> Self {
        let (send, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(read).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self { tx, rx }
    }
    fn send(&mut self, v: Value) -> Result<()> {
        writeln!(self.tx, "{v}")?;
        Ok(())
    }
    unsafe fn read(&self, ms: u64, sent_only: bool) -> Result<Value> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(ms) {
            match self.rx.try_recv() {
                Ok(line) => return Ok(serde_json::from_str(&line)?),
                Err(TryRecvError::Disconnected) => anyhow::bail!("peer closed pipe"),
                Err(TryRecvError::Empty) => {
                    if sent_only {
                        PeekMessageW(
                            &mut MSG::default(),
                            null_mut(),
                            0,
                            0,
                            PM_NOREMOVE | PM_QS_SENDMESSAGE,
                        );
                        std::thread::yield_now();
                    } else {
                        crate::observer::poll();
                        pump(1);
                    }
                }
            }
        }
        anyhow::bail!("peer response timeout")
    }
}

unsafe fn duplicate(process: HANDLE, h: HANDLE) -> Result<usize> {
    let mut remote = null_mut();
    ensure!(
        DuplicateHandle(
            GetCurrentProcess(),
            h,
            process,
            &mut remote,
            0,
            0,
            DUPLICATE_SAME_ACCESS
        ) != 0,
        "duplicate pipe"
    );
    Ok(remote as usize)
}

// Retry only for a disabled privilege already assigned to this test process.
unsafe fn with_impersonation(create: impl FnOnce() -> u32) -> Result<u32> {
    let mut token = null_mut();
    ensure!(
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            &mut token
        ) != 0,
        "open privilege token error {}",
        GetLastError()
    );
    let token = Handle(token);
    let mut luid = LUID::default();
    ensure!(
        LookupPrivilegeValueW(null(), SE_IMPERSONATE_NAME, &mut luid) != 0,
        "impersonation lookup"
    );
    let desired = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let mut previous = TOKEN_PRIVILEGES::default();
    let mut bytes = 0;
    SetLastError(0);
    let ok = AdjustTokenPrivileges(
        token.0,
        0,
        &desired,
        size_of_val(&previous) as _,
        &mut previous,
        &mut bytes,
    );
    let error = GetLastError();
    ensure!(
        ok != 0 && error == 0,
        "launch error 1314, impersonation unavailable {error}"
    );
    let result = create();
    if previous.PrivilegeCount != 0 {
        ensure!(
            AdjustTokenPrivileges(token.0, 0, &previous, 0, null_mut(), null_mut()) != 0,
            "privilege restore"
        );
    }
    Ok(result)
}

const BOOT: u32 = WM_APP + 27;
pub struct Peer {
    channel: Channel,
    process: Handle,
    pub ids: Value,
}

impl Peer {
    pub unsafe fn open(host: &Host) -> Result<Self> {
        let high = process_rid(GetCurrentProcess())?;
        ensure!(high == 12288, "expected High RID, got {high}");
        let token = medium_token()?;
        let exe: Vec<_> = std::env::current_exe()?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let cmd = wide(&format!(
            "probe uipi-child {} {} {}",
            GetCurrentProcessId(),
            host.root as usize,
            host.edit as usize
        ));
        let mut env = Vec::new();
        for name in [
            "LOCALAPPDATA",
            "SystemRoot",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "WIN_PROBE_DISPOSABLE",
        ] {
            if let Some(value) = std::env::var_os(name) {
                env.extend(format!("{name}=").encode_utf16());
                env.extend(value.encode_wide().chain([0]));
            }
        }
        env.push(0);
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as _,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let mut create = || {
            let mut command = cmd.clone();
            if CreateProcessWithTokenW(
                token.0,
                0,
                exe.as_ptr(),
                command.as_mut_ptr(),
                CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr().cast(),
                null(),
                &si,
                &mut pi,
            ) != 0
            {
                0
            } else {
                GetLastError()
            }
        };
        let first = create();
        let retry = first == ERROR_PRIVILEGE_NOT_HELD;
        let error = if retry {
            with_impersonation(create)?
        } else {
            first
        };
        ensure!(error == 0, "CreateProcessWithTokenW error {error}");
        let process = Handle(pi.hProcess);
        let _thread = Handle(pi.hThread);
        let (input, tx) = io::pipe()?;
        let (rx, output) = io::pipe()?;
        let read = duplicate(process.0, input.as_raw_handle())?;
        let write = duplicate(process.0, output.as_raw_handle())?;
        drop((input, output));
        let start = Instant::now();
        while PostThreadMessageW(pi.dwThreadId, BOOT, read, write as isize) == 0 {
            ensure!(
                start.elapsed() < Duration::from_secs(5)
                    && WaitForSingleObject(process.0, 0) == WAIT_TIMEOUT,
                "child queue unavailable, error {}",
                GetLastError()
            );
            pump(2);
        }
        let channel = Channel::new(
            File::from(OwnedHandle::from(rx)),
            File::from(OwnedHandle::from(tx)),
        );
        let mut ids = channel.read(6000, false)?;
        ids["privilege_retry"] = json!(retry);
        ids["launcher"] = json!("CreateProcessWithTokenW");
        ensure!(
            ids["child_integrity_rid"] == 8192
                && ids["parent_high_target_rid"] == high
                && ids["child_pid"] == pi.dwProcessId
                && process_rid(process.0)? == 8192,
            "child identity {ids}"
        );
        Ok(Self {
            channel,
            process,
            ids,
        })
    }
    pub unsafe fn call(&mut self, op: &str, arg: usize) -> Result<Value> {
        self.channel.send(json!([op, arg]))?;
        let v = self.channel.read(8000, op == "null")?;
        ensure!(v["op"] == op, "peer phase mismatch");
        if let Some(error) = v["error"].as_str() {
            anyhow::bail!("{op}: {error}")
        }
        Ok(v["data"].clone())
    }
    pub unsafe fn close(mut self) -> Result<()> {
        self.call("end", 0)?;
        let mut status = 1;
        ensure!(
            WaitForSingleObject(self.process.0, 2000) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.process.0, &mut status) != 0
                && status == 0,
            "child exit {status}"
        );
        Ok(())
    }
}

pub unsafe fn child() -> Result<Value> {
    let mut msg = MSG::default();
    let start = Instant::now();
    while PeekMessageW(&mut msg, null_mut(), BOOT, BOOT, PM_REMOVE) == 0 {
        ensure!(start.elapsed() < Duration::from_secs(6), "missing boot");
        std::thread::sleep(Duration::from_millis(2));
    }
    ensure!(
        msg.message == BOOT && msg.wParam != 0 && msg.lParam != 0,
        "invalid boot"
    );
    let mut ch = Channel::new(
        File::from_raw_handle(msg.wParam as HANDLE),
        File::from_raw_handle(msg.lParam as HANDLE),
    );
    let mut args = std::env::args().skip(2);
    let pid: u32 = args.next().unwrap_or_default().parse()?;
    let host = std::mem::ManuallyDrop::new(Host {
        root: args.next().unwrap_or_default().parse::<usize>()? as HWND,
        edit: args.next().unwrap_or_default().parse::<usize>()? as HWND,
    });
    ensure!(
        window_pid(host.root) == pid && IsChild(host.root, host.edit) != 0,
        "invalid host"
    );
    let rid = process_rid(GetCurrentProcess())?;
    let high = window_rid(host.root)?;
    ch.send(
        json!({"child_integrity_rid":rid,"child_pid":GetCurrentProcessId(),
        "parent_high_target_rid":high,"target_pid":pid}),
    )?;
    ensure!(rid == 8192 && high == 12288, "integrity mismatch");
    let mut state = crate::observer::Observer::new(host.root)?;
    loop {
        let v = ch.read(60000, false)?;
        let op = v[0].as_str().unwrap_or_default();
        let arg = v[1].as_u64().unwrap_or_default() as usize;
        let result = match op {
            "check" => check(&host),
            "end" => Ok(json!(true)),
            _ => state.command(op, arg, &host),
        };
        ch.send(match result {
            Ok(data) => json!({"op":op,"data":data}),
            Err(e) => json!({"op":op,"error":e.to_string()}),
        })?;
        if op == "end" {
            break;
        }
    }
    Ok(json!({}))
}

unsafe fn check(host: &Host) -> Result<Value> {
    let (target_rid, times) = sample_integrity(host.root)?;
    let mut info = GUITHREADINFO {
        cbSize: size_of::<GUITHREADINFO>() as _,
        ..Default::default()
    };
    ensure!(
        GetGUIThreadInfo(GetWindowThreadProcessId(host.root, null_mut()), &mut info) != 0
            && info.hwndFocus == host.edit
            && GetForegroundWindow() == host.root,
        "target focus"
    );
    let input = marker();
    let sent = SendInput(2, input.as_ptr(), size_of::<INPUT>() as i32);
    ensure!(
        GetForegroundWindow() == host.root,
        "foreground moved during SendInput"
    );
    Ok(
        json!({"self_rid":process_rid(GetCurrentProcess())?,"target_rid":target_rid,
        "lookup_samples":times.len(),"lookup_p95_ms":times[94].as_secs_f64()*1000.0,
        "lookup_max_ms":times[99].as_secs_f64()*1000.0,"sendinput_count":sent}),
    )
}

pub unsafe fn run(host: &Host) -> Result<Value> {
    host.focused()?;
    inject(&marker())?;
    pump(100);
    let mut text = [0u16; 3];
    ensure!(
        GetWindowTextW(host.edit, text.as_mut_ptr(), 3) == 1
            && text[0] == 88
            && SetWindowTextW(host.edit, wide("").as_ptr()) != 0,
        "same-IL input control"
    );
    let _other = Host::open()?;
    let mut peer = Peer::open(host)?;
    let switch = crate::observer::switch(host, &mut peer)?;
    let initial = losses();
    let mut data = peer.call("check", 0)?;
    data["foreground_hook"] = switch["win_event_received"].clone();
    data["identity"] = peer.ids.clone();
    peer.close()?;
    pump(100);
    host.focused()?;
    ensure!(losses() == initial, "focus changed during input");
    SetLastError(0);
    let empty = GetWindowTextLengthW(host.edit) == 0 && GetLastError() == 0;
    data["same_il_control"] = json!(true);
    data["target_empty"] = json!(empty);
    data["uipi_blocked_sendinput"] = json!(empty && data["sendinput_count"] == 0);
    Ok(data)
}
