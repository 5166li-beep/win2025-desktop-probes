use crate::desktop::*;
mod token;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    ptr::{null, null_mut},
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};
use win_probes::launch::{launch, verify_peer, Route};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    System::{StationsAndDesktops::*, SystemServices::*, Threading::*},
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

fn check(ok: i32, op: &'static str) -> Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error()).context(op);
    }
    Ok(())
}

pub unsafe fn process_rid(process: HANDLE) -> Result<u32> {
    let token = token::open(process, TOKEN_QUERY)?;
    token::rid(token.0)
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
    check((!p.0.is_null()) as i32, "OpenProcess(target)")?;
    process_rid(p.0)
}

// Only these two anonymous pipe ends cross the boundary. No inherited handles,
// shared files, environment dump or assumptions about standard streams.
struct Channel {
    tx: File,
    rx: Receiver<io::Result<String>>,
}
impl Channel {
    fn new(read: File, tx: File) -> Self {
        let (send, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(read).lines() {
                let failed = line.is_err();
                if send.send(line).is_err() || failed {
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
                Ok(line) => return Ok(serde_json::from_str(&line.context("read pipe")?)?),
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
    check(
        DuplicateHandle(
            GetCurrentProcess(),
            h,
            process,
            &mut remote,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        ),
        "DuplicateHandle(pipe)",
    )?;
    Ok(remote as usize)
}

const BOOT: u32 = WM_APP + 27;
const DESKTOP: &str = r"winsta0\default";

struct Started {
    process: Handle,
    pid: u32,
    tid: u32,
}
impl Drop for Started {
    fn drop(&mut self) {
        // Never leave a failed bootstrap running during another attempt.
        unsafe {
            if WaitForSingleObject(self.process.0, 0) == WAIT_TIMEOUT {
                TerminateProcess(self.process.0, 1);
                WaitForSingleObject(self.process.0, 500);
            }
        }
    }
}

struct Command {
    exe: Vec<u16>,
    args: Vec<u16>,
    cwd: Vec<u16>,
    env: Vec<u16>,
}

impl Command {
    fn new(host: &Host) -> Result<Self> {
        let stage = std::env::var_os("WIN_PROBE_CHILD_DIR").map(PathBuf::from);
        let exe = match &stage {
            Some(dir) => dir.join("observer.exe"),
            None => std::env::current_exe()?,
        };
        let temp = stage
            .map(|dir| dir.join("scratch"))
            .unwrap_or_else(std::env::temp_dir);
        let mut env = Vec::new();
        for name in [
            "LOCALAPPDATA",
            "SystemRoot",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "WIN_PROBE_DISPOSABLE",
        ] {
            let value = match name {
                "TEMP" | "TMP" => Some(temp.clone().into_os_string()),
                _ => std::env::var_os(name),
            };
            if let Some(value) = value {
                env.extend(format!("{name}=").encode_utf16());
                env.extend(value.encode_wide().chain([0]));
            }
        }
        env.push(0);
        let cwd = exe
            .parent()
            .context("missing program directory")?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let args = wide(&format!(
            "probe uipi-child {} {} {}",
            std::process::id(),
            host.root as usize,
            host.edit as usize
        ));
        Ok(Self {
            exe: exe.as_os_str().encode_wide().chain([0]).collect(),
            args,
            cwd,
            env,
        })
    }

    unsafe fn start(&self, route: Route, row: &mut Value) -> Result<Started> {
        let token = token::prepare(route, row)?;
        let mut desktop = wide(DESKTOP);
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as _,
            lpDesktop: desktop.as_mut_ptr(),
            ..Default::default()
        };
        let create = || {
            let mut pi = PROCESS_INFORMATION::default();
            let mut command = self.args.clone();
            let flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
            let ok = if route.as_user() {
                CreateProcessAsUserW(
                    token.0,
                    self.exe.as_ptr(),
                    command.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    flags,
                    self.env.as_ptr().cast(),
                    self.cwd.as_ptr(),
                    &si,
                    &mut pi,
                )
            } else {
                CreateProcessWithTokenW(
                    token.0,
                    0,
                    self.exe.as_ptr(),
                    command.as_mut_ptr(),
                    flags,
                    self.env.as_ptr().cast(),
                    self.cwd.as_ptr(),
                    &si,
                    &mut pi,
                )
            };
            check(ok, route.api())?;
            let _thread = Handle(pi.hThread);
            Ok(Started {
                process: Handle(pi.hProcess),
                pid: pi.dwProcessId,
                tid: pi.dwThreadId,
            })
        };
        if route.as_user() {
            create()
        } else {
            token::with_impersonation(row, create)
        }
    }
}

pub struct Peer {
    channel: Channel,
    child: Started,
    pub ids: Value,
}

impl Peer {
    pub unsafe fn open(host: &Host) -> Result<Self> {
        let high = process_rid(GetCurrentProcess())?;
        ensure!(high == 12288, "expected High RID, got {high}");
        ensure!(
            window_pid(host.root) == GetCurrentProcessId()
                && window_pid(host.edit) == GetCurrentProcessId()
                && IsChild(host.root, host.edit) != 0,
            "host ownership"
        );
        let command = Command::new(host)?;
        let (mut peer, attempts) = launch(|route, row| {
            let child = command.start(route, row)?;
            row["pid"] = json!(child.pid);
            let result = Self::connect(&child, row);
            if result.is_err() {
                let mut code = 0;
                if GetExitCodeProcess(child.process.0, &mut code) != 0
                    && code != STILL_ACTIVE as u32
                {
                    row["exit_code"] = json!(code);
                }
            }
            let (channel, mut ids) = result?;
            ids["launcher"] = json!(route.api());
            ids["launch_path"] = json!(route.name());
            Ok(Self {
                channel,
                child,
                ids,
            })
        })?;
        peer.ids["launch_attempts"] = json!(attempts);
        Ok(peer)
    }

    unsafe fn connect(child: &Started, row: &mut Value) -> Result<(Channel, Value)> {
        let process = child.process.0;
        let medium = process_rid(process)?;
        row["process_rid"] = json!(medium);
        ensure!(medium == 8192, "unexpected process RID {medium}");
        let (input, tx) = io::pipe().context("input pipe")?;
        let (rx, output) = io::pipe().context("output pipe")?;
        let read = duplicate(process, input.as_raw_handle())?;
        let write = duplicate(process, output.as_raw_handle())?;
        drop((input, output));
        let start = Instant::now();
        while PostThreadMessageW(child.tid, BOOT, read, write as isize) == 0 {
            let error = GetLastError();
            if error != ERROR_INVALID_THREAD_ID
                || start.elapsed() >= Duration::from_secs(3)
                || WaitForSingleObject(process, 0) != WAIT_TIMEOUT
            {
                return Err(io::Error::from_raw_os_error(error as i32))
                    .context("PostThreadMessageW(boot)");
            }
            pump(2);
        }
        let channel = Channel::new(
            File::from(OwnedHandle::from(rx)),
            File::from(OwnedHandle::from(tx)),
        );
        let mut ids = channel.read(3000, false)?;
        if let Some(reason) = ids["error"].as_str() {
            if ids["win32"].is_number() {
                row["win32"] = ids["win32"].clone();
            }
            anyhow::bail!("child setup: {reason}");
        }
        let parent = process_rid(GetCurrentProcess())?;
        let observed = process_rid(process)?;
        verify_peer(&ids, GetCurrentProcessId(), child.pid, parent, observed)?;
        ids["process_rid"] = json!(observed);
        ids["parent_rid"] = json!(parent);
        Ok((channel, ids))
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
            WaitForSingleObject(self.child.process.0, 2000) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.child.process.0, &mut status) != 0
                && status == 0,
            "child exit {status}"
        );
        Ok(())
    }
}

// Check effective access under the actual child token, without changing the desktop DACL.
unsafe fn check_access() -> Result<()> {
    let station = OpenWindowStationW(
        wide("winsta0").as_ptr(),
        0,
        (WINSTA_READATTRIBUTES | WINSTA_ACCESSCLIPBOARD) as u32,
    );
    check((!station.is_null()) as i32, "OpenWindowStationW")?;
    CloseWindowStation(station);
    let desktop = OpenDesktopW(
        wide("default").as_ptr(),
        0,
        0,
        DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW,
    );
    check((!desktop.is_null()) as i32, "OpenDesktopW")?;
    CloseDesktop(desktop);
    File::options()
        .read(true)
        .access_mode(GENERIC_READ | GENERIC_EXECUTE)
        .open(std::env::current_exe()?)
        .context("image RX")?;
    let path = std::env::temp_dir().join(format!("access-{}.tmp", std::process::id()));
    let mut file = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .context("scratch RW")?;
    file.write_all(b"1").context("scratch write")?;
    drop(file);
    std::fs::remove_file(path).context("scratch cleanup")?;
    Ok(())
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
    let setup = (|| -> Result<_> {
        let mut args = std::env::args().skip(2);
        let pid: u32 = args.next().unwrap_or_default().parse()?;
        let host = std::mem::ManuallyDrop::new(Host {
            root: args.next().unwrap_or_default().parse::<usize>()? as HWND,
            edit: args.next().unwrap_or_default().parse::<usize>()? as HWND,
        });
        ensure!(
            window_pid(host.root) == pid
                && window_pid(host.edit) == pid
                && IsChild(host.root, host.edit) != 0,
            "invalid host"
        );
        let rid = process_rid(GetCurrentProcess())?;
        let high = window_rid(host.root)?;
        ensure!(
            rid == 8192 && high == 12288,
            "integrity mismatch {rid}/{high}"
        );
        check_access()?;
        let observer = crate::observer::Observer::new(host.root)?;
        ch.send(json!({"child_integrity_rid":rid,"child_pid":GetCurrentProcessId(),
            "parent_high_target_rid":high,"target_pid":pid,"desktop_verified":true,"image_rx":true,"temp_rw":true}))?;
        Ok((host, observer))
    })();
    let (host, mut state) = match setup {
        Ok(ready) => ready,
        Err(error) => {
            let code = error
                .downcast_ref::<io::Error>()
                .and_then(|e| e.raw_os_error());
            ch.send(json!({"error":error.to_string(),"win32":code}))?;
            return Err(error);
        }
    };
    loop {
        let v = ch.read(60000, false)?;
        let op = v[0].as_str().unwrap_or_default();
        let arg = v[1].as_u64().unwrap_or_default() as usize;
        let result = match op {
            "check" => check_input(&host),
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

unsafe fn check_input(host: &Host) -> Result<Value> {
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
    let ids = peer.ids.clone();
    let result = (|| -> Result<_> {
        let switch = crate::observer::switch(host, &mut peer)?;
        let initial = losses();
        let mut data = peer.call("check", 0)?;
        data["foreground_hook"] = switch["win_event_received"].clone();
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
    })();
    let mut data = result.with_context(|| format!("verified peer {ids}"))?;
    data["identity"] = ids;
    Ok(data)
}
