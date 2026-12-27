use crate::{
    desktop::*,
    policy::{blocked, blocked_with_list},
};
use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};
use std::{
    process::Command,
    ptr::null_mut,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows::Win32::{
    Foundation::HWND as ComWindow,
    System::{Com::*, Variant::VT_BOOL},
    UI::Accessibility::*,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::Credentials::*,
    System::Threading::GetCurrentProcessId,
    UI::{
        Input::KeyboardAndMouse::KEYEVENTF_KEYUP, Input::KeyboardAndMouse::KEYEVENTF_UNICODE,
        WindowsAndMessaging::*,
    },
};

fn wait<T>(rx: &Receiver<T>, start: Instant, ms: u64) -> Result<T> {
    loop {
        ensure!(
            start.elapsed() < Duration::from_millis(ms),
            "UIA timeout after {ms} ms, input denied"
        );
        match rx.try_recv() {
            Ok(v) => return Ok(v),
            Err(TryRecvError::Disconnected) => bail!("UIA worker failed, input denied"),
            Err(TryRecvError::Empty) => unsafe { pump(1) },
        }
    }
}

unsafe fn property(client: &IUIAutomation, hwnd: usize) -> Result<bool> {
    let element = client.ElementFromHandle(ComWindow(hwnd as _))?;
    let value = element.GetCurrentPropertyValue(UIA_IsPasswordPropertyId)?;
    ensure!(value.vt() == VT_BOOL, "UIA password signal unavailable");
    Ok(bool::try_from(&value)?)
}

unsafe fn check_fields(host: &Host, secret: HWND) -> Result<Value> {
    // Use an independent MTA. Pump the owner queue while the provider answers.
    let (request, requests) = mpsc::channel::<usize>();
    let (reply, replies) = mpsc::channel::<Result<bool>>();
    std::thread::spawn(move || {
        let worker = || -> Result<()> {
            let client: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)?;
            if reply.send(Ok(false)).is_ok() {
                for hwnd in requests {
                    if reply.send(property(&client, hwnd)).is_err() {
                        break;
                    }
                }
            }
            Ok(())
        };
        if let Err(e) = CoInitializeEx(None, COINIT_MULTITHREADED).ok() {
            let _ = reply.send(Err(e.into()));
            return;
        }
        if let Err(e) = worker() {
            let _ = reply.send(Err(e));
        }
        CoUninitialize();
    });
    wait(&replies, Instant::now(), 5000)??;
    let mut samples = vec![];
    // Require the two independent password signals even when the first already blocks.
    for (hwnd, expected) in [(secret, true), (host.edit, false)] {
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        ensure!(pid == GetCurrentProcessId(), "foreign control");
        let exe = std::env::current_exe()?;
        let process = exe
            .file_name()
            .and_then(|p| p.to_str())
            .ok_or_else(|| anyhow::anyhow!("process name"))?;
        let mut title = [0u16; 256];
        let n = GetWindowTextW(host.root, title.as_mut_ptr(), title.len() as i32);
        ensure!(n > 0, "host title");
        let title = String::from_utf16(&title[..n as usize])?;
        let style = GetWindowLongW(hwnd, GWL_STYLE) & ES_PASSWORD != 0;
        let start = Instant::now();
        request.send(hwnd as usize)?;
        let uia = wait(&replies, start, 175)??;
        let elapsed = start.elapsed();
        let deny = blocked(style, Some(uia), process, &title);
        ensure!(elapsed<Duration::from_millis(180) && style==expected && uia==expected && deny==expected,
            "password gate expected {expected}, style={style}, UIA={uia}, denied={deny}, time={elapsed:?}");
        if !expected {
            ensure!(
                blocked_with_list(style, Some(uia), process, &title, &["win-probes.exe"]),
                "process deny list missed fixture"
            );
            ensure!(
                SetWindowTextW(host.root, wide("Enter password").as_ptr()) != 0,
                "set test title"
            );
            let mut changed = [0u16; 64];
            let len = GetWindowTextW(host.root, changed.as_mut_ptr(), changed.len() as i32);
            let challenge = String::from_utf16(&changed[..len as usize])?;
            ensure!(
                blocked(style, Some(uia), process, &challenge),
                "title signal missed"
            );
            ensure!(
                SetWindowTextW(host.root, wide(&title).as_ptr()) != 0,
                "restore test title"
            );
        }
        samples
            .push(json!({"style":style,"uia":uia,"ms":elapsed.as_secs_f64()*1000.0,"denied":deny}));
    }
    Ok(json!(samples))
}

const FIXTURE: &[u8] = b"ephemeral-test-payload";
unsafe fn absent(target: &[u16]) -> bool {
    let mut ptr = null_mut();
    if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) == 0 {
        return GetLastError() == ERROR_NOT_FOUND;
    }
    CredFree(ptr.cast());
    false
}
pub unsafe fn read_fixture() -> Result<Value> {
    let name = std::env::args().nth(2).unwrap_or_default();
    ensure!(
        name.starts_with("WinProbe-") && name[9..].bytes().all(|b| b.is_ascii_digit()),
        "invalid fixture id"
    );
    let mut ptr = null_mut();
    ensure!(
        CredReadW(wide(&name).as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) != 0,
        "fixture lookup"
    );
    let same = (*ptr).CredentialBlobSize == FIXTURE.len() as u32
        && !(*ptr).CredentialBlob.is_null()
        && std::slice::from_raw_parts((*ptr).CredentialBlob, FIXTURE.len()) == FIXTURE;
    CredFree(ptr.cast());
    ensure!(same, "fixture mismatch");
    Ok(json!({"match":true}))
}
unsafe fn credential() -> Result<Value> {
    let name = format!(
        "WinProbe-{}{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    let mut target = wide(&name);
    let mut blob = FIXTURE.to_vec();
    let mut user = wide("synthetic");
    let exe = std::env::current_exe()?;
    ensure!(absent(&target), "fixture not confirmed absent");
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        UserName: user.as_mut_ptr(),
        Persist: CRED_PERSIST_SESSION,
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        ..Default::default()
    };
    ensure!(CredWriteW(&cred, 0) != 0, "CredWriteW");
    let child = Command::new(exe).args(["read-fixture", &name]).output();
    let deleted = CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) != 0;
    let missing = absent(&target);
    ensure!(deleted && missing, "fixture cleanup not verified");
    ensure!(
        child?.status.success(),
        "cross-process credential read failed"
    );
    Ok(json!({"child_match":true,"deleted":true,"read_after_delete":"ERROR_NOT_FOUND"}))
}

pub unsafe fn run(host: &Host) -> Result<Value> {
    let secret = host.add_edit(true)?;
    let fields = check_fields(host, secret)?;
    let text = "中文 Hello 日本語 ação português 🧪🙂";
    let expected: Vec<_> = text.encode_utf16().collect();
    let inputs: Vec<_> = expected
        .iter()
        .flat_map(|&c| {
            [
                key(0, c, KEYEVENTF_UNICODE),
                key(0, c, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
            ]
        })
        .collect();
    host.focused()?;
    ensure!(
        losses() == 0 && GetWindowLongW(host.edit, GWL_STYLE) & ES_PASSWORD == 0,
        "input target changed"
    );
    inject(&inputs)?;
    pump(180);
    host.focused()?;
    let mut got = [0u16; 256];
    let n = GetWindowTextW(host.edit, got.as_mut_ptr(), got.len() as i32) as usize;
    ensure!(
        losses() == 0 && got[..n] == expected[..] && GetWindowTextLengthW(secret) == 0,
        "Unicode mismatch or password field modified"
    );
    let cred = credential()?;
    Ok(
        json!({"fields":fields,"process_test":true,"title_test":true,"utf16_units":n,"exact":true,"password_empty":true,"credential":cred}),
    )
}
