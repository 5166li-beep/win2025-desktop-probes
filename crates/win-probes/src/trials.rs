use crate::{desktop::*, observer::evidence, uipi::*};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    ptr::null_mut,
    time::{Duration, Instant},
};
use win_probes::measurement::{differences, payload};
use windows_sys::Win32::{
    Foundation::*,
    System::{LibraryLoader::GetModuleHandleW, Threading::GetCurrentProcess},
    UI::{Input::KeyboardAndMouse::*, Shell::SHQueryUserNotificationState, WindowsAndMessaging::*},
};

pub unsafe fn queue(host: &Host, peer: &mut Peer) -> Result<Value> {
    host.focused()?;
    ensure!(SetWindowTextW(host.edit, wide("").as_ptr()) != 0, "reset");
    drain();
    let start = Instant::now();
    inject(&[
        key(0, 81, KEYEVENTF_UNICODE),
        key(0, 81, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
    ])?;
    let peek = || {
        let mut m = MSG::default();
        (PeekMessageW(&mut m, host.edit, WM_KEYDOWN, WM_KEYDOWN, PM_NOREMOVE) != 0
            && m.wParam == VK_PACKET as usize)
            .then_some(m.time)
    };
    let before = loop {
        if let Some(time) = peek() {
            break time;
        }
        ensure!(
            start.elapsed() < Duration::from_millis(500),
            "no pending packet"
        );
        std::thread::yield_now();
    };
    let pending_us = start.elapsed().as_micros();
    // Channel::read services sent messages only for this phase.
    let response = peer.call("null", 0)?;
    let reply_us = start.elapsed().as_micros();
    let after = peek();
    let empty = GetWindowTextLengthW(host.edit) == 0;
    let dispatch_us = start.elapsed().as_micros();
    drain();
    let mut text = [0u16; 3];
    let delivered = GetWindowTextW(host.edit, text.as_mut_ptr(), 3) == 1 && text[0] == 81;
    let delivered_us = start.elapsed().as_micros();
    let early = response["returned"] == true && after == Some(before) && empty && delivered;
    Ok(
        json!({"status":if early{"PASS"}else{"FAIL"},"send_message_timeout":response,
        "packet_time_before":before,"packet_time_after":after,"pending_us":pending_us,"reply_observed_us":reply_us,
        "dispatch_start_us":dispatch_us,"readback_us":delivered_us,"empty_at_reply":empty,"delivered":delivered,
        "returned_before_dispatch":early,"filter":"PM_QS_SENDMESSAGE"}),
    )
}

pub const LENGTHS: [usize; 4] = [32, 80, 160, 320];
pub unsafe fn send_burst(root: HWND, n: usize) -> Result<Value> {
    let sender = process_rid(GetCurrentProcess())?;
    let target = window_rid(root)?;
    ensure!(
        LENGTHS.contains(&n) && GetForegroundWindow() == root,
        "burst target"
    );
    let inputs: Vec<_> = payload(n)
        .into_iter()
        .flat_map(|u| {
            [
                key(0, u, KEYEVENTF_UNICODE),
                key(0, u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
            ]
        })
        .collect();
    let start = Instant::now();
    let sent = SendInput(
        inputs.len() as u32,
        inputs.as_ptr(),
        size_of::<INPUT>() as _,
    );
    let elapsed = start.elapsed().as_micros();
    Ok(json!({"units":n,"sent":sent,"send_us":elapsed,"sender_rid":sender,"target_rid":target}))
}
pub unsafe fn burst(
    root: HWND,
    n: usize,
    peer: Option<&mut Peer>,
    read: impl Fn() -> Option<Vec<u16>>,
) -> Result<Value> {
    ensure!(read() == Some(vec![]), "initial text not empty");
    let expected = payload(n);
    let start = Instant::now();
    let mut sample = match peer {
        Some(p) => p.call("burst", ((root as usize) << 16) | n)?,
        None => send_burst(root, n)?,
    };
    let mut first = None;
    let mut got;
    loop {
        pump(4);
        ensure!(GetForegroundWindow() == root, "burst focus changed");
        got = read().ok_or_else(|| anyhow::anyhow!("readback unavailable"))?;
        if got == expected && first.is_none() {
            first = Some(start.elapsed());
        }
        if first.is_some_and(|t| start.elapsed() - t >= Duration::from_millis(150))
            || start.elapsed()
                >= Duration::from_millis(if sample["sent"] == 0 { 350 } else { 2500 })
        {
            break;
        }
    }
    let (missing, extra, reordered) = differences(n, &got);
    sample["received_units"] = json!(got.len());
    if sample["sent"] == 0 && got.is_empty() {
        sample["status"] = json!("MEASURED");
        sample["injection_rejected"] = json!(true);
        sample["observed_ms"] = json!(start.elapsed().as_secs_f64() * 1000.);
        return Ok(sample);
    }
    sample["missing_units"] = json!(missing);
    sample["extra_units"] = json!(extra);
    sample["reordered"] = json!(reordered);
    sample["exact"] = json!(got == expected);
    sample["first_exact_ms"] = json!(first.map(|d| d.as_secs_f64() * 1000.));
    sample["observed_ms"] = json!(start.elapsed().as_secs_f64() * 1000.);
    sample["status"] = json!(if sample["sent"] == 2 * n && got == expected {
        "PASS"
    } else {
        "FAIL"
    });
    Ok(sample)
}
pub unsafe fn native(host: &Host) -> Result<Value> {
    let mut peer = Peer::open(host);
    let mut samples = vec![];
    for medium in [false, true] {
        if medium && peer.is_err() {
            continue;
        }
        for n in LENGTHS {
            let result = (|| {
                host.focused()?;
                ensure!(
                    SetWindowTextW(host.edit, wide("").as_ptr()) != 0,
                    "reset EDIT"
                );
                burst(
                    host.root,
                    n,
                    if medium { peer.as_mut().ok() } else { None },
                    || {
                        let mut data = [0u16; 1024];
                        let count = GetWindowTextW(host.edit, data.as_mut_ptr(), 1024);
                        Some(data[..count as usize].to_vec())
                    },
                )
            })();
            let mut v = evidence(result);
            v["medium_sender"] = json!(medium);
            v["units"] = json!(n);
            if !medium && v["status"] == "MEASURED" {
                v["status"] = json!("FAIL");
            }
            samples.push(v);
        }
    }
    let identity = match peer {
        Ok(p) => {
            let ids = p.ids.clone();
            p.close()?;
            ids
        }
        Err(e) => json!({"status":"BLOCKED","reason":e.to_string()}),
    };
    Ok(json!({"identity":identity,"target_rid":window_rid(host.root)?,"samples":samples}))
}

thread_local! {static EVENTS:RefCell<Vec<(u32,u32,u32)>>=const{RefCell::new(Vec::new())};}
unsafe extern "system" fn keyboard(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let event = &*(l as *const KBDLLHOOKSTRUCT);
        if event.dwExtraInfo == TAG && event.flags & LLKHF_INJECTED != 0 {
            EVENTS.with_borrow_mut(|v| v.push((event.vkCode, event.scanCode, event.flags)));
        }
    }
    CallNextHookEx(null_mut(), code, w, l)
}
pub unsafe fn scan_hook() -> HHOOK {
    SetWindowsHookExW(
        WH_KEYBOARD_LL,
        Some(keyboard),
        GetModuleHandleW(null_mut()),
        0,
    )
}
pub fn scan_events() -> Value {
    let events = EVENTS.take();
    json!(events
        .iter()
        .map(|(vk, s, f)| json!({"vkCode":vk,"scanCode":s,"flags":f,"keyup":f&LLKHF_UP!=0}))
        .collect::<Vec<_>>())
}
unsafe fn layout(host: &Host, id: &str, mut peer: Option<&mut Peer>) -> Result<Value> {
    host.focused()?;
    let hkl = LoadKeyboardLayoutW(wide(id).as_ptr(), KLF_ACTIVATE);
    if hkl.is_null() {
        return Ok(json!({"status":"BLOCKED","load_error":GetLastError()}));
    }
    ActivateKeyboardLayout(hkl, 0);
    pump(100);
    let mut name = [0u16; 9];
    let loaded = GetKeyboardLayoutNameW(name.as_mut_ptr()) != 0;
    let actual = String::from_utf16_lossy(&name[..8]);
    if !loaded || actual != id || GetKeyboardLayout(0) != hkl {
        return Ok(
            json!({"status":"BLOCKED","active":actual,"hkl":hkl as usize,"reason":"requested layout not active"}),
        );
    }
    let mut trials = vec![];
    for (scan, extended) in [(0x3a, false), (0x38, true)] {
        host.focused()?;
        let flags = KEYEVENTF_SCANCODE | if extended { KEYEVENTF_EXTENDEDKEY } else { 0 };
        EVENTS.take();
        if let Some(p) = peer.as_mut() {
            p.call("events", 0)?;
        }
        inject(&[key(0, scan, flags), key(0, scan, flags | KEYEVENTF_KEYUP)])?;
        pump(150);
        let events = EVENTS.take();
        let pairs: Vec<_> = events
            .iter()
            .filter(|(_, s, f)| *s == scan as u32 && (*f & LLKHF_EXTENDED != 0) == extended)
            .collect();
        let complete = pairs.len() == 2
            && pairs[0].0 == pairs[1].0
            && pairs[0].2 & LLKHF_UP == 0
            && pairs[1].2 & LLKHF_UP != 0;
        let trace: Vec<_> = events
            .iter()
            .map(|(vk, s, f)| json!({"vkCode":vk,"scanCode":s,"flags":f,"keyup":f&LLKHF_UP!=0}))
            .collect();
        let medium = peer.as_mut().map(|p| evidence(p.call("events", 0)));
        trials.push(
            json!({"medium_events":medium,"scan":scan,"extended":extended,"events":trace,"keyup_complete":complete}),
        );
    }
    Ok(json!({"status":"MEASURED","active":actual,"hkl":hkl as usize,"trials":trials}))
}
pub unsafe fn layouts(host: &Host) -> Result<Value> {
    let saved = GetKeyboardLayout(0);
    let caps = GetKeyState(VK_CAPITAL as i32) & 1;
    let mut peer = Peer::open(host);
    let medium = match &mut peer {
        Ok(p) => match p.call("scans", 0) {
            Ok(_) => p.ids.clone(),
            Err(e) => json!({"status":"BLOCKED","reason":e.to_string()}),
        },
        Err(e) => json!({"status":"BLOCKED","reason":e.to_string()}),
    };
    let hook = scan_hook();
    ensure!(!hook.is_null(), "layout hook");
    let mut result = json!({"identity":medium,"target_rid":window_rid(host.root)?});
    for id in ["00000411", "00000412"] {
        result[id] = evidence(layout(
            host,
            id,
            if medium["child_integrity_rid"] == 8192 {
                peer.as_mut().ok()
            } else {
                None
            },
        ));
        ActivateKeyboardLayout(saved, 0);
        pump(60);
    }
    let unhooked = UnhookWindowsHookEx(hook) != 0;
    if let Ok(p) = peer {
        result["clean_exit"] = json!(p.close().is_ok());
    }
    if GetKeyState(VK_CAPITAL as i32) & 1 != caps && host.focused().is_ok() {
        inject(&[key(VK_CAPITAL, 0, 0), key(VK_CAPITAL, 0, KEYEVENTF_KEYUP)])?;
        pump(80);
    }
    result["restored"] = json!(
        unhooked && GetKeyboardLayout(0) == saved && GetKeyState(VK_CAPITAL as i32) & 1 == caps
    );
    Ok(result)
}

pub unsafe fn notification(hwnd: HWND) -> Result<Value> {
    ensure!(GetForegroundWindow() == hwnd, "fullscreen focus");
    let mut state = 0;
    let hr = SHQueryUserNotificationState(&mut state);
    ensure!(hr >= 0, "notification HRESULT {hr}");
    Ok(json!({"status":"MEASURED","state":state,"hresult":hr}))
}
pub unsafe fn fullscreen(h: HWND, peer: Option<&mut Peer>) -> Result<Value> {
    let mut r = RECT::default();
    ensure!(GetWindowRect(h, &mut r) != 0, "window rect");
    let w = GetSystemMetrics(SM_CXSCREEN);
    let hgt = GetSystemMetrics(SM_CYSCREEN);
    let covers = r.left <= 0 && r.top <= 0 && r.right >= w && r.bottom >= hgt;
    let mut info = notification(h)?;
    info["bounds"] = json!([r.left, r.top, r.right, r.bottom]);
    info["screen"] = json!([w, hgt]);
    info["covers_screen"] = json!(covers);
    if !covers {
        info["status"] = json!("BLOCKED");
        info["reason"] = json!("screen coverage not confirmed");
    }
    if let Some(p) = peer {
        info["medium"] = evidence(p.call("state", h as usize));
    }
    Ok(info)
}
unsafe fn exclusive(h: HWND, peer: Option<&mut Peer>) -> Result<Value> {
    use windows::Win32::Graphics::{
        Direct3D::*,
        Direct3D11::*,
        Dxgi::{Common::*, *},
    };
    let desc = DXGI_SWAP_CHAIN_DESC {
        BufferDesc: DXGI_MODE_DESC {
            Format: DXGI_FORMAT_R8G8B8A8_UNORM,
            ..Default::default()
        },
        SampleDesc: DXGI_SAMPLE_DESC {
            Count: 1,
            Quality: 0,
        },
        BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
        BufferCount: 2,
        OutputWindow: windows::Win32::Foundation::HWND(h),
        Windowed: true.into(),
        SwapEffect: DXGI_SWAP_EFFECT_DISCARD,
        ..Default::default()
    };
    let mut chain = None;
    let mut device = None;
    let mut context = None;
    D3D11CreateDeviceAndSwapChain(
        None,
        D3D_DRIVER_TYPE_HARDWARE,
        Default::default(),
        D3D11_CREATE_DEVICE_FLAG(0),
        None,
        D3D11_SDK_VERSION,
        Some(&desc),
        Some(&mut chain),
        Some(&mut device),
        None,
        Some(&mut context),
    )
    .map_err(|e| anyhow::anyhow!("device {}", e.code().0))?;
    let chain = chain.ok_or_else(|| anyhow::anyhow!("no swap chain"))?;
    chain
        .SetFullscreenState(true, None)
        .map_err(|e| anyhow::anyhow!("exclusive {}", e.code().0))?;
    let sample = (|| {
        chain.Present(1, DXGI_PRESENT(0)).ok()?;
        pump(600);
        let mut active = windows::core::BOOL::default();
        chain.GetFullscreenState(Some(&mut active), None)?;
        ensure!(active.as_bool(), "exclusive unconfirmed");
        let mut data = fullscreen(h, peer)?;
        data["exclusive_confirmed"] = json!(active.as_bool());
        Ok(data)
    })();
    chain.SetFullscreenState(false, None)?;
    sample
}
pub unsafe fn screen(host: &Host) -> Result<Value> {
    let mut peer = Peer::open(host);
    let h = host.root;
    ensure!(
        SetWindowLongW(h, GWL_STYLE, (WS_POPUP | WS_VISIBLE) as _) != 0
            && GetWindowLongW(h, GWL_STYLE) as u32 & (WS_CAPTION | WS_THICKFRAME) == 0,
        "borderless style"
    );
    ensure!(
        SetWindowPos(
            h,
            HWND_TOP,
            0,
            0,
            GetSystemMetrics(SM_CXSCREEN),
            GetSystemMetrics(SM_CYSCREEN),
            SWP_FRAMECHANGED | SWP_SHOWWINDOW
        ) != 0,
        "borderless"
    );
    pump(600);
    let borderless = evidence(fullscreen(h, peer.as_mut().ok()));
    let exclusive = exclusive(h, peer.as_mut().ok())
        .unwrap_or_else(|e| json!({"status":"BLOCKED","reason":e.to_string()}));
    let identity = match peer {
        Ok(p) => {
            let ids = p.ids.clone();
            p.close()?;
            ids
        }
        Err(e) => json!({"status":"BLOCKED","reason":e.to_string()}),
    };
    Ok(json!({"identity":identity,"borderless":borderless,"exclusive":exclusive}))
}
