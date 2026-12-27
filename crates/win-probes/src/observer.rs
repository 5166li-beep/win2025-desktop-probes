// Medium desktop observer. Count only fixture keys, never record the input stream.
use crate::{capsule, clipboard, desktop::*, trials, uipi::*};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{DataExchange::GetOpenClipboardWindow, LibraryLoader::GetModuleHandleW},
    UI::{
        Accessibility::*,
        Input::{KeyboardAndMouse::*, *},
        Shell::{DefSubclassProc, SetWindowSubclass},
        WindowsAndMessaging::*,
    },
};

#[derive(Default)]
struct Counts {
    ll: [u32; 2],
    raw: [u32; 2],
    async_edges: [u32; 2],
    samples: u32,
    held: bool,
    raw_errors: u32,
    hot: u32,
    target: usize,
    win: u32,
    shell: u32,
    shell_msg: u32,
    render: Vec<Value>,
    epoch: Option<Instant>,
    last: Option<Instant>,
}
thread_local! {
    static C:RefCell<Counts>=RefCell::new(Counts::default());
    static POLLING:Cell<bool>=const{Cell::new(false)};
}
pub unsafe fn poll() {
    if POLLING.get() {
        let down = GetAsyncKeyState(VK_F15 as i32) < 0;
        C.with_borrow_mut(|c| {
            c.samples += 1;
            if down != c.held {
                c.async_edges[(!down) as usize] += 1;
                c.held = down;
            }
        });
    }
}
unsafe extern "system" fn switched(
    _: HWINEVENTHOOK,
    _: u32,
    hwnd: HWND,
    _: i32,
    _: i32,
    _: u32,
    _: u32,
) {
    C.with_borrow_mut(|c| {
        if c.target == hwnd as usize {
            c.win += 1;
        }
    });
}
unsafe extern "system" fn low(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let k = &*(l as *const KBDLLHOOKSTRUCT);
        if k.dwExtraInfo == TAG && k.vkCode == VK_F15 as u32 && k.flags & LLKHF_INJECTED != 0 {
            C.with_borrow_mut(|c| c.ll[(k.flags & LLKHF_UP != 0) as usize] += 1);
        }
    }
    CallNextHookEx(null_mut(), code, w, l)
}
unsafe extern "system" fn observe(
    h: HWND,
    m: u32,
    w: WPARAM,
    l: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    match m {
        WM_RENDERFORMAT if w == 13 => {
            let now = Instant::now();
            let reader = GetOpenClipboardWindow();
            let pid = window_pid(reader);
            let ok = clipboard::render();
            C.with_borrow_mut(|c|{
                let elapsed=c.epoch.map(|t|now.duration_since(t).as_secs_f64()*1000.);
                let delta=c.last.replace(now).map(|t|now.duration_since(t).as_secs_f64()*1000.);
                c.render.push(json!({"hwnd":reader as usize,"pid":pid,"rendered":ok,"ms":elapsed,"interval_ms":delta}));
            });
            return 0;
        }
        WM_HOTKEY if w == 71 && (l >> 16) as u16 == VK_F19 && l & 65535 == 0 => {
            C.with_borrow_mut(|c| c.hot += 1);
        }
        WM_INPUT => {
            let mut data = RAWINPUT::default();
            let mut len = size_of::<RAWINPUT>() as u32;
            let n = GetRawInputData(
                l as _,
                RID_INPUT,
                (&raw mut data).cast(),
                &mut len,
                size_of::<RAWINPUTHEADER>() as _,
            );
            if n == u32::MAX {
                C.with_borrow_mut(|c| c.raw_errors += 1);
            } else if data.header.dwType == RIM_TYPEKEYBOARD && data.data.keyboard.VKey == VK_F15 {
                C.with_borrow_mut(|c| c.raw[(data.data.keyboard.Flags & 1) as usize] += 1);
            }
        }
        _ => C.with_borrow_mut(|c| {
            if m != 0
                && m == c.shell_msg
                && (w as u32 & 0x7fff) == HSHELL_WINDOWACTIVATED
                && l as usize == c.target
            {
                c.shell += 1;
            }
        }),
    }
    DefSubclassProc(h, m, w, l)
}

pub struct Observer {
    window: HWND,
    win: HWINEVENTHOOK,
    shell: bool,
    hook: HHOOK,
    hot: bool,
    raw: bool,
    delayed: Option<clipboard::Delayed>,
    overlay: Option<capsule::Overlay>,
}
impl Drop for Observer {
    fn drop(&mut self) {
        unsafe {
            self.delayed.take();
            if !self.win.is_null() {
                UnhookWinEvent(self.win);
            }
            if self.shell {
                DeregisterShellHookWindow(self.window);
            }
            self.stop_keys();
            DestroyWindow(self.window);
        }
    }
}
impl Observer {
    pub unsafe fn new(target: HWND) -> Result<Self> {
        let h = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            wide("STATIC").as_ptr(),
            wide("Observer").as_ptr(),
            WS_POPUP,
            0,
            0,
            80,
            50,
            null_mut(),
            null_mut(),
            GetModuleHandleW(null_mut()),
            null_mut(),
        );
        if h.is_null() {
            return Err(anyhow::Error::from(std::io::Error::last_os_error())
                .context("CreateWindowExW(observer)"));
        }
        if SetWindowSubclass(h, Some(observe), 1, 0) == 0 {
            DestroyWindow(h);
            anyhow::bail!("observer subclass unavailable");
        }
        C.with_borrow_mut(|c| c.target = target as usize);
        Ok(Self {
            window: h,
            win: null_mut(),
            shell: false,
            hook: null_mut(),
            hot: false,
            raw: false,
            delayed: None,
            overlay: None,
        })
    }
    unsafe fn stop_keys(&mut self) {
        POLLING.set(false);
        if !self.hook.is_null() {
            UnhookWindowsHookEx(self.hook);
            self.hook = null_mut();
        }
        if self.hot {
            UnregisterHotKey(self.window, 71);
            self.hot = false;
        }
        if self.raw {
            let d = RAWINPUTDEVICE {
                usUsagePage: 1,
                usUsage: 6,
                dwFlags: RIDEV_REMOVE,
                hwndTarget: null_mut(),
            };
            RegisterRawInputDevices(&d, 1, size_of_val(&d) as _);
            self.raw = false;
        }
    }
    pub unsafe fn command(&mut self, op: &str, arg: usize, host: &Host) -> Result<Value> {
        let h = self.window;
        match op {
            "arm"=>{
                let id=RegisterWindowMessageW(wide("SHELLHOOK").as_ptr());
                C.with_borrow_mut(|c|c.shell_msg=id);
                self.shell=id!=0 && RegisterShellHookWindow(h)!=0;
                self.win=SetWinEventHook(EVENT_SYSTEM_FOREGROUND,EVENT_SYSTEM_FOREGROUND,null_mut(),Some(switched),
                    window_pid(host.root),0,WINEVENT_OUTOFCONTEXT);
                Ok(json!(GetForegroundWindow()!=host.root))
            }
            "switch"=>Ok(C.with_borrow(|c|json!({"status":if self.win.is_null()|| !self.shell {"BLOCKED"}else{"MEASURED"},
                "win_event_registered":!self.win.is_null(),"win_event_count":c.win,"win_event_received":c.win>0,
                "shell_registered":self.shell,"shell_count":c.shell,"shell_received":c.shell>0}))),
            "keys"=>{
                let d=RAWINPUTDEVICE{usUsagePage:1,usUsage:6,dwFlags:RIDEV_INPUTSINK,hwndTarget:h};
                self.raw=RegisterRawInputDevices(&d,1,size_of_val(&d) as _)!=0;
                self.hot=RegisterHotKey(h,71,0,VK_F19 as u32)!=0;
                self.hook=SetWindowsHookExW(WH_KEYBOARD_LL,Some(low),GetModuleHandleW(null_mut()),0);
                POLLING.set(true);
                poll();
                Ok(json!(true))
            }
            "counts"=>{
                poll();
                let data=C.with_borrow(|c|json!({
                    "K1":{"status":if self.raw && !self.hook.is_null() && c.raw_errors==0 && c.samples>0{"MEASURED"}else{"BLOCKED"},
                        "vk":VK_F15,"ll_registered":!self.hook.is_null(),"ll_down_up":c.ll,
                        "raw_registered":self.raw,"raw_down_up":c.raw,"raw_errors":c.raw_errors,
                        "async_transitions_down_up":c.async_edges,"async_samples":c.samples},
                    "K2":{"status":if self.hot{"MEASURED"}else{"BLOCKED"},"vk":VK_F19,"registered":self.hot,
                        "wm_hotkey_count":c.hot,"received":self.hot.then_some(c.hot>0)}
                }));
                self.stop_keys();
                Ok(data)
            }
            "overlay"=>{
                let (window,_,_)=capsule::overlay()?;
                let id=window.0 as usize;
                self.overlay=Some(window);
                Ok(json!(id))
            }
            "clicks"=>{let hits=capsule::hits();self.overlay.take();Ok(json!(hits))}
            "offer"=>{
                C.with_borrow_mut(|c|{c.render.clear();c.last=None;c.epoch=Some(Instant::now());});
                self.delayed=Some(clipboard::Delayed::begin(h)?);
                Ok(json!(h as usize))
            }
            "renders"=>{
                let events=C.with_borrow(|c|c.render.clone());
                let restored=self.delayed.take().is_some_and(|d|d.finish().is_ok());
                Ok(json!({"render_count":events.len(),"events":events,"restored":restored}))
            }
            "null"=>{
                let now=Instant::now();
                let ok=SendMessageTimeoutW(host.edit,WM_NULL,0,0,SMTO_ABORTIFHUNG|SMTO_ERRORONEXIT,1000,null_mut())!=0;
                Ok(json!({"returned":ok,"elapsed_ms":now.elapsed().as_secs_f64()*1000.,
                    "error":if ok{0}else{GetLastError()}}))
            }
            "scans"=>{
                self.hook=trials::scan_hook();
                ensure!(!self.hook.is_null(),"scan hook");
                Ok(json!(true))
            }
            "events"=>Ok(trials::scan_events()),
            "burst"=>trials::send_burst((arg>>16) as HWND,arg&65535),
            "uia"=>crate::web::properties(arg as HWND),
            "state"=>trials::notification(arg as HWND),
            _=>anyhow::bail!("unknown observation")
        }
    }
}

pub unsafe fn switch(host: &Host, peer: &mut Peer) -> Result<Value> {
    ensure!(peer.call("arm", 0)? == true, "target was active");
    SetForegroundWindow(host.root);
    SetFocus(host.edit);
    pump(250);
    host.focused()?;
    peer.call("switch", 0)
}

thread_local! {static CONTROL:Cell<[u32;2]>=const{Cell::new([0;2])};}
unsafe extern "system" fn control(
    h: HWND,
    m: u32,
    w: WPARAM,
    l: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    if matches!(m, WM_KEYDOWN | WM_KEYUP)
        && w == VK_F15 as usize
        && GetMessageExtraInfo() as usize == TAG
    {
        let mut v = CONTROL.get();
        v[(m == WM_KEYUP) as usize] += 1;
        CONTROL.set(v);
    }
    DefSubclassProc(h, m, w, l)
}
unsafe fn keys(host: &Host, peer: &mut Peer) -> Result<Value> {
    ensure!(
        SetWindowSubclass(host.edit, Some(control), 44, 0) != 0,
        "key control"
    );
    let initial = losses();
    // Same-desktop control distinguishes absent synthetic raw packets from
    // a difference in delivery between integrity levels.
    let mut baseline = Observer::new(host.root)?;
    let device = RAWINPUTDEVICE {
        usUsagePage: 1,
        usUsage: 6,
        dwFlags: RIDEV_INPUTSINK,
        hwndTarget: baseline.window,
    };
    baseline.raw = RegisterRawInputDevices(&device, 1, size_of_val(&device) as _) != 0;
    baseline.hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(low), GetModuleHandleW(null_mut()), 0);
    peer.call("keys", 0)?;
    for _ in 0..3 {
        host.focused()?;
        inject(&[key(VK_F15, 0, 0)])?;
        pump(80);
        inject(&[key(VK_F15, 0, KEYEVENTF_KEYUP)])?;
        pump(60);
    }
    host.focused()?;
    inject(&[key(VK_F19, 0, 0), key(VK_F19, 0, KEYEVENTF_KEYUP)])?;
    pump(250);
    let mut data = peer.call("counts", 0)?;
    host.focused()?;
    ensure!(losses() == initial, "key focus changed");
    data["K1"]["high_control"] = C.with_borrow(|c| {
        json!({"raw_registered":baseline.raw,"ll_registered":!baseline.hook.is_null(),
        "raw_down_up":c.raw,"ll_down_up":c.ll,"raw_errors":c.raw_errors})
    });
    data["K1"]["target_down_up"] = json!(CONTROL.get());
    data["K1"]["sendinput_count"] = json!(6);
    if CONTROL.get() != [3, 3] {
        data["K1"]["status"] = json!("FAIL");
    }
    data["K2"]["sendinput_count"] = json!(2);
    Ok(data)
}
unsafe fn clicks(host: &Host, peer: &mut Peer) -> Result<Value> {
    let initial = losses();
    let overlay = peer.call("overlay", 0)?.as_u64().unwrap_or_default() as HWND;
    let point = capsule::point();
    let mut rect = RECT::default();
    let overlap = GetWindowRect(host.root, &mut rect) != 0
        && point.x >= rect.left
        && point.x < rect.right
        && point.y >= rect.top
        && point.y < rect.bottom;
    let mut cursor = POINT::default();
    ensure!(GetCursorPos(&mut cursor) != 0, "cursor");
    let mut samples = vec![];
    let mut order = false;
    let mut next = host.root;
    for _ in 0..512 {
        next = GetWindow(next, GW_HWNDPREV);
        if next.is_null() {
            break;
        }
        if next == overlay {
            order = true;
            break;
        }
    }
    let owned = window_pid(overlay) as u64 == peer.ids["child_pid"].as_u64().unwrap_or_default();
    if owned && order && overlap && SetCursorPos(point.x, point.y) != 0 {
        pump(50);
        for _ in 0..10 {
            if WindowFromPoint(point) != overlay || host.focused().is_err() {
                break;
            }
            if inject(&[
                capsule::mouse(MOUSEEVENTF_LEFTDOWN),
                capsule::mouse(MOUSEEVENTF_LEFTUP),
            ])
            .is_err()
            {
                break;
            }
            pump(80);
            samples.push(
                json!({"foreground":GetForegroundWindow() as usize,"focus":GetFocus() as usize,
                "hit":WindowFromPoint(point)==overlay,"focused":host.focused().is_ok()}),
            );
        }
    }
    SetCursorPos(cursor.x, cursor.y);
    let hits = peer.call("clicks", 0)?;
    let delta = losses() - initial;
    let ok = delta == 0
        && hits == json!([10, 10])
        && samples.len() == 10
        && samples
            .iter()
            .all(|v| v["focused"] == true && v["hit"] == true);
    Ok(
        json!({"status":if ok{"PASS"}else{"FAIL"},"above":order,"overlap":overlap,"owned":owned,
        "down_up":hits,"losses":delta,"samples":samples,"target":host.root as usize,"edit":host.edit as usize}),
    )
}

unsafe fn delayed(host: &Host, peer: &mut Peer) -> Result<Value> {
    let owner = peer.call("offer", 0)?.as_u64().unwrap_or_default() as HWND;
    let read = clipboard::read_delayed(host, owner);
    let mut data = peer.call("renders", 0)?;
    let rendered = data["events"][0]["rendered"] == true;
    data["status"] = json!(if read.as_ref().is_ok_and(|x| *x)
        && rendered
        && data["restored"] == true
    {
        "MEASURED"
    } else {
        "FAIL"
    });
    data["text_match"] = json!(read.unwrap_or(false));
    data["opener_is_high"] = json!(data["events"][0]["pid"] == std::process::id());
    Ok(data)
}
pub fn evidence(result: Result<Value>) -> Value {
    result.unwrap_or_else(|e| json!({"status":"FAIL","error":e.to_string()}))
}
pub unsafe fn run(host: &Host) -> Result<Value> {
    let other = Host::open()?;
    let mut peer = Peer::open(host)?;
    let k3 = evidence(switch(host, &mut peer));
    drop(other);
    let input = evidence(keys(host, &mut peer));
    let k4 = evidence(clicks(host, &mut peer));
    let k5 = evidence(delayed(host, &mut peer));
    let k7 = evidence(trials::queue(host, &mut peer));
    let mut data = json!({"identity":peer.ids,"K3":k3,"K4":k4,"K5":k5,"K7":k7});
    for id in ["K1", "K2"] {
        data[id] = input.get(id).unwrap_or(&input).clone();
    }
    data["clean_exit"] = json!(peer.close().is_ok());
    Ok(data)
}
