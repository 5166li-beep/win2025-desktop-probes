use win_probes::measurement::*;
// A fresh local page and a private, disposable browser profile. No remote debugging.
use crate::{clipboard::PASTE, desktop::*, observer::evidence, trials, uipi::*};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    collections::HashMap,
    path::PathBuf,
    process::{Child, Command, Stdio},
    ptr::null_mut,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{DataExchange::GetOpenClipboardWindow, Diagnostics::ToolHelp::*, Threading::*},
    UI::{
        Accessibility::*,
        Input::KeyboardAndMouse::*,
        Shell::{DefSubclassProc, SetWindowSubclass},
        WindowsAndMessaging::*,
    },
};

unsafe fn title(h: HWND, tag: &str) -> Option<Mirror> {
    let mut buf = [0u16; 2048];
    let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
    decode(&String::from_utf16(&buf[..n as usize]).ok()?, tag)
}
unsafe fn image_matches(h: HWND, path: &std::path::Path) -> bool {
    let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, window_pid(h));
    if proc.is_null() {
        return false;
    }
    let mut buf = [0u16; 2048];
    let mut len = buf.len() as u32;
    let ok = QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut len) != 0;
    CloseHandle(proc);
    ok && std::fs::canonicalize(String::from_utf16_lossy(&buf[..len as usize]))
        .is_ok_and(|p| p == path)
}
struct Browser {
    h: HWND,
    tag: String,
    dir: PathBuf,
    process: Child,
    started: Instant,
    image: PathBuf,
}
impl Drop for Browser {
    fn drop(&mut self) {
        unsafe {
            if !self.h.is_null() && title(self.h, &self.tag).is_some() {
                PostMessageW(self.h, WM_CLOSE, 0, 0);
            }
            for _ in 0..60 {
                if self.process.try_wait().ok().flatten().is_some() {
                    break;
                }
                pump(50);
            }
            if self.process.try_wait().ok().flatten().is_none() {
                let _ = self.process.kill();
                let _ = self.process.wait();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}
unsafe fn tap(vk: u16) -> Result<()> {
    inject(&[key(vk, 0, 0), key(vk, 0, KEYEVENTF_KEYUP)])
}
impl Browser {
    unsafe fn start() -> Result<Self> {
        let exe = PathBuf::from(
            std::env::var_os("PROBE_BROWSER")
                .ok_or_else(|| anyhow::anyhow!("no registered browser"))?,
        );
        let canonical = exe.canonicalize()?;
        let tag = format!(
            "Probe{}{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        );
        let dir = std::env::temp_dir().join(&tag);
        std::fs::create_dir(&dir)?;
        let page = dir.join("fixture.html");
        std::fs::write(
            &page,
            include_str!("fixture.html").replace("FIXTURE_ID", &tag),
        )?;
        let started = Instant::now();
        let process = Command::new(exe)
            .args([
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-extensions",
                "--disable-background-mode",
                "--window-position=10,10",
                "--window-size=820,600",
            ])
            .arg(format!("--user-data-dir={}", dir.join("profile").display()))
            .args([
                "--trace-startup=content,blink.user_timing,accessibility,disabled-by-default-histogram_samples",
                "--trace-startup-format=json",
                "--trace-startup-duration=14",
            ])
            .arg(format!(
                "--trace-startup-file={}",
                dir.join("events.json").display()
            ))
            .arg("--new-window")
            .arg(page)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            h: null_mut(),
            tag,
            dir,
            process,
            started,
            image: canonical,
        })
    }
    unsafe fn ready(&mut self) -> Result<()> {
        let mut tagged = false;
        let mut foreground = false;
        while self.started.elapsed() < Duration::from_secs(18) {
            pump(100);
            let mut h = GetTopWindow(null_mut());
            for _ in 0..512 {
                if h.is_null() {
                    break;
                }
                if IsWindowVisible(h) != 0 && title(h, &self.tag).is_some() {
                    tagged = true;
                    if image_matches(h, &self.image) {
                        self.h = h;
                        if IsIconic(h) != 0 {
                            ShowWindow(h, SW_RESTORE);
                        }
                        if GetForegroundWindow() != h {
                            SetForegroundWindow(h);
                        }
                        pump(250);
                        foreground |= GetForegroundWindow() == h;
                        if self
                            .read()
                            .is_some_and(|m| m.field == 0 && m.units.is_empty())
                        {
                            return Ok(());
                        }
                        break;
                    }
                }
                h = GetWindow(h, GW_HWNDNEXT);
            }
        }
        if !tagged {
            if let Some(status) = self.process.try_wait()? {
                anyhow::bail!("launcher exited before page verification ({status})");
            }
            anyhow::bail!("no visible page with fixture marker");
        }
        ensure!(!self.h.is_null(), "fixture image unverified");
        ensure!(foreground, "verified page never foreground");
        anyhow::bail!("foreground textarea focus or initial value unconfirmed")
    }
    unsafe fn read(&self) -> Option<Mirror> {
        if GetForegroundWindow() != self.h {
            return None;
        }
        title(self.h, &self.tag).filter(|m| m.focused)
    }
    unsafe fn reset(&self, index: usize) -> Result<()> {
        ensure!(self.read().is_some(), "page focus unavailable");
        tap(if index == 0 { VK_1 } else { VK_2 })?;
        for _ in 0..60 {
            pump(20);
            if self
                .read()
                .is_some_and(|m| m.field == index && m.units.is_empty())
            {
                return Ok(());
            }
        }
        anyhow::bail!("field reset unconfirmed")
    }
    unsafe fn bursts(&self, index: usize, mut peer: Option<&mut Peer>) -> Vec<Value> {
        trials::LENGTHS
            .iter()
            .map(|&n| {
                let mut v = evidence(self.reset(index).and_then(|_| {
                    trials::burst(self.h, n, peer.as_deref_mut(), || {
                        self.read().filter(|m| m.field == index).map(|m| m.units)
                    })
                }));
                v["units"] = json!(n);
                if peer.is_none() && v["status"] == "MEASURED" {
                    v["status"] = json!("FAIL");
                }
                v
            })
            .collect()
    }
    unsafe fn f11(&self, peer: Option<&mut Peer>) -> Result<Value> {
        ensure!(self.read().is_some(), "browser foreground");
        let mut r = RECT::default();
        ensure!(GetWindowRect(self.h, &mut r) != 0, "initial rect");
        tap(VK_F11)?;
        pump(1400);
        let sample = trials::fullscreen(self.h, peer);
        if GetForegroundWindow() == self.h {
            tap(VK_F11)?;
            pump(500);
        }
        let mut v = sample?;
        let before = json!([r.left, r.top, r.right, r.bottom]);
        if v["bounds"] == before {
            v["status"] = json!("BLOCKED");
            v["reason"] = json!("F11 transition not confirmed");
        }
        v["before"] = before;
        Ok(v)
    }
}

unsafe fn parents() -> Result<HashMap<u32, u32>> {
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    ensure!(snap != INVALID_HANDLE_VALUE, "process snapshot");
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as _,
        ..Default::default()
    };
    let mut map = HashMap::new();
    let mut ok = Process32FirstW(snap, &mut entry);
    while ok != 0 {
        map.insert(entry.th32ProcessID, entry.th32ParentProcessID);
        ok = Process32NextW(snap, &mut entry);
    }
    CloseHandle(snap);
    ensure!(!map.is_empty(), "empty process snapshot");
    Ok(map)
}
unsafe fn paste(b: &Browser, peer: &mut Peer) -> Result<Value> {
    let old = b
        .read()
        .filter(|m| m.field == 0 && m.units.is_empty())
        .ok_or_else(|| anyhow::anyhow!("textarea not ready"))?;
    let mut info = GUITHREADINFO {
        cbSize: size_of::<GUITHREADINFO>() as _,
        ..Default::default()
    };
    let top = window_pid(b.h);
    ensure!(
        GetGUIThreadInfo(GetWindowThreadProcessId(b.h, null_mut()), &mut info) != 0,
        "focus lookup"
    );
    let focus = window_pid(info.hwndFocus);
    peer.call("offer", 0)?;
    let result = (|| -> Result<_> {
        ensure!(b.read().is_some(), "paste focus");
        tap(VK_6)?;
        pump(100);
        ensure!(b.read().is_some(), "paste foreground");
        let start = Instant::now();
        inject(&[
            key(VK_CONTROL, 0, 0),
            key(86, 0, 0),
            key(86, 0, KEYEVENTF_KEYUP),
            key(VK_CONTROL, 0, KEYEVENTF_KEYUP),
        ])?;
        let mut first = None;
        let mut prev = 0;
        let mut last = None;
        let mut open = vec![];
        let mut polls = 0;
        let mut m;
        loop {
            let opener = GetOpenClipboardWindow();
            polls += 1;
            if !opener.is_null() && opener as usize != prev && open.len() < 100 {
                let t = start.elapsed().as_secs_f64() * 1000.;
                open.push(
                    json!({"pid":window_pid(opener),"ms":t,"interval_ms":last.map(|v:f64|t-v)}),
                );
                last = Some(t);
            }
            prev = opener as usize;
            if polls % 128 != 0 && start.elapsed() < Duration::from_millis(250) {
                std::thread::yield_now();
                continue;
            }
            drain();
            m = b.read().ok_or_else(|| anyhow::anyhow!("lost page"))?;
            if m.units == PASTE.encode_utf16().collect::<Vec<_>>() && first.is_none() {
                first = Some(start.elapsed());
            }
            if first.is_some_and(|t| start.elapsed() - t >= Duration::from_millis(500))
                || start.elapsed() >= Duration::from_secs(4)
            {
                break;
            }
            if start.elapsed() > Duration::from_millis(250) {
                pump(2);
            }
        }
        tap(VK_7)?;
        Ok((m, first, open, polls))
    })();
    let mut data = peer.call("renders", 0)?;
    let (m, first, open, polls) = result?;
    let map = parents()?;
    data["observed_opens"] = json!(open);
    for key in ["events", "observed_opens"] {
        for e in data[key].as_array_mut().unwrap() {
            let pid = e["pid"].as_u64().unwrap_or_default() as u32;
            e["parent_pid"] = json!(map.get(&pid));
            e["to_top"] = json!(relation(&map, pid, top));
            e["to_focus"] = json!(relation(&map, pid, focus));
        }
    }
    let exact = m.units == PASTE.encode_utf16().collect::<Vec<_>>();
    data["top_pid"] = json!(top);
    data["focus_pid"] = json!(focus);
    data["top_parent"] = json!(map.get(&top));
    data["focus_parent"] = json!(map.get(&focus));
    data["title_exact"] = json!(exact);
    data["first_exact_ms"] = json!(first.map(|t| t.as_secs_f64() * 1000.));
    data["dom_pastes"] = json!(m.pastes - old.pastes);
    data["opener_samples"] = json!(polls);
    data["total_read_calls"] =
        json!({"status":"BLOCKED","reason":"cached reads do not require another render"});
    data["status"] = json!(if exact
        && m.pastes == old.pastes + 1
        && data["restored"] == true
        && data["events"][0]["rendered"] == true
    {
        "MEASURED"
    } else {
        "FAIL"
    });
    Ok(data)
}

// Only the three requested properties. Count a separate live region event
// without enumerating descendants or forcing an accessibility tree.
pub unsafe fn properties(root: HWND) -> Result<Value> {
    use windows::Win32::{System::Com::*, UI::Accessibility::*};
    ensure!(GetForegroundWindow() == root, "UIA foreground");
    CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
    let result = (|| -> Result<Value> {
        let client: IUIAutomation = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)?;
        let element = client.GetFocusedElement()?;
        let password = element.CurrentIsPassword()?.as_bool();
        let control = element.CurrentControlType()?.0;
        let rect = element.CurrentBoundingRectangle()?;
        ensure!(GetForegroundWindow() == root, "UIA focus moved");
        Ok(
            json!({"status":"MEASURED","IsPassword":password,"ControlType":control,
            "BoundingRectangle":[rect.left,rect.top,rect.right,rect.bottom]}),
        )
    })();
    CoUninitialize();
    result
}
thread_local! {
    static LIVE:Cell<u32>=const{Cell::new(0)};
    static OBJECTS:Cell<u32>=const{Cell::new(0)};
}
unsafe extern "system" fn live(_: HWINEVENTHOOK, _: u32, _: HWND, _: i32, _: i32, _: u32, _: u32) {
    LIVE.set(LIVE.get() + 1);
}
unsafe extern "system" fn count(
    h: HWND,
    m: u32,
    w: WPARAM,
    l: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    if m == WM_GETOBJECT {
        OBJECTS.set(OBJECTS.get() + 1);
    }
    DefSubclassProc(h, m, w, l)
}
unsafe fn accessible(host: &Host, b: &Browser, peer: &mut Peer) -> Result<Value> {
    ensure!(
        SetWindowSubclass(host.root, Some(count), 32, 0) != 0
            && SetWindowSubclass(host.edit, Some(count), 32, 0) != 0,
        "control counters"
    );
    let hook = SetWinEventHook(
        EVENT_OBJECT_LIVEREGIONCHANGED,
        EVENT_OBJECT_LIVEREGIONCHANGED,
        null_mut(),
        Some(live),
        window_pid(b.h),
        0,
        WINEVENT_OUTOFCONTEXT,
    );
    let update = || -> Result<u32> {
        let before = b.read().ok_or_else(|| anyhow::anyhow!("lost page"))?.live;
        LIVE.set(0);
        tap(VK_3)?;
        pump(800);
        ensure!(
            b.read().is_some_and(|m| m.live == before + 1),
            "live change unconfirmed"
        );
        Ok(LIVE.get())
    };
    let before = update().ok();
    if b.read().is_some() {
        tap(VK_4)?;
        pump(120);
    }
    let pre = OBJECTS.get();
    let observed = if b.read().is_some_and(|m| m.field == 0) {
        evidence(peer.call("uia", b.h as usize))
    } else {
        json!({"status":"BLOCKED","reason":"textarea focus unconfirmed"})
    };
    pump(400);
    if b.read().is_some() {
        tap(VK_5)?;
        pump(120);
    }
    let after = update().ok();
    let calls = OBJECTS.get() - pre;
    if !hook.is_null() {
        UnhookWinEvent(hook);
    }
    Ok(
        json!({"status":if observed["status"]!="MEASURED" || hook.is_null() || before.is_none() || after.is_none() {"BLOCKED"}else{"MEASURED"},
        "focused":observed,"live_hook":!hook.is_null(),"live_events_before":before,"live_events_after":after,
        "untouched_pid":std::process::id(),"wm_getobject":calls,"untouched_zero":calls==0,
        "full_page":{"status":"BLOCKED","reason":"live events alone cannot identify full renderer mode"}}),
    )
}
pub unsafe fn run(host: &Host) -> Result<Value> {
    // Finish fallbacks before the browser's finite trace window starts.
    let mut peer = Peer::open(host);
    let b = match Browser::start().and_then(|mut b| {
        b.ready()?;
        Ok(b)
    }) {
        Ok(b) => b,
        Err(e) => {
            let (identity, exit) = match peer {
                Ok(p) => (p.ids.clone(), Some(p.close().is_ok())),
                Err(err) => (json!({"status":"BLOCKED","reason":err.to_string()}), None),
            };
            return Ok(
                json!({"status":"BLOCKED","reason":e.to_string(),"identity":identity,"clean_exit":exit}),
            );
        }
    };
    let rid = window_rid(b.h).ok();
    let (mut k6, mut k8, identity) = match &mut peer {
        Ok(p) => (
            evidence(paste(&b, p)),
            evidence(b.reset(0).and_then(|_| accessible(host, &b, p))),
            p.ids.clone(),
        ),
        Err(e) => {
            let v = json!({"status":"BLOCKED","reason":e.to_string()});
            (v.clone(), v.clone(), v)
        }
    };
    let textarea = b.bursts(0, None);
    let editable = b.bursts(1, None);
    let medium = peer.as_mut().ok().map(|p| {
        let text = b.bursts(0, Some(p));
        let rich = b.bursts(1, Some(p));
        json!({"textarea":text,"contenteditable":rich})
    });
    let f11 = evidence(b.f11(peer.as_mut().ok()));
    if k6.get("events").is_some() || k8.get("focused").is_some() {
        while b.started.elapsed() < Duration::from_secs(15) {
            pump(100);
        }
        k6["browser_reads"] =
            json!({"status":"BLOCKED","reason":"no named read samples between paste markers"});
        if let Ok(trace) = load_trace(&b) {
            if let Some(events) = trace["traceEvents"].as_array() {
                let top = window_pid(b.h);
                if let Some(reads) = read_trace(events, top) {
                    k6["browser_reads"] = reads;
                }
                if k8.get("focused").is_some() {
                    k8["full_page"]=mode_trace(events,top).unwrap_or_else(
                        |_| json!({"status":"BLOCKED","reason":"missing mode change or timing markers"}));
                }
            }
        }
    }
    let exit = peer.ok().map(|p| p.close().is_ok());
    Ok(
        json!({"identity":identity,"clean_exit":exit,"browser_pid":window_pid(b.h),"browser_rid":rid,
        "sender_rid":window_rid(host.root)?,"K6":k6,"K8":k8,"K9":{"medium":medium,"textarea":textarea,"contenteditable":editable},"K12":f11}),
    )
}
fn load_trace(b: &Browser) -> Result<Value> {
    let path = b.dir.join("events.json");
    ensure!(path.metadata()?.len() <= 64 * 1024 * 1024, "trace size");
    Ok(serde_json::from_reader(std::fs::File::open(path)?)?)
}

// Optional editor. Query the fixture only. Absence of an explicit diagnostic
// in this fresh profile is inconclusive.
pub unsafe fn editor(host: &Host) -> Result<Value> {
    let exe = PathBuf::from(
        std::env::var_os("PROBE_BROWSER").ok_or_else(|| anyhow::anyhow!("editor unavailable"))?,
    );
    let canonical = exe.canonicalize()?;
    let tag = format!(
        "Editor{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    let dir = std::env::temp_dir().join(&tag);
    std::fs::create_dir(&dir)?;
    let page = dir.join(format!("{tag}.txt"));
    std::fs::write(&page, b"test")?;
    let mut peer = Peer::open(host)?;
    let mut child = Command::new(exe)
        .args([
            "--disable-extensions",
            "--new-window",
            "--skip-welcome",
            "--skip-release-notes",
            "--log",
            "trace",
        ])
        .arg("--user-data-dir")
        .arg(&dir)
        .arg(page)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    let mut result = json!({"status":"BLOCKED","reason":"editor window unavailable"});
    while start.elapsed() < Duration::from_secs(18) {
        pump(200);
        let h = GetForegroundWindow();
        let mut buf = [0u16; 512];
        let n = GetWindowTextW(h, buf.as_mut_ptr(), 512);
        if !String::from_utf16_lossy(&buf[..n as usize]).contains(&tag)
            || !image_matches(h, &canonical)
        {
            continue;
        }
        pump(500);
        let before = editor_signals(&dir.join("logs"), 0);
        let properties = evidence(peer.call("uia", h as usize));
        pump(1500);
        let after = editor_signals(&dir.join("logs"), 0);
        result = json!({"status":if after>before && properties["status"]=="MEASURED" {"MEASURED"}else{"BLOCKED"},
            "identity":peer.ids,"target_rid":window_rid(h).ok(),"focused":properties,
            "optimization_log_count_before":before,"optimization_log_count_after":after,
            "signal":"explicit optimization log required"});
        if IsWindow(h) != 0 && image_matches(h, &canonical) {
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
        pump(1000);
        break;
    }
    if child.try_wait()?.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&dir);
    peer.close()?;
    Ok(result)
}
fn editor_signals(path: &std::path::Path, level: u8) -> usize {
    if level > 4 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut count = 0;
    for item in entries.flatten() {
        let Ok(kind) = item.file_type() else {
            continue;
        };
        if kind.is_dir() {
            count += editor_signals(&item.path(), level + 1);
        } else if kind.is_file()
            && item.path().extension().is_some_and(|ext| ext == "log")
            && item.metadata().is_ok_and(|m| m.len() < 8_000_000)
        {
            if let Ok(text) = std::fs::read_to_string(item.path()) {
                count += text
                    .lines()
                    .filter(|line| {
                        line.contains("screenReaderOptimized: true")
                            || line.contains("screen reader mode enabled")
                    })
                    .count();
            }
        }
    }
    count
}
