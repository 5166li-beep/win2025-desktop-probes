use crate::{desktop::*, policy::can_restore};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    ptr::null_mut,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    System::{DataExchange::*, Memory::*, Threading::*},
    UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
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
    let mut token = null_mut();
    ensure!(
        OpenProcessToken(process.0, TOKEN_QUERY, &mut token) != 0,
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

const UNICODE: u32 = 13; // CF_UNICODETEXT
type Snapshot = Option<Vec<u16>>;
struct Lock;
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            CloseClipboard();
        }
    }
}
impl Lock {
    unsafe fn open(root: HWND) -> Result<Self> {
        for _ in 0..30 {
            if OpenClipboard(root) != 0 {
                return Ok(Self);
            }
            pump(10);
        }
        anyhow::bail!("clipboard busy")
    }

    unsafe fn text(&self) -> Result<Snapshot> {
        let mut format = 0;
        let mut empty = true;
        loop {
            SetLastError(0);
            format = EnumClipboardFormats(format);
            if format == 0 {
                ensure!(GetLastError() == 0, "format enumeration");
                break;
            }
            // Refuse to discard anything except text and its synthesized aliases.
            ensure!(
                matches!(format, 1 | 7 | UNICODE | 16),
                "non-text clipboard preserved, test stopped"
            );
            empty = false;
        }
        if empty {
            return Ok(None);
        }
        let h = GetClipboardData(UNICODE);
        ensure!(!h.is_null(), "Unicode clipboard unavailable");
        let len = GlobalSize(h) / 2;
        ensure!((1..=1_048_576).contains(&len), "clipboard size unsupported");
        let ptr = GlobalLock(h).cast::<u16>();
        ensure!(!ptr.is_null(), "clipboard read lock");
        let raw = std::slice::from_raw_parts(ptr, len);
        let data = raw.iter().position(|c| *c == 0).map(|i| raw[..=i].to_vec());
        GlobalUnlock(h);
        ensure!(data.is_some(), "unterminated clipboard");
        Ok(data)
    }

    unsafe fn put(&self, data: &Snapshot) -> Result<()> {
        let Some(data) = data else {
            ensure!(EmptyClipboard() != 0, "clear clipboard");
            return Ok(());
        };
        let h = GlobalAlloc(GMEM_MOVEABLE, data.len() * 2);
        ensure!(!h.is_null(), "clipboard allocation");
        let dst = GlobalLock(h).cast::<u16>();
        if dst.is_null() {
            GlobalFree(h);
            anyhow::bail!("clipboard write lock")
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        GlobalUnlock(h);
        if EmptyClipboard() == 0 || SetClipboardData(UNICODE, h).is_null() {
            GlobalFree(h);
            anyhow::bail!("clipboard write")
        }
        Ok(()) // ownership transferred to Windows
    }
}

struct Trial {
    root: HWND,
    original: Snapshot,
    owned: u32,
    dirty: bool,
}
impl Trial {
    unsafe fn begin(root: HWND) -> Result<Self> {
        let lock = Lock::open(root)?;
        let original = lock.text()?;
        let mut trial = Self {
            root,
            original,
            owned: 0,
            dirty: false,
        };
        if trial.original.is_none() {
            trial.write(lock, &Some(wide("original 🧪")))?;
        } else {
            drop(lock);
            trial.owned = GetClipboardSequenceNumber();
        }
        Ok(trial)
    }
    unsafe fn write(&mut self, lock: Lock, text: &Snapshot) -> Result<()> {
        let result = lock.put(text);
        self.dirty = true;
        result?;
        ensure!(lock.text()? == *text, "clipboard round trip");
        // CloseClipboard() finalizes synthesized formats and bumps the sequence number.
        drop(lock);
        self.owned = GetClipboardSequenceNumber();
        ensure!(self.owned != 0, "clipboard sequence number zero");
        Ok(())
    }
    unsafe fn acquire(&self) -> Result<Lock> {
        let lock = Lock::open(self.root)?;
        ensure!(
            can_restore(self.owned, GetClipboardSequenceNumber()),
            "clipboard changed, left intact"
        );
        Ok(lock)
    }
    unsafe fn restore(&mut self, expected: u32, text: &Snapshot) -> Result<bool> {
        // Compare only after OpenClipboard. A racing writer cannot slip between check and write.
        let lock = Lock::open(self.root)?;
        let now = GetClipboardSequenceNumber();
        if !can_restore(expected, now) {
            return Ok(false);
        }
        self.write(lock, text)?;
        Ok(true)
    }
    unsafe fn finish(&mut self) -> Result<()> {
        let original = self.original.clone();
        ensure!(
            self.restore(self.owned, &original)?,
            "external change preserved"
        );
        self.dirty = false;
        let lock = self.acquire()?;
        ensure!(lock.text()? == original, "original not restored");
        Ok(())
    }
}
impl Drop for Trial {
    fn drop(&mut self) {
        if self.dirty {
            unsafe {
                let _ = self.finish();
            }
        }
    }
}

unsafe fn exercise(root: HWND) -> Result<Value> {
    let mut trial = Trial::begin(root)?;
    let baseline = trial.acquire()?.text()?;
    let transcript = Some(wide("transcript 测试"));
    let simulated = Some(wide("separate edit"));
    trial.write(trial.acquire()?, &transcript)?;
    let seq = trial.owned;
    pump(60);
    ensure!(
        trial.acquire()?.text()? == transcript,
        "transcript not observable"
    );
    ensure!(
        trial.restore(seq, &baseline)? && trial.acquire()?.text()? == baseline,
        "restore mismatch"
    );
    trial.write(trial.acquire()?, &transcript)?;
    let stale = trial.owned;
    // A separate open/write/close cycle simulates a user copy. Track its sequence for cleanup.
    trial.write(trial.acquire()?, &simulated)?;
    let changed = trial.owned;
    ensure!(
        changed != stale
            && !trial.restore(stale, &baseline)?
            && trial.acquire()?.text()? == simulated,
        "stale restore was not rejected"
    );
    trial.finish()?;
    Ok(
        json!({"restored":true,"stale_restore_refused":true,"sequence_changed":true,"final_verified":true}),
    )
}

pub unsafe fn run(host: &Host) -> Result<Value> {
    let mut times = Vec::new();
    let mut rid = None;
    for _ in 0..100 {
        let start = Instant::now();
        let sample = integrity(host.root)?;
        let elapsed = start.elapsed();
        ensure!(
            *rid.get_or_insert(sample) == sample,
            "integrity level changed"
        );
        times.push(elapsed);
        drain();
    }
    times.sort();
    let max = times[99];
    let clip = exercise(host.root)?;
    ensure!(max < Duration::from_millis(50), "IL max {max:?} >= 50ms");
    Ok(
        json!({"integrity_rid":rid,"samples":times.len(),"max_ms":max.as_secs_f64()*1000.0,
        "p95_ms":times[94].as_secs_f64()*1000.0,"clipboard":clip}),
    )
}
