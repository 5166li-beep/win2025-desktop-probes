use crate::{desktop::*, policy::can_restore, uipi::sample_integrity};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    ptr::{null, null_mut},
    sync::mpsc::{channel, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE},
    System::{DataExchange::*, Memory::*},
    UI::WindowsAndMessaging::*,
};

const UNICODE: u32 = 13; // CF_UNICODETEXT
const DIB: u32 = 8; // CF_DIB
const DIB_BYTES: usize = 10 * 1024 * 1024;
const FLAGS: [(&str, u32); 3] = [
    ("ExcludeClipboardContentFromMonitorProcessing", 1),
    ("CanIncludeInClipboardHistory", 0),
    ("CanUploadToCloudClipboard", 0),
];
type Formats = [u32; 3];

#[derive(Clone, PartialEq)]
enum Snapshot {
    Empty,
    Text(Vec<u16>),
    Temporary(Vec<u16>),
    Dib(Vec<u8>),
}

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

    unsafe fn read(&self, ids: Formats, fixture: bool) -> Result<Snapshot> {
        let mut format = 0;
        let (mut text, mut image, mut flags) = (false, false, 0);
        loop {
            SetLastError(0);
            format = EnumClipboardFormats(format);
            if format == 0 {
                ensure!(GetLastError() == 0, "format enumeration");
                break;
            }
            match format {
                1 | 7 | UNICODE | 16 => text = true,
                // Accept synthesized CF_BITMAP and CF_DIBV5 only for our own fixture.
                2 | DIB | 17 if fixture => image = true,
                _ => {
                    let i = ids
                        .iter()
                        .position(|id| *id == format)
                        .filter(|_| fixture)
                        .ok_or_else(|| anyhow::anyhow!("unsupported clipboard format preserved"))?;
                    ensure!(
                        self.bytes(format, 4)? == FLAGS[i].1.to_le_bytes(),
                        "wrong isolation DWORD"
                    );
                    flags |= 1 << i;
                }
            }
        }
        match (text, image, flags) {
            (false, false, 0) => Ok(Snapshot::Empty),
            (false, true, 0) => Ok(Snapshot::Dib(self.bytes(DIB, DIB_BYTES)?)),
            (true, false, 0 | 7) => {
                let bytes = self.bytes(UNICODE, 0)?;
                let mut data = Vec::new();
                for &pair in bytes.as_chunks::<2>().0 {
                    let c = u16::from_le_bytes(pair);
                    data.push(c);
                    if c == 0 {
                        return Ok(if flags == 0 {
                            Snapshot::Text(data)
                        } else {
                            Snapshot::Temporary(data)
                        });
                    }
                }
                anyhow::bail!("unterminated clipboard")
            }
            _ => anyhow::bail!("mixed formats or incomplete isolation"),
        }
    }

    unsafe fn bytes(&self, format: u32, len: usize) -> Result<Vec<u8>> {
        let h = GetClipboardData(format);
        ensure!(!h.is_null(), "missing format {format}");
        let size = GlobalSize(h);
        // GlobalSize can include allocator padding beyond the serialized payload.
        let len = if len == 0 {
            ensure!((2..=2_097_152).contains(&size), "unsupported text size");
            size
        } else {
            ensure!(size >= len, "short format {format}");
            len
        };
        let ptr = GlobalLock(h).cast::<u8>();
        ensure!(!ptr.is_null(), "clipboard read lock");
        let data = std::slice::from_raw_parts(ptr, len).to_vec();
        GlobalUnlock(h);
        Ok(data)
    }

    unsafe fn set(&self, format: u32, data: &[u8]) -> Result<()> {
        let h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, data.len());
        ensure!(!h.is_null(), "clipboard allocation");
        let dst = GlobalLock(h).cast::<u8>();
        if dst.is_null() {
            GlobalFree(h);
            anyhow::bail!("clipboard write lock")
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        GlobalUnlock(h);
        if SetClipboardData(format, h).is_null() {
            GlobalFree(h);
            anyhow::bail!("clipboard write {format}")
        }
        Ok(())
    }

    unsafe fn put(&self, ids: Formats, snapshot: &Snapshot) -> Result<()> {
        if matches!(snapshot, Snapshot::Temporary(_)) {
            // Publish exclusions first, so even a partial write cannot expose unmarked text.
            for (id, (_, value)) in ids.into_iter().zip(FLAGS) {
                self.set(id, &value.to_le_bytes())?;
            }
        }
        match snapshot {
            Snapshot::Empty => Ok(()),
            Snapshot::Dib(bytes) => self.set(DIB, bytes),
            Snapshot::Text(text) | Snapshot::Temporary(text) => self.set(
                UNICODE,
                std::slice::from_raw_parts(text.as_ptr().cast(), size_of_val(text.as_slice())),
            ),
        }
    }
}

struct Trial {
    ids: Formats,
    root: HWND,
    original: Snapshot,
    owned: u32,
    dirty: bool,
}
impl Trial {
    unsafe fn begin(root: HWND) -> Result<Self> {
        let lock = Lock::open(root)?;
        let ids = FLAGS.map(|(name, _)| RegisterClipboardFormatW(wide(name).as_ptr()));
        ensure!(!ids.contains(&0), "register clipboard isolation formats");
        let original = lock.read(ids, false)?;
        let owned = GetClipboardSequenceNumber();
        let mut trial = Self {
            root,
            original,
            ids,
            owned,
            dirty: false,
        };
        if trial.original == Snapshot::Empty {
            let baseline = Snapshot::Text(wide("original 🧪"));
            trial.write(lock, &baseline)?;
            ensure!(trial.read()? == baseline, "initial text mismatch");
        }
        Ok(trial)
    }
    unsafe fn write(&mut self, lock: Lock, text: &Snapshot) -> Result<()> {
        ensure!(EmptyClipboard() != 0, "clear clipboard");
        self.dirty = true;
        let result = lock.put(self.ids, text);
        // CloseClipboard() finalizes synthesized formats and bumps the sequence number.
        drop(lock);
        self.owned = GetClipboardSequenceNumber();
        ensure!(self.owned != 0, "clipboard sequence number zero");
        result
    }
    unsafe fn read(&self) -> Result<Snapshot> {
        self.acquire()?.read(self.ids, true)
    }
    unsafe fn acquire(&self) -> Result<Lock> {
        let lock = Lock::open(self.root)?;
        ensure!(
            can_restore(self.owned, GetClipboardSequenceNumber())
                && (!self.dirty || GetClipboardOwner() == self.root),
            "clipboard changed, left intact"
        );
        Ok(lock)
    }
    unsafe fn restore(&mut self, expected: u32, text: &Snapshot) -> Result<bool> {
        // Compare only after OpenClipboard. A racing writer cannot slip between check and write.
        let lock = Lock::open(self.root)?;
        let now = GetClipboardSequenceNumber();
        if !can_restore(expected, now) || GetClipboardOwner() != self.root {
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
        ensure!(
            lock.read(self.ids, false)? == original,
            "original not restored"
        );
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

fn make_image(width: u32, height: u32) -> Snapshot {
    let pixels_len = width * height * 4;
    let mut data = vec![0u8; 40 + pixels_len as usize];
    let (header, pixels) = data.as_chunks_mut::<4>().0.split_at_mut(10);
    for (chunk, value) in
        header
            .iter_mut()
            .zip([40u32, width, height, (32 << 16) | 1, 0, pixels_len])
    {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    for (i, pixel) in pixels.iter_mut().enumerate() {
        pixel.copy_from_slice(&(i as u32).to_le_bytes());
    }
    Snapshot::Dib(data)
}

unsafe fn sha256(snapshot: &Snapshot) -> Result<String> {
    let Snapshot::Dib(bytes) = snapshot else {
        anyhow::bail!("missing CF_DIB")
    };
    let mut hash = [0u8; 32];
    ensure!(
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            null(),
            0,
            bytes.as_ptr(),
            bytes.len() as u32,
            hash.as_mut_ptr(),
            32
        ) == 0,
        "SHA-256"
    );
    Ok(hash.iter().map(|b| format!("{b:02x}")).collect())
}

unsafe fn paste_and_fence(host: &Host, trial: &Trial, expected: &[u16]) -> Result<()> {
    host.focused()?;
    let mut text = vec![0; expected.len() + 1];
    for _ in 0..5 {
        drop(trial.acquire()?); // Refuse a changed clipboard before each paste attempt.
        SendMessageW(host.edit, WM_PASTE, 0, 0);
        if GetWindowTextW(host.edit, text.as_mut_ptr(), text.len() as i32) > 0 {
            break;
        }
        pump(2); // A concurrent reader can prevent EDIT from opening the clipboard.
    }
    ensure!(text[..expected.len()] == *expected, "EDIT paste mismatch");
    // Same-thread SendMessageTimeout ignores the timeout. Pump the receiver here.
    let edit = host.edit as usize;
    let fence = thread::spawn(move || {
        SendMessageTimeoutW(
            edit as HWND,
            WM_NULL,
            0,
            0,
            SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT,
            120,
            null_mut(),
        )
    });
    while !fence.is_finished() {
        pump(1);
    }
    ensure!(fence.join().unwrap_or(0) != 0, "WM_NULL fence failed");
    Ok(())
}

unsafe fn image_trial(host: &Host, trial: &mut Trial, transcript: &Snapshot) -> Result<Value> {
    let fixture = make_image(2190, 1197);
    trial.write(trial.acquire()?, &fixture)?;
    let saved = trial.read()?;
    ensure!(saved == fixture, "initial DIB mismatch");
    let before = sha256(&saved)?;
    drop(fixture);

    let root = host.root as usize;
    let ids = trial.ids;
    // Start under the writer lock to guarantee at least one collision, then
    // require successful reads of the protected text before allowing restore.
    let (stop, stopped) = channel::<()>();
    let (signal, ready) = channel();
    let (reads, busy, mean_ms) = thread::scope(|scope| -> Result<_> {
        let lock = trial.acquire()?;
        let reader = scope.spawn(move || -> Result<_> {
            let (mut reads, mut busy) = (0, 0);
            let mut first = None;
            let mut last = Instant::now();
            while let Err(RecvTimeoutError::Timeout) =
                stopped.recv_timeout(Duration::from_millis(3))
            {
                if OpenClipboard(null_mut()) == 0 {
                    busy += 1;
                    if busy == 1 {
                        signal.send(())?;
                    }
                    continue;
                }
                let lock = Lock;
                if GetClipboardOwner() as usize == root && IsClipboardFormatAvailable(UNICODE) != 0
                {
                    ensure!(
                        lock.read(ids, true)? == *transcript,
                        "reader saw unprotected text"
                    );
                    reads += 1;
                    last = Instant::now();
                    first.get_or_insert(last);
                    if reads == 5 {
                        signal.send(())?;
                    }
                }
            }
            ensure!(reads >= 5 && busy > 0, "incomplete reader trial");
            Ok((
                reads,
                busy,
                last.duration_since(first.unwrap_or(last)).as_secs_f64() * 1000.0
                    / (reads - 1) as f64,
            ))
        });
        let result = (|| -> Result<()> {
            ready.recv_timeout(Duration::from_secs(1))?;
            trial.write(lock, transcript)?;
            let seq = trial.owned;
            ensure!(trial.read()? == *transcript, "temporary formats");
            ready.recv_timeout(Duration::from_secs(1))?;
            let Snapshot::Temporary(text) = transcript else {
                anyhow::bail!("missing transcript")
            };
            paste_and_fence(host, trial, text)?;
            ensure!(trial.restore(seq, &saved)?, "DIB restore refused");
            Ok(())
        })();
        drop(stop);
        let stats = reader.join().map_err(|_| anyhow::anyhow!("reader panic"))?;
        result?;
        stats
    })?;
    let restored = trial.read()?;
    let after = sha256(&restored)?;
    ensure!(
        restored == saved && after == before,
        "restored DIB mismatch"
    );
    Ok(
        json!({"dib_bytes":DIB_BYTES, "dib_sha256_before":before, "dib_sha256_after":after,
        "byte_equal":true, "isolation_cleared":true, "paste_verified":true, "fence_timeout_ms":120,
        "fence_ok":true, "reader_interval_ms":3, "reader_reads":reads, "reader_busy":busy,"reader_mean_ms":mean_ms}),
    )
}

unsafe fn exercise(host: &Host) -> Result<Value> {
    let mut trial = Trial::begin(host.root)?;
    let baseline = trial.read()?;
    let transcript = Snapshot::Temporary(wide("transcript 测试"));
    let simulated = Snapshot::Text(wide("separate edit"));
    trial.write(trial.acquire()?, &transcript)?;
    let seq = trial.owned;
    pump(60);
    ensure!(trial.read()? == transcript, "transcript not observable");
    ensure!(
        trial.restore(seq, &baseline)? && trial.read()? == baseline,
        "restore mismatch"
    );
    trial.write(trial.acquire()?, &transcript)?;
    ensure!(trial.read()? == transcript, "second temporary write");
    let stale = trial.owned;
    // A separate open/write/close cycle simulates a user copy. Track its sequence for cleanup.
    trial.write(trial.acquire()?, &simulated)?;
    let changed = trial.owned;
    ensure!(
        changed != stale && !trial.restore(stale, &baseline)? && trial.read()? == simulated,
        "stale restore was not rejected"
    );
    let dib = image_trial(host, &mut trial, &transcript)?;
    trial.finish()?;
    Ok(
        json!({"restored":true,"stale_restore_refused":true,"sequence_changed":true,"final_verified":true,
            "isolation":{(FLAGS[0].0):1,(FLAGS[1].0):0,(FLAGS[2].0):0}, "image":dib}),
    )
}

pub unsafe fn run(host: &Host) -> Result<Value> {
    let (rid, times) = sample_integrity(host.root)?;
    let max = times[99];
    let clip = exercise(host)?;
    ensure!(max < Duration::from_millis(50), "IL max {max:?} >= 50ms");
    Ok(
        json!({"integrity_rid":rid,"samples":times.len(),"max_ms":max.as_secs_f64()*1000.0,
        "p95_ms":times[94].as_secs_f64()*1000.0,"clipboard":clip}),
    )
}

pub const PASTE: &str = "Sample314159";
pub struct Delayed(Trial);
impl Delayed {
    pub unsafe fn begin(hwnd: HWND) -> Result<Self> {
        let mut trial = Trial::begin(hwnd)?;
        let lock = trial.acquire()?;
        ensure!(EmptyClipboard() != 0, "clear delayed");
        trial.dirty = true;
        let result = (|| -> Result<()> {
            for (id, (_, value)) in trial.ids.into_iter().zip(FLAGS) {
                lock.set(id, &value.to_le_bytes())?;
            }
            SetClipboardData(UNICODE, null_mut());
            ensure!(
                IsClipboardFormatAvailable(UNICODE) != 0 && GetClipboardOwner() == hwnd,
                "delayed format"
            );
            Ok(())
        })();
        drop(lock);
        trial.owned = GetClipboardSequenceNumber();
        result?;
        Ok(Self(trial))
    }
    pub unsafe fn finish(mut self) -> Result<()> {
        // Rendering can advance the sequence without transferring ownership.
        let lock = Lock::open(self.0.root)?;
        ensure!(
            GetClipboardOwner() == self.0.root,
            "external writer retained"
        );
        self.0.owned = GetClipboardSequenceNumber();
        drop(lock);
        self.0.finish()
    }
}

pub unsafe fn render() -> bool {
    // The reader holds the lock during WM_RENDERFORMAT.
    let text = wide(PASTE);
    let lock = std::mem::ManuallyDrop::new(Lock);
    lock.set(
        UNICODE,
        std::slice::from_raw_parts(text.as_ptr().cast(), text.len() * 2),
    )
    .is_ok()
}

pub unsafe fn read_delayed(host: &Host, owner: HWND) -> Result<bool> {
    let lock = Lock::open(host.root)?;
    ensure!(GetClipboardOwner() == owner, "unexpected owner");
    let expected = wide(PASTE);
    let bytes = lock.bytes(UNICODE, expected.len() * 2)?;
    Ok(bytes == std::slice::from_raw_parts(expected.as_ptr().cast::<u8>(), expected.len() * 2))
}

pub unsafe fn large_dib(host: &Host) -> Result<Value> {
    const BYTES: usize = 40 + 3840 * 2160 * 4;
    let mut trial = Trial::begin(host.root)?;
    let fixture = make_image(3840, 2160);
    trial.write(trial.acquire()?, &fixture)?;
    let read = |trial: &Trial| -> Result<Snapshot> {
        Ok(Snapshot::Dib(trial.acquire()?.bytes(DIB, BYTES)?))
    };
    let saved = read(&trial)?;
    ensure!(saved == fixture, "4K snapshot mismatch");
    let before = sha256(&saved)?;
    trial.write(trial.acquire()?, &Snapshot::Temporary(wide(PASTE)))?;
    ensure!(trial.restore(trial.owned, &saved)?, "4K restore ownership");
    let restored = read(&trial)?;
    let after = sha256(&restored)?;
    let equal = saved == restored && before == after;
    trial.finish()?;
    Ok(
        json!({"status":if equal{"PASS"}else{"FAIL"},"width":3840,"height":2160,"pixel_bytes":BYTES-40,
        "dib_bytes":BYTES,"sha256_before":before,"sha256_after":after,"byte_equal":equal}),
    )
}
