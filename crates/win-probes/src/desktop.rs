use anyhow::{ensure, Result};
use std::{
    cell::Cell,
    ptr::null_mut,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{
        LibraryLoader::GetModuleHandleW, StationsAndDesktops::*, Threading::GetCurrentThreadId,
    },
    UI::{
        Input::KeyboardAndMouse::*,
        Shell::{DefSubclassProc, SetWindowSubclass},
        WindowsAndMessaging::*,
    },
};

pub const TAG: usize = 0x5750_5242;
thread_local! {
    static LOSSES:Cell<u32>=const{Cell::new(0)};
    static MENUS:Cell<u32>=const{Cell::new(0)};
    static SHIFT_CAPS:Cell<u32>=const{Cell::new(0)};
}
pub fn shift_caps() -> u32 {
    SHIFT_CAPS.get()
}
pub fn losses() -> u32 {
    LOSSES.get()
}
pub fn menus() -> u32 {
    MENUS.get()
}
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

unsafe extern "system" fn observe(
    hwnd: HWND,
    msg: u32,
    w: WPARAM,
    l: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    if matches!(msg, WM_KEYDOWN | WM_KEYUP)
        && w == VK_CAPITAL as usize
        && GetKeyState(VK_SHIFT as i32) < 0
        && GetMessageExtraInfo() as usize == TAG
    {
        SHIFT_CAPS.set(shift_caps() + 1);
    }
    if msg == WM_KILLFOCUS || (msg == WM_ACTIVATE && (w & 0xffff) == WA_INACTIVE as usize) {
        LOSSES.set(losses() + 1);
    }
    if msg == WM_SYSCOMMAND && (w as u32 & 0xfff0) == SC_KEYMENU {
        MENUS.set(menus() + 1);
        return 0; // Surface a leaked command without entering a modal menu.
    }
    DefSubclassProc(hwnd, msg, w, l)
}

pub unsafe fn drain() {
    let mut msg = MSG::default();
    while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}
pub unsafe fn pump(ms: u64) {
    let end = Instant::now() + Duration::from_millis(ms);
    loop {
        drain();
        if Instant::now() >= end {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
pub unsafe fn inject(inputs: &[INPUT]) -> Result<()> {
    ensure!(
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<INPUT>() as i32
        ) == inputs.len() as u32,
        "SendInput incomplete"
    );
    Ok(())
}
pub fn key(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: TAG,
            },
        },
    }
}

pub struct Host {
    pub root: HWND,
    pub edit: HWND,
}
impl Drop for Host {
    fn drop(&mut self) {
        unsafe {
            DestroyWindow(self.root);
        }
    }
}
impl Host {
    pub unsafe fn open() -> Result<Self> {
        let desk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        ensure!(!desk.is_null(), "OpenInputDesktop unavailable");
        CloseDesktop(desk);
        let root = CreateWindowExW(
            0,
            wide("STATIC").as_ptr(),
            wide("Probe editor").as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            40,
            40,
            440,
            200,
            null_mut(),
            null_mut(),
            GetModuleHandleW(null_mut()),
            null_mut(),
        );
        ensure!(!root.is_null(), "create editor host");
        let mut host = Self {
            root,
            edit: null_mut(),
        };
        host.edit = host.add_edit(false)?;
        ensure!(
            SetWindowSubclass(root, Some(observe), 1, 0) != 0
                && SetWindowSubclass(host.edit, Some(observe), 1, 0) != 0,
            "focus observers"
        );
        ShowWindow(root, SW_SHOW);
        SetForegroundWindow(root);
        SetFocus(host.edit);
        pump(100);
        host.focused()?;
        LOSSES.set(0);
        MENUS.set(0);
        Ok(host)
    }
    pub unsafe fn add_edit(&self, secret: bool) -> Result<HWND> {
        let flags = ES_AUTOHSCROLL | if secret { ES_PASSWORD } else { 0 };
        let edit = CreateWindowExW(
            0,
            wide("EDIT").as_ptr(),
            wide("").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_BORDER | flags as u32,
            16,
            if secret { 70 } else { 16 },
            385,
            34,
            self.root,
            null_mut(),
            GetModuleHandleW(null_mut()),
            null_mut(),
        );
        ensure!(!edit.is_null(), "create EDIT");
        Ok(edit)
    }
    pub unsafe fn focused(&self) -> Result<(i32, i32)> {
        let mut info = GUITHREADINFO {
            cbSize: size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        ensure!(
            GetForegroundWindow() == self.root
                && GetFocus() == self.edit
                && GetGUIThreadInfo(GetCurrentThreadId(), &mut info) != 0
                && info.hwndCaret == self.edit,
            "editor foreground, focus or caret unavailable"
        );
        Ok((info.rcCaret.left, info.rcCaret.top))
    }
}
