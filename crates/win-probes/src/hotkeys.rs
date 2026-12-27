use crate::{desktop::*, policy::*};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{cell::RefCell, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::*,
    System::{
        LibraryLoader::GetModuleHandleW, SystemInformation::IMAGE_FILE_MACHINE_AMD64, Threading::*,
    },
    UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

struct Trace {
    keys: Keys,
    swallowed: usize,
    passed_caps: usize,
    pair_events: usize,
    pending: bool,
    mask: Vec<bool>,
    early_release: bool,
}
impl Trace {
    fn new(mode: Mode, gr: bool) -> Self {
        Self {
            keys: Keys::new(mode, gr),
            swallowed: 0,
            passed_caps: 0,
            pair_events: 0,
            pending: false,
            mask: vec![],
            early_release: false,
        }
    }
    fn observe(&mut self, vk: u16, down: bool) -> bool {
        let key = match vk {
            VK_RMENU => Key::RightAlt,
            VK_CAPITAL => Key::Caps,
            VK_SHIFT | VK_LSHIFT | VK_RSHIFT => Key::Shift,
            VK_CONTROL | VK_LCONTROL | VK_RCONTROL => Key::Ctrl,
            VK_LWIN | VK_RWIN => Key::Win,
            0xff => {
                self.mask.push(down);
                return false;
            }
            _ => Key::Other,
        };
        if matches!(key, Key::Ctrl | Key::Win) {
            self.pair_events += 1;
            if !down && self.mask != [true, false] {
                self.early_release = true;
            }
        }
        match self.keys.event(key, down) {
            Action::Swallow => {
                self.swallowed += 1;
                true
            }
            Action::Mask => {
                self.pending = true;
                false
            }
            Action::Pass => {
                if key == Key::Caps {
                    self.passed_caps += 1;
                }
                false
            }
        }
    }
}
thread_local! {static TRACE:RefCell<Trace>=RefCell::new(Trace::new(Mode::Alt,false));}

unsafe extern "system" fn hook(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let event = &*(l as *const KBDLLHOOKSTRUCT);
        if event.dwExtraInfo == TAG
            && event.flags & LLKHF_INJECTED != 0
            && !ime_reserved(
                GetKeyboardLayout(0) as u16,
                event.vkCode as u16,
                event.scanCode,
            )
            && TRACE
                .with_borrow_mut(|t| t.observe(event.vkCode as u16, event.flags & LLKHF_UP == 0))
        {
            return 1;
        }
    }
    CallNextHookEx(null_mut(), code, w, l)
}
fn stroke(vk: u16, down: bool) -> INPUT {
    let mut flags = if down { 0 } else { KEYEVENTF_KEYUP };
    if matches!(vk, VK_RMENU | VK_LWIN) {
        flags |= KEYEVENTF_EXTENDEDKEY
    }
    key(vk, 0, flags)
}
unsafe fn tap(vk: u16) -> Result<()> {
    inject(&[stroke(vk, true), stroke(vk, false)])?;
    pump(35);
    Ok(())
}
unsafe fn exercise(host: &Host, gr: bool) -> Result<Value> {
    // Test explicit Alt mode even if automatic mode would protect AltGr.
    host.focused()?;
    tap(VK_RMENU)?;
    ensure!(
        TRACE.with_borrow(|t| t.swallowed) == 2 && menus() == 0,
        "Right Alt leaked or missed"
    );
    host.focused()?;
    TRACE.replace(Trace::new(Mode::Caps, gr));
    let before = GetKeyState(VK_CAPITAL as i32) & 1;
    tap(VK_CAPITAL)?;
    ensure!(
        TRACE.with_borrow(|t| t.swallowed) == 2 && GetKeyState(VK_CAPITAL as i32) & 1 == before,
        "Caps toggled or missed"
    );
    let shifted = inject(&[
        stroke(VK_LSHIFT, true),
        stroke(VK_CAPITAL, true),
        stroke(VK_CAPITAL, false),
        stroke(VK_LSHIFT, false),
    ]);
    pump(40);
    let passed = TRACE.with_borrow(|t| t.passed_caps);
    if GetKeyState(VK_CAPITAL as i32) & 1 != before {
        // Restore only the synthetic toggle, passing Caps through unchanged.
        TRACE.with_borrow_mut(|t| t.keys = Keys::new(Mode::Alt, gr));
        tap(VK_CAPITAL)?;
    }
    shifted?;
    ensure!(
        passed == 2 && shift_caps() == 2 && GetKeyState(VK_CAPITAL as i32) & 1 == before,
        "Shift+Caps passthrough or restore"
    );
    host.focused()?;
    TRACE.replace(Trace::new(Mode::Pair, gr));
    // The driver owns both keys. Wait for hook acknowledgement before either key-up.
    let press = inject(&[stroke(VK_LCONTROL, true), stroke(VK_LWIN, true)]);
    pump(30);
    let requested = TRACE.with_borrow(|t| t.pending);
    let mask = if requested { tap(0xff) } else { Ok(()) };
    let release = inject(&[stroke(VK_LWIN, false), stroke(VK_LCONTROL, false)]);
    pump(180);
    press?;
    mask?;
    release?;
    ensure!(
        requested
            && TRACE
                .with_borrow(|t| t.pair_events == 4 && t.mask == [true, false] && !t.early_release),
        "Ctrl+Win mask order"
    );
    host.focused()?;
    ensure!(menus() == 0 && losses() == 0, "menu or focus loss");
    Ok(
        json!({"alt_swallowed":2,"caps_swallowed":2,"shift_caps_passed":true,"caps_restored":true,
        "mask_before_release":true,"sc_keymenu":menus(),"focus_losses":losses()}),
    )
}

pub unsafe fn run(host: &Host) -> Result<Value> {
    let menu = CreateMenu();
    ensure!(!menu.is_null(), "CreateMenu");
    if AppendMenuW(menu, MF_STRING, 1, wide("&Test").as_ptr()) == 0 || SetMenu(host.root, menu) == 0
    {
        DestroyMenu(menu);
        anyhow::bail!("attach test menu");
    }
    ensure!(DrawMenuBar(host.root) != 0, "DrawMenuBar");
    let (mut process, mut native) = (0, 0);
    ensure!(
        IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) != 0
            && native == IMAGE_FILE_MACHINE_AMD64
            && process == 0,
        "native x64 required: {native:#x}/{process:#x}"
    );
    let layout = GetKeyboardLayout(0);
    ensure!(!layout.is_null(), "layout missing");
    let gr = (0x20u16..=0xfffd)
        .filter(|c| !(0xd800..=0xdfff).contains(c))
        .any(|c| altgr_mapping(VkKeyScanExW(c, layout)));
    let handle = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook), GetModuleHandleW(null_mut()), 0);
    ensure!(!handle.is_null(), "hook installation failed");
    let result = exercise(host, gr);
    ensure!(
        UnhookWindowsHookEx(handle) != 0,
        "UnhookWindowsHookEx failed"
    );
    Ok(
        json!({"nativeMachine":native,"processMachine":process,"layout":layout as usize,
        "altgr_mapping":gr,"auto_right_alt":!gr,"unhooked":true,"events":result?}),
    )
}
