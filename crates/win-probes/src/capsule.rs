use crate::desktop::*;
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    ptr::null_mut,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Gdi::*, GdiPlus as gp},
    System::{LibraryLoader::GetModuleHandleW, ProcessStatus::*, Threading::GetCurrentProcess},
    UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

thread_local! {
    static DOWN:Cell<u32>=const{Cell::new(0)};
    static UP:Cell<u32>=const{Cell::new(0)};
    static MOUSE_ACTIVATE:Cell<u32>=const{Cell::new(0)};
}
const POS: POINT = POINT { x: 120, y: 145 };
const SIZE_PX: SIZE = SIZE { cx: 200, cy: 56 };
unsafe extern "system" fn window(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if msg == WM_MOUSEACTIVATE {
        MOUSE_ACTIVATE.set(MOUSE_ACTIVATE.get() + 1);
        return MA_NOACTIVATE as isize;
    }
    if matches!(msg, WM_LBUTTONDOWN | WM_LBUTTONUP) && GetMessageExtraInfo() as usize == TAG {
        let x = (l & 65535) as i32;
        let y = ((l >> 16) & 65535) as i32;
        if (x - 172).abs() <= 14 && (y - 28).abs() <= 14 {
            let count = if msg == WM_LBUTTONDOWN { &DOWN } else { &UP };
            count.set(count.get() + 1);
        }
        return 0;
    }
    DefWindowProcW(hwnd, msg, w, l)
}

struct Cleanup<F: Fn()>(F);
impl<F: Fn()> Drop for Cleanup<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

unsafe fn rss_mb() -> Result<f64> {
    let mut mem = PROCESS_MEMORY_COUNTERS::default();
    let cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    mem.cb = cb;
    ensure!(
        GetProcessMemoryInfo(GetCurrentProcess(), &mut mem, cb) != 0 && mem.WorkingSetSize > 0,
        "RSS"
    );
    Ok(mem.WorkingSetSize as f64 / 1_000_000.0)
}

const FRAMES: usize = 100;

unsafe fn render(hwnd: HWND) -> Result<(f64, f64)> {
    let mut times = [Duration::ZERO; FRAMES];
    let working_set;
    let mut token = 0;
    let startup = gp::GdiplusStartupInput {
        GdiplusVersion: 1,
        ..Default::default()
    };
    ensure!(
        gp::GdiplusStartup(&mut token, &startup, null_mut()) == gp::Ok,
        "GDI+ startup"
    );
    let _shutdown = Cleanup(|| {
        gp::GdiplusShutdown(token);
    });
    let screen = GetDC(null_mut());
    ensure!(!screen.is_null(), "screen DC");
    let _release = Cleanup(|| {
        ReleaseDC(null_mut(), screen);
    });
    let dc = CreateCompatibleDC(screen);
    ensure!(!dc.is_null(), "memory DC");
    let _dc = Cleanup(|| {
        DeleteDC(dc);
    });
    let bmp = CreateCompatibleBitmap(screen, SIZE_PX.cx, SIZE_PX.cy);
    ensure!(!bmp.is_null(), "bitmap");
    let _bmp = Cleanup(|| {
        DeleteObject(bmp);
    });
    let saved = SelectObject(dc, bmp);
    ensure!(!saved.is_null(), "bitmap selection");
    let _restore = Cleanup(|| {
        SelectObject(dc, saved);
    });
    {
        let mut g = null_mut();
        ensure!(
            gp::GdipCreateFromHDC(dc, &mut g) == gp::Ok,
            "offscreen graphics"
        );
        let _graphics = Cleanup(|| {
            gp::GdipDeleteGraphics(g);
        });
        let (mut body, mut button) = (null_mut(), null_mut());
        ensure!(
            gp::GdipCreateSolidFill(0xff163047, &mut body) == 0,
            "body brush"
        );
        let _body = Cleanup(|| {
            gp::GdipDeleteBrush(body.cast());
        });
        ensure!(
            gp::GdipCreateSolidFill(0xff47e6bf, &mut button) == 0,
            "button brush"
        );
        let _button = Cleanup(|| {
            gp::GdipDeleteBrush(button.cast());
        });
        // Time offscreen drawing through synchronous completion, excluding setup/presentation.
        for elapsed in &mut times {
            let start = Instant::now();
            ensure!(
                gp::GdipGraphicsClear(g, 0xff000000) == 0
                    && gp::GdipFillEllipseI(g, body.cast(), 0, 0, 56, 56) == 0
                    && gp::GdipFillRectangleI(g, body.cast(), 28, 0, 144, 56) == 0
                    && gp::GdipFillEllipseI(g, body.cast(), 144, 0, 56, 56) == 0
                    && gp::GdipFillEllipseI(g, button.cast(), 156, 12, 32, 32) == 0
                    && gp::GdipFlush(g, gp::FlushIntentionSync) == gp::Ok,
                "capsule drawing"
            );
            *elapsed = start.elapsed();
        }
        working_set = rss_mb()?;
    }
    ensure!(
        UpdateLayeredWindow(
            hwnd,
            screen,
            &POS,
            &SIZE_PX,
            dc,
            &POINT::default(),
            0,
            null_mut(),
            ULW_COLORKEY
        ) != 0,
        "UpdateLayeredWindow"
    );
    times.sort_unstable();
    Ok((
        times[FRAMES * 95 / 100 - 1].as_secs_f64() * 1000.0,
        working_set,
    ))
}

pub fn mouse(flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dwFlags: flags,
                dwExtraInfo: TAG,
                ..Default::default()
            },
        },
    }
}
pub unsafe fn run(host: &Host) -> Result<Value> {
    let before = host.focused()?;
    let (overlay, draw_p95_ms, draw_rss_mb) = overlay()?;
    let hwnd = overlay.0;
    let mut saved = POINT::default();
    ensure!(GetCursorPos(&mut saved) != 0, "cursor snapshot");
    let _cursor = Cleanup(|| {
        SetCursorPos(saved.x, saved.y);
    });
    let pt = POINT {
        x: POS.x + 172,
        y: POS.y + 28,
    };
    ensure!(SetCursorPos(pt.x, pt.y) != 0, "cursor move");
    pump(30);
    let mut samples = vec![];
    for i in 1..=10 {
        ensure!(
            WindowFromPoint(pt) == hwnd && host.focused()? == before,
            "hit test or initial focus {i}"
        );
        inject(&[mouse(MOUSEEVENTF_LEFTDOWN), mouse(MOUSEEVENTF_LEFTUP)])?;
        pump(75);
        let caret = host.focused()?;
        ensure!(
            DOWN.get() == i && UP.get() == i && losses() == 0 && before == caret,
            "click {i}: down {}, up {}, focus losses {}",
            DOWN.get(),
            UP.get(),
            losses()
        );
        samples.push(json!({"click":i,"foreground":GetForegroundWindow() as usize,"focus":GetFocus() as usize,"caret":caret}));
    }
    Ok(
        json!({"clicks":UP.get(),"mouse_activate":MOUSE_ACTIVATE.get(),"losses":losses(),
        "editor":host.root as usize,"edit":host.edit as usize,"initial_caret":before,
        "samples":samples,"rss_mb":rss_mb()?, "draw_rss_mb":draw_rss_mb,
        "renderer":"GDI+", "draw_samples":FRAMES, "draw_p95_ms":draw_p95_ms, "draw_under_1ms":draw_p95_ms < 1.0}),
    )
}

pub struct Overlay(pub HWND);
impl Drop for Overlay {
    fn drop(&mut self) {
        unsafe {
            DestroyWindow(self.0);
        }
    }
}
pub fn hits() -> (u32, u32) {
    (DOWN.get(), UP.get())
}
pub fn point() -> POINT {
    POINT {
        x: POS.x + 172,
        y: POS.y + 28,
    }
}
pub unsafe fn overlay() -> Result<(Overlay, f64, f64)> {
    DOWN.set(0);
    UP.set(0);
    let instance = GetModuleHandleW(null_mut());
    let name = wide("ProbeCapsule");
    let class = WNDCLASSW {
        lpfnWndProc: Some(window),
        hInstance: instance,
        lpszClassName: name.as_ptr(),
        ..Default::default()
    };
    ensure!(RegisterClassW(&class) != 0, "capsule class");
    let flags = WS_EX_LAYERED | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST;
    let hwnd = CreateWindowExW(
        flags,
        name.as_ptr(),
        name.as_ptr(),
        WS_POPUP,
        POS.x,
        POS.y,
        SIZE_PX.cx,
        SIZE_PX.cy,
        null_mut(),
        null_mut(),
        instance,
        null_mut(),
    );
    ensure!(!hwnd.is_null(), "capsule window");
    let overlay = Overlay(hwnd);
    let (draw_p95_ms, draw_rss_mb) = render(hwnd)?;
    ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    let mouse_msg = ((WM_LBUTTONDOWN << 16) | HTCLIENT) as isize;
    ensure!(
        SendMessageW(hwnd, WM_MOUSEACTIVATE, hwnd as usize, mouse_msg) == MA_NOACTIVATE as isize,
        "WM_MOUSEACTIVATE did not return MA_NOACTIVATE"
    );
    MOUSE_ACTIVATE.set(0);
    pump(80);
    ensure!(
        GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & flags == flags,
        "capsule style"
    );
    Ok((overlay, draw_p95_ms, draw_rss_mb))
}
