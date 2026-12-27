//! Pure decisions. No Win32 imports, clocks or external dependencies.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Key {
    RightAlt,
    Caps,
    Shift,
    Ctrl,
    Win,
    Other,
}
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Mode {
    Alt,
    Caps,
    Pair,
}
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Action {
    Pass,
    Swallow,
    Mask,
}

pub struct Keys {
    mode: Mode,
    altgr: bool,
    shift: bool,
    caps_block: Option<bool>,
    ctrl: bool,
    win: bool,
}
impl Keys {
    pub fn new(mode: Mode, altgr: bool) -> Self {
        Self {
            mode,
            altgr,
            shift: false,
            caps_block: None,
            ctrl: false,
            win: false,
        }
    }

    pub fn event(&mut self, key: Key, down: bool) -> Action {
        use Action::*;
        use Key::*;
        match (self.mode, key) {
            (Mode::Alt, RightAlt) if !self.altgr => Swallow,
            (Mode::Caps, Shift) => {
                self.shift = down;
                Pass
            }
            (Mode::Caps, Caps) => {
                // Keep the initial decision through repeat and out-of-order Shift up.
                let blocked = if down {
                    *self.caps_block.get_or_insert(!self.shift)
                } else {
                    self.caps_block.take().unwrap_or(false)
                };
                if blocked {
                    Swallow
                } else {
                    Pass
                }
            }
            (Mode::Pair, Ctrl | Win) => {
                let paired = self.ctrl && self.win;
                if key == Ctrl {
                    self.ctrl = down
                } else {
                    self.win = down
                }
                if !paired && self.ctrl && self.win {
                    Mask
                } else {
                    Pass
                }
            }
            _ => Pass,
        }
    }
}

// The JIS Eisu key shares scan 0x3A with Caps Lock on other layouts.
// VK_OEM_ATTN / VK_DBE_ALPHANUMERIC and VK_HANGUL / VK_KANA are IME keys.
pub fn ime_reserved(lang_id: u16, vk: u16, scan: u32) -> bool {
    matches!(vk, 0xf0 | 0x15) || (lang_id & 0x03ff == 0x11 && scan == 0x3a)
}

/// One guard per hands-free tap. Only fresh ordinary key downs count.
#[derive(Default)]
pub enum PostTapGuard {
    #[default]
    Armed,
    OneKey,
    Closed,
}
impl PostTapGuard {
    pub fn cancel(&mut self, elapsed_ms: u64, ordinary_down: bool, speech: bool) -> bool {
        if speech || elapsed_ms > 350 {
            *self = Self::Closed;
        } else if ordinary_down {
            match self {
                Self::Armed => *self = Self::OneKey,
                Self::OneKey => {
                    *self = Self::Closed;
                    return true;
                }
                Self::Closed => {}
            }
        }
        false
    }
}

pub fn altgr_mapping(vk: i16) -> bool {
    vk != -1 && (vk >> 8) & 6 == 6
}
pub fn blocked(style: bool, uia: Option<bool>, process: &str, title: &str) -> bool {
    blocked_with_list(
        style,
        uia,
        process,
        title,
        &[
            "protected-editor.exe",
            "private-field.exe",
            "secure-entry.exe",
        ],
    )
}
pub fn blocked_with_list(
    style: bool,
    uia: Option<bool>,
    process: &str,
    title: &str,
    list: &[&str],
) -> bool {
    let title = title.to_lowercase();
    style
        || uia != Some(false)
        || list.iter().any(|n| process.eq_ignore_ascii_case(n))
        || ["password", "passphrase", "密码", "パスワード", "senha"]
            .iter()
            .any(|s| title.contains(*s))
}
pub fn can_restore(owned: u32, now: u32) -> bool {
    owned != 0 && owned == now
}

#[cfg(test)]
mod tests {
    use super::{Action::*, Key::*, *};
    #[test]
    fn post_tap_typing_burst() {
        let mut guard = PostTapGuard::default();
        assert!(!guard.cancel(0, true, false));
        assert!(!guard.cancel(200, false, false)); // modifier, release or repeat
        assert!(guard.cancel(350, true, false));
        assert!(!guard.cancel(350, true, false)); // only once
        let mut late = PostTapGuard::default();
        assert!(!late.cancel(100, true, false));
        assert!(!late.cancel(351, true, false));
        let mut voiced = PostTapGuard::default();
        assert!(!voiced.cancel(10, true, false));
        assert!(!voiced.cancel(20, false, true));
        assert!(!voiced.cancel(30, true, false));
        assert!(!voiced.cancel(40, true, false));
    }
    #[test]
    fn ime_keys_pass_through() {
        assert!(ime_reserved(0x0411, 0x14, 0x3a)); // JIS reported as Caps
        assert!(ime_reserved(0x0411, 0xf0, 0));
        assert!(ime_reserved(0x0412, 0x15, 0x72));
        assert!(!ime_reserved(0x0409, 0x14, 0x3a));
        assert!(!ime_reserved(0x0411, 0xa5, 0x38));
    }
    #[test]
    fn layouts() {
        assert!(!altgr_mapping(-1));
        assert!(!altgr_mapping(0x241));
        assert!(altgr_mapping(0x641));
        assert!(altgr_mapping(0x741));
        for gr in [true, false] {
            let mut k = Keys::new(Mode::Alt, gr);
            for down in [true, true, false] {
                assert_eq!(k.event(RightAlt, down), if gr { Pass } else { Swallow });
            }
            assert_eq!(k.event(Other, true), Pass);
        }
    }
    #[test]
    fn caps_cycles() {
        let mut k = Keys::new(Mode::Caps, false);
        assert_eq!(k.event(Caps, false), Pass);
        for shifted in [false, true] {
            assert_eq!(k.event(Shift, shifted), Pass);
            let want = if shifted { Pass } else { Swallow };
            assert_eq!(k.event(Caps, true), want);
            k.event(Shift, !shifted);
            assert_eq!(k.event(Caps, true), want);
            assert_eq!(k.event(Caps, false), want);
        }
    }
    #[test]
    fn pair_permutations() {
        for (a, b) in [(Win, Ctrl), (Ctrl, Win)] {
            for (c, d) in [(Win, Ctrl), (Ctrl, Win)] {
                let mut k = Keys::new(Mode::Pair, false);
                assert_eq!(k.event(a, true), Pass);
                assert_eq!(k.event(b, true), Mask);
                assert_eq!(k.event(b, true), Pass);
                assert_eq!(k.event(Other, true), Pass);
                assert_eq!(k.event(c, false), Pass);
                assert_eq!(k.event(c, true), Mask);
                assert_eq!(k.event(c, false), Pass);
                assert_eq!(k.event(d, false), Pass);
            }
        }
    }
    #[test]
    fn four_signals_and_timeout() {
        assert!(!blocked(false, Some(false), "app.exe", "Edit"));
        assert!(blocked(true, Some(false), "", ""));
        assert!(blocked(false, Some(true), "", ""));
        assert!(blocked(false, None, "", ""));
        assert!(blocked(false, Some(false), "Private-Field.EXE", ""));
        assert!(blocked(false, Some(false), "", "Enter PASSWORD"));
    }
    #[test]
    fn sequence_guard() {
        assert!(can_restore(42, 42));
        assert!(!can_restore(42, 43));
        assert!(!can_restore(0, 0));
    }
}
