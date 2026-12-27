//! Ordered fallbacks and the evidence required before admitting a desktop peer.
use anyhow::{ensure, Result};
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Safer,
    Shell,
    Linked,
    Lua,
}

impl Route {
    pub fn name(self) -> &'static str {
        match self {
            Self::Safer => "A-safer",
            Self::Shell => "B-shell",
            Self::Linked => "C-linked",
            Self::Lua => "C-lua",
        }
    }
    pub fn as_user(self) -> bool {
        matches!(self, Self::Safer | Self::Lua)
    }
    pub fn api(self) -> &'static str {
        if self.as_user() {
            "CreateProcessAsUserW"
        } else {
            "CreateProcessWithTokenW"
        }
    }
}

pub fn verify_peer(ids: &Value, parent: u32, child: u32, high: u32, medium: u32) -> Result<()> {
    ensure!(
        high == 12288
            && medium == 8192
            && parent != 0
            && child != 0
            && parent != child
            && ids["target_pid"] == parent
            && ids["child_pid"] == child
            && ids["child_integrity_rid"] == medium
            && ids["parent_high_target_rid"] == high,
        "peer identity mismatch"
    );
    Ok(())
}

// A successful process creation alone never ends the search.
pub fn launch<T>(
    mut attempt: impl FnMut(Route, &mut Value) -> Result<T>,
) -> Result<(T, Vec<Value>)> {
    let mut attempts = Vec::new();
    for route in [Route::Safer, Route::Shell, Route::Linked, Route::Lua] {
        let mut row = json!({"path":route.name(),"api":route.api()});
        match attempt(route, &mut row) {
            Ok(peer) => {
                row["status"] = json!("VERIFIED");
                attempts.push(row);
                return Ok((peer, attempts));
            }
            Err(error) => {
                row["status"] = json!("FAILED");
                row["reason"] = json!(error.to_string());
                if let Some(code) = error
                    .downcast_ref::<std::io::Error>()
                    .and_then(|e| e.raw_os_error())
                {
                    row["win32"] = json!(code as u32);
                }
                let restore_failed = row.get("restore_win32").is_some();
                attempts.push(row);
                if restore_failed {
                    break;
                }
            }
        }
    }
    anyhow::bail!("medium launch failed {}", Value::Array(attempts))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_views_must_match() {
        let ids = json!({"target_pid":41,"child_pid":42,"child_integrity_rid":8192,"parent_high_target_rid":12288});
        assert!(verify_peer(&ids, 41, 42, 12288, 8192).is_ok());
        for (parent, child, high, medium) in [
            (41, 42, 8192, 8192),
            (41, 42, 12288, 12288),
            (41, 40, 12288, 8192),
            (40, 42, 12288, 8192),
        ] {
            assert!(verify_peer(&ids, parent, child, high, medium).is_err());
        }
        for field in [
            "target_pid",
            "child_pid",
            "child_integrity_rid",
            "parent_high_target_rid",
        ] {
            let mut wrong = ids.clone();
            wrong[field] = json!(0);
            assert!(verify_peer(&wrong, 41, 42, 12288, 8192).is_err());
        }
    }

    #[test]
    fn ordered_recovery_preserves_errors_and_stops() {
        use anyhow::Context;
        let (route, log) = launch(|r, _| match r {
            Route::Safer => Err(std::io::Error::from_raw_os_error(1314)).context("create"),
            Route::Shell => Err(std::io::Error::from_raw_os_error(5)).context("access"),
            Route::Linked => Ok(r),
            Route::Lua => panic!("unexpected retry"),
        })
        .unwrap();
        assert_eq!(route, Route::Linked);
        assert_eq!(log.len(), 3);
        assert_eq!(log[0]["win32"], 1314);
        assert_eq!(log[1]["win32"], 5);
        assert_eq!(log[2]["status"], "VERIFIED");
    }

    #[test]
    fn all_paths_rejected_without_inventing_system_errors() {
        let error = launch::<()>(|_, _| anyhow::bail!("wrong RID"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("C-lua"));
        assert_eq!(error.matches("wrong RID").count(), 4);
        assert!(!error.contains("win32"));
    }

    #[test]
    fn restoration_failure_stops_fallbacks() {
        let mut calls = 0;
        let result = launch::<()>(|route, row| {
            calls += 1;
            if route == Route::Shell {
                row["restore_win32"] = json!(1300);
            }
            anyhow::bail!("denied")
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
    }
}
