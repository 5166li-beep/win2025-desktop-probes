mod capsule;
mod clipboard;
mod desktop;
mod hotkeys;
mod observer;
pub use win_probes::policy;
mod privacy;
mod trials;
mod uipi;
mod web;

use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};
use std::env;

#[cfg(feature = "static-opus")]
fn codec() -> Result<Value> {
    use opusic_sys::*;
    unsafe {
        let version = std::ffi::CStr::from_ptr(opus_get_version_string()).to_str()?;
        let mut error = -1;
        let decoder = opus_decoder_create(48000, 1, &mut error);
        ensure!(
            !decoder.is_null() && error == 0,
            "decoder initialization failed"
        );
        opus_decoder_destroy(decoder);
        ensure!(version.starts_with("libopus "), "missing libopus version");
        Ok(json!({"version":version,"decoder":true,"crt_static":cfg!(target_feature="crt-static")}))
    }
}
fn run() -> Result<Value> {
    let mode = env::args().nth(1).unwrap_or_default();
    #[cfg(feature = "static-opus")]
    if mode == "codec" {
        return codec();
    }
    ensure!(
        env::var("WIN_PROBE_DISPOSABLE").as_deref() == Ok("1"),
        "requires an isolated disposable desktop"
    );
    unsafe {
        if mode == "read-fixture" {
            return privacy::read_fixture();
        }
        if mode == "uipi-child" {
            return uipi::child();
        }
        let host = desktop::Host::open()?;
        match mode.as_str() {
            "desktop" => Ok(json!({"input_desktop":true,"foreground":true,"edit_caret":true})),
            "hotkeys" => hotkeys::run(&host),
            "capsule" => capsule::run(&host),
            "privacy" => privacy::run(&host),
            "clipboard" => clipboard::run(&host),
            "cross" => observer::run(&host),
            "native" => trials::native(&host),
            "layouts" => trials::layouts(&host),
            "screen" => trials::screen(&host),
            "dib" => clipboard::large_dib(&host),
            "editor" => web::editor(&host),
            "browser" => web::run(&host),
            "uipi" => uipi::run(&host),
            _ => bail!("unknown probe"),
        }
    }
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(value) => {
            println!("{value}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{}", json!({"error":format!("{e:#}")}));
            std::process::ExitCode::FAILURE
        }
    }
}
