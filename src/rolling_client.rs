// SPDX-License-Identifier: MIT
//! Rolling checks use the native policy with the same automatic network gate as TUF.
use enzimos_platform::{Error, Result, files, json, process};
use serde_json::Value;
use std::{
    path::Path,
    time::{Duration, Instant},
};

const POLICY: &str = "/usr/lib/enzimos-native/enzimos-policy";

pub fn run(command: &str) -> Result<Value> {
    let (action, automatic) = match command {
        "status" => ("rolling-status", false),
        "check" => ("rolling-check", false),
        "refresh" => ("rolling-check", true),
        _ => return Err(Error("invalid rolling update command".into())),
    };
    let parent = files::directory(Path::new("/usr/lib/enzimos-native"), Some(0))?;
    let image = files::open_relative(&parent, Path::new("enzimos-policy"))?;
    let mut checked = None::<Instant>;
    let output = process::run_pinned_with_checkpoint(
        POLICY,
        &image,
        &["update", action],
        &[],
        Duration::from_secs(1200),
        2 * 1024 * 1024,
        &[],
        &mut || {
            if automatic && checked.is_none_or(|at| at.elapsed() >= Duration::from_secs(5)) {
                crate::refresh_network::observe()?;
                checked = Some(Instant::now());
            }
            Ok(())
        },
    )?;
    if !output.status.success() {
        if let Ok(reply) = json::decode(&output.stdout, 2 * 1024 * 1024)
            && let Some(error) = reply["error"].as_str()
        {
            return Err(Error(enzimos_platform::diagnostic::bounded(error)));
        }
        return Err(Error(process::refusal(POLICY, &output)));
    }
    json::decode(&output.stdout, 2 * 1024 * 1024)
}
