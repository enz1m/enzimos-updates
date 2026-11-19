// SPDX-License-Identifier: MIT
//! Automatic refresh requires a connected, unmetered NetworkManager result.
use enzimos_platform::{Error, Result, files, mount_identity, process, require};
use std::{
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    time::Duration,
};
fn open_image(path: &Path) -> Result<std::fs::File> {
    let parent = files::directory(path.parent().unwrap(), Some(0))?;
    files::open_relative(&parent, Path::new(path.file_name().unwrap()))
}
pub fn validate(state: &[u8], metered: &[u8]) -> Result<()> {
    require(
        state.len() <= 65536 && metered.len() <= 65536,
        "network observation bound",
    )?;
    let state = std::str::from_utf8(state).map_err(|_| Error("network state encoding".into()))?;
    let rows = state.lines().collect::<Vec<_>>();
    // `nmcli -g STATE,CONNECTIVITY general`: "connected", "connected (site
    // only)" or "connected (local only)", then the connectivity check. A LAN
    // without internet is still connected: the update origin may be on it.
    let connected = rows.len() == 1
        && rows[0]
            .split_once(':')
            .is_some_and(|(state, connectivity)| {
                matches!(
                    state,
                    "connected" | "connected (site only)" | "connected (local only)"
                ) && matches!(
                    connectivity,
                    "full" | "limited" | "portal" | "none" | "unknown"
                )
            });
    require(connected, "automatic refresh requires a connected network")?;
    let metered =
        std::str::from_utf8(metered).map_err(|_| Error("metered state encoding".into()))?;
    // `nmcli -g GENERAL.STATE,GENERAL.METERED device show` prints one
    // "state\nmetered" block per device, separated by blank lines. Only
    // connected devices matter: unplugged or virtual devices report "unknown".
    let mut connected = 0;
    for (index, block) in metered
        .split("\n\n")
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .enumerate()
    {
        require(index < 256, "metered device observation bound")?;
        let lines = block.lines().collect::<Vec<_>>();
        require(lines.len() == 2, "metered device observation shape")?;
        let (state, value) = (lines[0], lines[1]);
        require(
            !state.chars().chain(value.chars()).any(char::is_control),
            "metered device observation encoding",
        )?;
        if state.starts_with("100 (connected") {
            require(
                matches!(value, "no" | "no (guessed)" | "guess-no"),
                "automatic refresh requires unmetered devices",
            )?;
            connected += 1;
        }
    }
    require(connected > 0, "metered device observation missing")
}
pub fn observe() -> Result<()> {
    enzimos_policy::operation::root_only()?;
    let path = Path::new("/usr/bin/nmcli");
    let image = open_image(path)?;
    let identity = files::identity(&image.metadata()?);
    let mount = mount_identity::id(image.as_fd(), true)?;
    require(
        image.metadata()?.uid() == 0 && image.metadata()?.mode() & 0o022 == 0,
        "fixed nmcli protection",
    )?;
    let mut outputs = Vec::new();
    for arguments in [
        &["-t", "-f", "STATE,CONNECTIVITY", "general"][..],
        &["-g", "GENERAL.STATE,GENERAL.METERED", "device", "show"][..],
    ] {
        require(
            files::identity(&open_image(path)?.metadata()?) == identity
                && mount_identity::id(open_image(path)?.as_fd(), true)? == mount,
            "original network observer replaced",
        )?;
        let result = process::run_pinned(
            "/usr/bin/nmcli",
            &image,
            arguments,
            &[],
            Duration::from_secs(15),
            65536,
            &[],
        )?;
        require(result.status.success(), "fixed network observer refused")?;
        outputs.push(result.stdout);
    }
    require(
        files::identity(&image.metadata()?) == identity
            && files::identity(&open_image(path)?.metadata()?) == identity
            && mount_identity::id(open_image(path)?.as_fd(), true)? == mount,
        "network observer changed during refresh observation",
    )?;
    validate(&outputs[0], &outputs[1])
}
