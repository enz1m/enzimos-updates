// SPDX-License-Identifier: MIT
//! Observe the selected daemon without changing the clock or trusting a user marker.
use enzimos_platform::{Result, files, mount_identity, process, require};
use std::{
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    time::Duration,
};

pub(crate) fn synchronized() -> Result<bool> {
    enzimos_policy::operation::root_only()?;
    let path = Path::new("/usr/bin/chronyc");
    let parent = files::directory(Path::new("/usr/bin"), Some(0))?;
    let image = files::open_relative(&parent, Path::new("chronyc"))?;
    let original = files::identity(&image.metadata()?);
    let mount = mount_identity::id(image.as_fd(), true)?;
    require(
        image.metadata()?.uid() == 0 && image.metadata()?.mode() & 0o022 == 0,
        "chrony observer protection",
    )?;
    // One observation, no clock writes. The selected chronyd uses the distro's
    // NTS-only configuration; absent/unsynchronized daemons fail closed.
    let result = process::run_pinned(
        path.to_str().unwrap(),
        &image,
        &[
            "-n",
            "-h",
            "/run/chrony/chronyd.sock",
            "waitsync",
            "1",
            "0.1",
            "0",
            "0.1",
        ],
        &[],
        Duration::from_secs(5),
        65536,
        &[],
    )?;
    let current = files::open_relative(&parent, Path::new("chronyc"))?;
    require(
        files::identity(&current.metadata()?) == original
            && mount_identity::id(current.as_fd(), true)? == mount,
        "chrony observer replaced",
    )?;
    Ok(result.status.success())
}
