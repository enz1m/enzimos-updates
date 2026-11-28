// SPDX-License-Identifier: MIT
//! Reuse only bytes which match the current signed TUF target, never prior trust alone.
use crate::{channel, client};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
pub fn cohort_name(name: &str, channel: &str) -> Result<u64> {
    require(matches!(channel, "main" | "testing"), "cache channel")?;
    let prefix = format!("cohort-{channel}-");
    let sequence = name
        .strip_prefix(&prefix)
        .ok_or_else(|| Error("download cache path".into()))?;
    require(
        !sequence.is_empty()
            && !sequence.starts_with('0')
            && sequence.len() <= 20
            && sequence.bytes().all(|b| b.is_ascii_digit()),
        "download cache path",
    )?;
    sequence
        .parse()
        .map_err(|_| Error("download cache sequence".into()))
}
fn filename(s: &str) -> bool {
    s == "verified.db"
        || channel::filename(s)
        || s.strip_suffix(".sig").is_some_and(channel::filename)
}
pub struct Cache {
    directory: Option<PathBuf>,
    owner: u32,
}
impl Cache {
    pub fn load(state: &Path, channel: &str, owner: u32) -> Result<Self> {
        let index = state.join(format!("download-{channel}.json"));
        let directory = match files::read_optional(&index, 8192, Some(owner), true)? {
            None => None,
            Some(body) => {
                let v = json::decode(&body, 8192)?;
                json::fields(&v, "cohort")?;
                let name = v["cohort"]
                    .as_str()
                    .ok_or_else(|| Error("download cache index".into()))?;
                cohort_name(name, channel)?;
                let path = state.join(name).join("packages");
                let held = files::directory(&path, Some(owner))?;
                require(
                    held.metadata()?.uid() == owner && held.metadata()?.mode() & 0o777 == 0o700,
                    "unsafe private cache",
                )?;
                Some(path)
            }
        };
        Ok(Self { directory, owner })
    }
    pub fn copy(&self, name: &str, destination: &Path, size: u64, sha: &[u8]) -> Result<bool> {
        require(
            filename(name) && size > 0 && size <= channel::MAX_PACKAGE && sha.len() == 32,
            "cache target identity",
        )?;
        let Some(directory) = &self.directory else {
            return Ok(false);
        };
        let source = directory.join(name);
        match std::fs::symlink_metadata(&source) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let held = files::directory(directory, Some(self.owner))?;
        let mut input = files::open_relative(&held, Path::new(name))?;
        let before = input.metadata()?;
        require(
            before.uid() == self.owner && before.mode() & 0o077 == 0 && before.nlink() == 1,
            "unsafe cached target",
        )?;
        if before.len() != size {
            return Ok(false);
        }
        let _destination = files::directory(
            destination
                .parent()
                .ok_or_else(|| Error("cache destination parent".into()))?,
            Some(self.owner),
        )?;
        let mut output = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(destination)?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0; 256 * 1024];
        let mut count = 0u64;
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            count = count
                .checked_add(n as u64)
                .ok_or_else(|| Error("cache target growth".into()))?;
            require(count <= size, "cache target growth")?;
            output.write_all(&buffer[..n])?;
            hash.update(&buffer[..n]);
        }
        let after = input.metadata()?;
        require(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
            "cache target changed during copy",
        )?;
        if count != size || hash.finalize().as_slice() != sha {
            drop(output);
            std::fs::remove_file(destination)?;
            return Ok(false);
        }
        output.sync_all()?;
        drop(output);
        let (copied, digest) = client::digest_file(destination)?;
        require(
            copied == size && digest == sha.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "cached target readback mismatch",
        )?;
        Ok(true)
    }
}
fn cohorts(state: &Path, channel: &str) -> Result<Vec<(u64, PathBuf)>> {
    let mut cohorts = Vec::new();
    let mut count = 0;
    for e in std::fs::read_dir(state)? {
        count += 1;
        require(count <= 128, "update cache filesystem bound")?;
        let e = e?;
        let name = e.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| Error("cache filename encoding".into()))?;
        if name.starts_with(&format!("cohort-{channel}-")) {
            cohorts.push((cohort_name(name, channel)?, e.path()));
        }
    }
    cohorts.sort_by_key(|r| std::cmp::Reverse(r.0));
    Ok(cohorts)
}
/// The previous cohort stays until admission of the current one completes: until
/// then the admission receipt, and so the apply worker, still name it.
pub fn retain_two(state: &Path, channel: &str, current: &str, owner: u32) -> Result<()> {
    cohort_name(current, channel)?;
    let held = files::directory(state, Some(owner))?;
    let mount = mount_identity::id(held.as_fd(), true)?;
    let cohorts = cohorts(state, channel)?;
    require(
        cohorts
            .iter()
            .take(2)
            .any(|p| p.1.file_name().is_some_and(|n| n == current)),
        "current cohort would not be retained",
    )?;
    for (_, path) in cohorts.iter().skip(2) {
        retire_completed(path, owner, mount)?;
    }
    held.sync_all()?;
    Ok(())
}
/// Once a cohort is admitted nothing reads older cached cohorts.
pub fn retire_before(state: &Path, channel: &str, admitted: &str, owner: u32) -> Result<()> {
    let sequence = cohort_name(admitted, channel)?;
    let held = files::directory(state, Some(owner))?;
    let mount = mount_identity::id(held.as_fd(), true)?;
    for (n, path) in cohorts(state, channel)? {
        if n < sequence {
            retire_completed(&path, owner, mount)?;
        }
    }
    held.sync_all()?;
    Ok(())
}
fn retire_completed(path: &Path, owner: u32, mount: u64) -> Result<()> {
    let held = files::directory(path, Some(owner))?;
    require(
        held.metadata()?.uid() == owner
            && held.metadata()?.mode() & 0o777 == 0o700
            && mount_identity::id(held.as_fd(), true)? == mount,
        "unsafe cache retirement directory",
    )?;
    let names = std::fs::read_dir(path)?
        .map(|r| r.map(|r| r.file_name()))
        .collect::<std::io::Result<std::collections::BTreeSet<_>>>()?;
    require(
        names
            == std::collections::BTreeSet::from([
                "admission.json".into(),
                "channel.json".into(),
                "packages".into(),
            ]),
        "unknown cached cohort objects",
    )?;
    let admission = json::decode(
        &files::read(
            &path.join("admission.json"),
            channel::MAX_JSON,
            Some(owner),
            true,
        )?,
        channel::MAX_JSON,
    )?;
    json::fields(&admission, "schema files expires_at signature_policy")?;
    require(
        admission["schema"].as_u64() == Some(1)
            && admission["signature_policy"] == "Required TrustedOnly",
        "invalid completed cache admission",
    )?;
    let channel_body = json::decode(
        &files::read(
            &path.join("channel.json"),
            channel::MAX_CHANNEL_JSON,
            Some(owner),
            true,
        )?,
        channel::MAX_CHANNEL_JSON,
    )?;
    let kind = channel_body["channel"]
        .as_str()
        .ok_or_else(|| Error("cache channel identity".into()))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Error("cache cohort identity".into()))?;
    require(
        channel_body["sequence"].as_u64() == Some(cohort_name(name, kind)?),
        "cache channel sequence mismatch",
    )?;
    let expires = channel_body["expires"]
        .as_str()
        .ok_or_else(|| Error("cache channel expiry".into()))?;
    let expiry = chrono::DateTime::parse_from_rfc3339(expires)
        .map_err(|_| Error("cache channel expiry".into()))?
        .with_timezone(&chrono::Utc);
    channel::validate(
        &channel_body,
        kind,
        expiry
            .checked_sub_signed(chrono::Duration::seconds(1))
            .ok_or_else(|| Error("cache expiry bound".into()))?,
    )?;
    require(
        admission["expires_at"] == channel_body["expires"],
        "cache admission expiry mismatch",
    )?;
    let rows = admission["files"]
        .as_object()
        .ok_or_else(|| Error("cache admission files".into()))?;
    require(
        rows.len() <= channel::MAX_COHORT_FILES,
        "cache admission count",
    )?;
    let mut expected = std::collections::BTreeSet::from(["verified.db".to_owned()]);
    require(
        rows.get("verified.db").is_some_and(|r| {
            r["bytes"] == channel_body["database"]["bytes"]
                && r["sha256"] == channel_body["database"]["sha256"]
        }),
        "cache database admission mismatch",
    )?;
    for package in channel_body["packages"].as_array().unwrap() {
        let file = package["file"].as_str().unwrap();
        expected.insert(file.to_owned());
        expected.insert(format!("{file}.sig"));
        require(
            rows.get(file).is_some_and(|r| {
                r["bytes"] == package["bytes"] && r["sha256"] == package["sha256"]
            }),
            "cache package admission mismatch",
        )?;
    }
    require(
        rows.keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            == expected,
        "cache admission file set mismatch",
    )?;
    let packages = path.join("packages");
    let pack = files::directory(&packages, Some(owner))?;
    require(
        mount_identity::id(pack.as_fd(), true)? == mount,
        "cache retirement crossed a mount",
    )?;
    let actual = std::fs::read_dir(&packages)?
        .take(channel::MAX_COHORT_FILES + 1)
        .map(|r| r.map(|r| r.file_name()))
        .collect::<std::io::Result<std::collections::BTreeSet<_>>>()?;
    require(
        actual == rows.keys().map(std::ffi::OsString::from).collect(),
        "cache retirement file set changed",
    )?;
    for (name, row) in rows {
        require(filename(name), "cache retirement filename")?;
        json::fields(row, "bytes sha256")?;
        let file = files::open_relative(&pack, Path::new(name))?;
        require(
            file.metadata()?.uid() == owner
                && file.metadata()?.mode() & 0o077 == 0
                && file.metadata()?.nlink() == 1
                && mount_identity::id(file.as_fd(), true)? == mount,
            "unsafe cached retirement file",
        )?;
        let (bytes, sha) = client::digest_file(&packages.join(name))?;
        require(
            row["bytes"] == bytes && row["sha256"] == sha,
            "cached cohort changed; retain for review",
        )?;
    }
    // Every deletion belongs to this completed, validated cache cohort. Independent
    // admitted state and interrupted downloads are outside this enumeration.
    for name in rows.keys() {
        std::fs::remove_file(packages.join(name))?;
    }
    std::fs::remove_dir(&packages)?;
    std::fs::remove_file(path.join("admission.json"))?;
    std::fs::remove_file(path.join("channel.json"))?;
    std::fs::remove_dir(path)?;
    Ok(())
}
