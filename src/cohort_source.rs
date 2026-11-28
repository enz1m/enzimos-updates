// SPDX-License-Identifier: MIT
//! The authenticated cache remains the original protected directory and metadata.
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::Value;
use std::{
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};
pub(crate) struct Source {
    path: PathBuf,
    directory: File,
    directory_shape: Value,
    packages_shape: Value,
    metadata: Vec<(&'static str, File, files::FileIdentity)>,
    pub channel_sha256: String,
}
fn shape(file: &File, owner: u32) -> Result<Value> {
    let m = file.metadata()?;
    require(
        m.is_dir() && m.uid() == owner && m.mode() & 0o7777 == 0o700,
        "private original cohort directory required",
    )?;
    Ok(
        serde_json::json!({"mount":mount_identity::id(file.as_fd(),true)?,"inode":[m.dev(),m.ino(),m.mode(),m.uid(),m.gid()]}),
    )
}
impl Source {
    pub(crate) fn open(path: &Path, owner: u32) -> Result<Self> {
        let directory = files::directory(path, Some(owner))?;
        let directory_shape = shape(&directory, owner)?;
        let mut metadata = Vec::new();
        let mut channel_sha256 = String::new();
        for name in ["channel.json", "admission.json"] {
            let file = files::open_relative(&directory, Path::new(name))?;
            let before = files::identity(&file.metadata()?);
            let bytes = files::read_file(&file, metadata_limit(name), Some(owner), true)?;
            require(
                file.metadata()?.mode() & 0o7777 == 0o600
                    && mount_identity::id(file.as_fd(), true)?
                        == directory_shape["mount"].as_u64().unwrap()
                    && files::identity(&file.metadata()?) == before,
                "cohort metadata protection, mount or stable identity differs",
            )?;
            if name == "channel.json" {
                channel_sha256 = json::sha256(&bytes);
            }
            metadata.push((name, file, before));
        }
        let packages = files::directory_relative(&directory, Path::new("packages"), Some(owner))?;
        let this = Self {
            path: path.into(),
            packages_shape: shape(&packages, owner)?,
            directory,
            directory_shape,
            metadata,
            channel_sha256,
        };
        this.recheck(owner, &packages)?;
        Ok(this)
    }
    pub(crate) fn metadata(&self, name: &str, owner: u32) -> Result<Value> {
        let file = self
            .metadata
            .iter()
            .find(|(n, _, _)| *n == name)
            .ok_or_else(|| Error("cohort metadata outside fixed registry".into()))?;
        let bytes = files::read_file(&file.1, metadata_limit(name), Some(owner), true)?;
        require(
            files::identity(&file.1.metadata()?) == file.2,
            "cohort metadata changed during decode",
        )?;
        json::decode(&bytes, metadata_limit(name))
    }
    pub(crate) fn recheck(&self, owner: u32, packages: &File) -> Result<()> {
        require(
            shape(&self.directory, owner)? == self.directory_shape
                && shape(&files::directory(&self.path, Some(owner))?, owner)?
                    == self.directory_shape
                && shape(packages, owner)? == self.packages_shape
                && shape(
                    &files::directory_relative(
                        &self.directory,
                        Path::new("packages"),
                        Some(owner),
                    )?,
                    owner,
                )? == self.packages_shape
                && self.packages_shape["mount"] == self.directory_shape["mount"],
            "original cohort or package directory replaced or remounted",
        )?;
        let names = files::directory_names(&self.directory, 5)?
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        require(
            names
                == ["channel.json", "admission.json", "packages"]
                    .into_iter()
                    .map(std::ffi::OsString::from)
                    .collect(),
            "cohort root contains an unknown or interrupted member",
        )?;
        for (name, file, identity) in &self.metadata {
            let named = files::open_relative(&self.directory, Path::new(name))?;
            require(
                files::identity(&file.metadata()?) == *identity
                    && files::identity(&named.metadata()?) == *identity
                    && mount_identity::id(file.as_fd(), true)?
                        == self.directory_shape["mount"].as_u64().unwrap()
                    && mount_identity::id(named.as_fd(), true)?
                        == self.directory_shape["mount"].as_u64().unwrap(),
                "original authenticated cohort metadata replaced",
            )?;
        }
        Ok(())
    }
}

fn metadata_limit(name: &str) -> usize {
    if name == "channel.json" {
        crate::channel::MAX_CHANNEL_JSON
    } else {
        crate::channel::MAX_JSON
    }
}
