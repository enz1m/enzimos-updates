// SPDX-License-Identifier: MIT
//! Original cohort members remain held across copying and signature verification.
use enzimos_platform::{Result, files, mount_identity, require, stream_copy};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
};
pub(crate) struct Members {
    files: BTreeMap<String, (File, files::FileIdentity)>,
    mount: u64,
}
impl Members {
    pub(crate) fn open(directory: &File, rows: &Value, owner: u32) -> Result<Self> {
        let mount = mount_identity::id(directory.as_fd(), true)?;
        let mut members = BTreeMap::new();
        for (name, row) in rows.as_object().unwrap() {
            let file = stream_copy::open(directory, name)?;
            let identity = files::identity(&file.metadata()?);
            require(
                file.metadata()?.mode() & 0o7777 == 0o600
                    && mount_identity::id(file.as_fd(), true)? == mount,
                "original cohort member protection or mount differs",
            )?;
            require(
                stream_copy::hash_borrowed(&file, crate::channel::MAX_PACKAGE, Some(owner))?
                    == (
                        row["bytes"].as_u64().unwrap(),
                        row["sha256"].as_str().unwrap().into(),
                    ),
                "original cohort member bytes differ",
            )?;
            members.insert(name.clone(), (file, identity));
        }
        let this = Self {
            files: members,
            mount,
        };
        this.recheck(directory)?;
        Ok(this)
    }
    pub(crate) fn get(&self, name: &str) -> Result<&File> {
        self.files.get(name).map(|(file, _)| file).ok_or_else(|| {
            enzimos_platform::Error("cohort member outside retained registry".into())
        })
    }
    pub(crate) fn recheck(&self, directory: &File) -> Result<()> {
        require(
            mount_identity::id(directory.as_fd(), true)? == self.mount,
            "original cohort member directory remounted",
        )?;
        let actual = files::directory_names(directory, 2 * crate::channel::MAX_PACKAGES + 2)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        require(
            actual == self.files.keys().map(std::ffi::OsString::from).collect(),
            "original cohort member set changed",
        )?;
        for (name, (file, identity)) in &self.files {
            let named = stream_copy::open(directory, name)?;
            require(
                files::identity(&file.metadata()?) == *identity
                    && files::identity(&named.metadata()?) == *identity
                    && mount_identity::id(file.as_fd(), true)? == self.mount
                    && mount_identity::id(named.as_fd(), true)? == self.mount,
                "original cohort member inode replaced or modified",
            )?;
        }
        Ok(())
    }
}
