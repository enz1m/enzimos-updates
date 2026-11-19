// SPDX-License-Identifier: MIT
use crate::channel::MAX_PACKAGE;
use enzimos_platform::{Error, Result, files, require};
use serde_json::Value;
use std::path::Path;

pub fn identity(path: &Path) -> Result<Value> {
    let parent = files::directory(
        path.parent()
            .ok_or_else(|| Error("missing package parent".into()))?,
        None,
    )?;
    let file = files::open_relative(
        &parent,
        Path::new(
            path.file_name()
                .ok_or_else(|| Error("missing package filename".into()))?,
        ),
    )?;
    require(file.metadata()?.len() <= MAX_PACKAGE, "package size bound")?;
    enzimos_policy::package_archive::identity(&file)
}

pub fn verify_signature(archive: &Path, signature: &Path, keyring: &Path) -> Result<String> {
    fn opened(path: &Path) -> Result<std::fs::File> {
        let parent = files::directory(
            path.parent()
                .ok_or_else(|| Error("missing signature input parent".into()))?,
            None,
        )?;
        files::open_relative(
            &parent,
            Path::new(
                path.file_name()
                    .ok_or_else(|| Error("missing signature input filename".into()))?,
            ),
        )
    }
    let archive = opened(archive)?;
    let signature = opened(signature)?;
    require(
        archive.metadata()?.len() <= MAX_PACKAGE,
        "package signature input size bound",
    )?;
    enzimos_policy::package_signature::verify(&archive, &signature, keyring)
}
pub fn verify_database(path: &Path, packages: &[Value]) -> Result<()> {
    let parent = files::directory(
        path.parent()
            .ok_or_else(|| Error("missing database parent".into()))?,
        None,
    )?;
    let file = files::open_relative(
        &parent,
        Path::new(
            path.file_name()
                .ok_or_else(|| Error("missing database filename".into()))?,
        ),
    )?;
    require(
        file.metadata()?.len() <= 32 * 1024 * 1024,
        "database archive size bound",
    )?;
    enzimos_policy::package_database::verify(&file, packages)
}
