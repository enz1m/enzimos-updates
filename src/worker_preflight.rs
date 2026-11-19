// SPDX-License-Identifier: MIT
//! Revalidate admission against the current independent authority before mutation.
use crate::{
    admission::{self, VerifiedCohort},
    worker_handoff::Received,
};
use enzimos_platform::{Result, files, json, mount_identity, require};
use enzimos_policy::{
    authority_mount::Authority, control_record, operation, storage_runtime::Guard,
};
use std::{
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
};
fn directory_epoch(file: &File) -> Result<(u64, u64, u32, u32, u32, u64)> {
    let m = file.metadata()?;
    Ok((
        m.dev(),
        m.ino(),
        m.mode(),
        m.uid(),
        m.gid(),
        mount_identity::id(file.as_fd(), true)?,
    ))
}
pub fn verify(context: &Received) -> Result<()> {
    context.recheck()?;
    require(
        context.journal["phase"] == "handed-off",
        "worker preflight requires fresh handoff",
    )?;
    let guard = Guard::observe()?;
    let authority = Authority::observe(&guard)?;
    // Reading all four files also refuses a shadow keybox or incomplete authority.
    let authority_hashes = authority.hashes()?;
    let config_path = Path::new(admission::CONFIG);
    let config_parent = files::directory(config_path.parent().unwrap(), Some(0))?;
    let config_parent_epoch = directory_epoch(&config_parent)?;
    let config_file =
        files::open_relative(&config_parent, Path::new(config_path.file_name().unwrap()))?;
    let config_epoch = files::identity(&config_file.metadata()?);
    let config_mount = mount_identity::id(config_file.as_fd(), true)?;
    let config = files::read_file(&config_file, 65536, Some(0), true)?;
    require(
        config == admission::configuration().as_bytes()
            && json::sha256(&config) == context.request["config_sha256"],
        "worker fixed pacman configuration changed",
    )?;
    let source = Path::new(admission::COHORT);
    let control = files::directory(Path::new(operation::CONTROL), Some(0))?;
    let original_receipt = control_record::Observation::open(
        &control,
        Path::new("update-admission.json"),
        65536,
        mount_identity::id(control.as_fd(), true)?,
    )?;
    let receipt = original_receipt.value()?.clone();
    enzimos_policy::update_admission::validate(&receipt)?;
    let name = receipt["cohort"].as_str().unwrap();
    let channel = if name.starts_with("cohort-main-") {
        "main"
    } else {
        "testing"
    };
    let cache = Path::new(operation::CONTROL).join("updates").join(name);
    let cohort = VerifiedCohort::load(&cache, channel, 0)?;
    let fingerprint = json::fingerprint(&cohort.admission)?;
    let apply = context.apply.document();
    enzimos_policy::update_apply_record::worker_binding(apply, &context.request)?;
    let source_parent = files::directory(source, Some(0))?;
    let source_parent_epoch = directory_epoch(&source_parent)?;
    let source_file = files::open_relative(&source_parent, Path::new("admission.json"))?;
    let source_epoch = files::identity(&source_file.metadata()?);
    let source_mount = mount_identity::id(source_file.as_fd(), true)?;
    let metadata = files::read_file(&source_file, 2 * 1024 * 1024, Some(0), true)?;
    require(
        json::sha256(&metadata) == apply["plan"]["cohort_sha256"],
        "worker admitted metadata differs from original apply plan",
    )?;
    require(
        receipt["schema"].as_u64() == Some(1)
            && receipt["phase"] == "complete"
            && receipt["admission_sha256"] == fingerprint
            && context.request["cohort_sha256"] == fingerprint
            && crate::cache::cohort_name(name, channel)?
                == cohort.channel["sequence"].as_u64().unwrap(),
        "worker requires exact completed admission receipt",
    )?;
    cohort.verify_stage(source, 0, Path::new(enzimos_policy::authority_mount::PATH))?;
    cohort.recheck()?;
    let named_parent = files::directory(config_path.parent().unwrap(), Some(0))?;
    let named_config =
        files::open_relative(&named_parent, Path::new(config_path.file_name().unwrap()))?;
    require(
        directory_epoch(&config_parent)? == config_parent_epoch
            && directory_epoch(&named_parent)? == config_parent_epoch
            && files::identity(&config_file.metadata()?) == config_epoch
            && files::identity(&named_config.metadata()?) == config_epoch
            && mount_identity::id(config_file.as_fd(), true)? == config_mount
            && mount_identity::id(named_config.as_fd(), true)? == config_mount,
        "original worker configuration replaced or covered",
    )?;
    require(
        authority.hashes()? == authority_hashes
            && files::read_file(&config_file, 65536, Some(0), true)? == config,
        "worker preflight inputs changed during verification",
    )?;
    authority.recheck(&guard)?;
    let named_source = files::directory(source, Some(0))?;
    let named_metadata = files::open_relative(&named_source, Path::new("admission.json"))?;
    require(
        directory_epoch(&source_parent)? == source_parent_epoch
            && directory_epoch(&named_source)? == source_parent_epoch
            && files::identity(&source_file.metadata()?) == source_epoch
            && files::identity(&named_metadata.metadata()?) == source_epoch
            && mount_identity::id(source_file.as_fd(), true)? == source_mount
            && mount_identity::id(named_metadata.as_fd(), true)? == source_mount
            && files::read_file(&source_file, 2 * 1024 * 1024, Some(0), true)? == metadata,
        "original admitted metadata replaced or covered",
    )?;
    require(
        files::identity(&config_file.metadata()?) == config_epoch
            && files::identity(&source_file.metadata()?) == source_epoch,
        "worker preflight input changed while reading",
    )?;
    original_receipt.recheck()?;
    require(
        original_receipt.value()? == &receipt,
        "original admission receipt changed during worker preflight",
    )?;
    context.recheck()
}
