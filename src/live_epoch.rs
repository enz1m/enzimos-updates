// SPDX-License-Identifier: MIT
//! Admit one TUF target covering both live enzimOS package repositories.
use crate::client::{Client, target_bytes};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MODE: &str = "/var/lib/enzimos-control/live-update-mode";
const STATE: &str = "/var/lib/enzimos-control/live-update-v1";
const CONFIG: &str = "/etc/enzimos/live-update-tuf.json";
const ROOT: &str = "/etc/enzimos/live-update-root.json";
pub(crate) const LIMIT: usize = 8 * 1024 * 1024;

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    json::string(&v[key])
}

fn filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.+@:=~".contains(&b))
}

fn digest_fields(row: &Value) -> Result<()> {
    for name in ["sha256", "sig_sha256"] {
        enzimos_policy::identity::sha(text(row, name)?)?;
    }
    Ok(())
}

pub(crate) fn validate_manifest(manifest: &Value) -> Result<()> {
    json::fields(manifest, "schema sequence expires_at databases packages")?;
    require(
        manifest["schema"] == 1
            && manifest["sequence"].as_u64().is_some_and(|seq| seq > 0)
            && manifest["expires_at"].is_u64(),
        "invalid live release manifest header",
    )?;
    json::fields(&manifest["databases"], "enzimos enzimos-os")?;
    for name in ["enzimos", "enzimos-os"] {
        let row = &manifest["databases"][name];
        json::fields(row, "sha256 sig_sha256")?;
        digest_fields(row)?;
    }
    let packages = manifest["packages"]
        .as_object()
        .ok_or_else(|| Error("live release package map is missing".into()))?;
    require(packages.len() <= 16384, "live release package count bound")?;
    for (name, row) in packages {
        json::fields(row, "repo filename sha256 sig_sha256")?;
        require(
            filename(name)
                && filename(text(row, "filename")?)
                && matches!(text(row, "repo")?, "enzimos" | "enzimos-os"),
            "invalid live release package identity",
        )?;
        digest_fields(row)?;
    }
    Ok(())
}

pub(crate) fn epoch_unchanged_or_advances(previous: &Value, current: &Value) -> Result<()> {
    let old = previous["sequence"]
        .as_u64()
        .ok_or_else(|| Error("invalid live release watermark".into()))?;
    let new = current["sequence"]
        .as_u64()
        .ok_or_else(|| Error("invalid verified live release sequence".into()))?;
    require(
        new > old || (new == old && previous["manifest_sha256"] == current["manifest_sha256"]),
        "live release sequence rolled back or changed without advancing",
    )
}

fn write(dir: &std::fs::File, name: &str, body: &Value, bound: usize) -> Result<()> {
    files::atomic_relative_retained(
        dir,
        Path::new(name),
        &json::canonical(body)?,
        0o600,
        Some(0),
        true,
        bound,
    )
    .map(drop)
}

/// Refresh authenticated release evidence independently of the running root.
///
/// # Errors
///
/// Refuses a disabled mode, unsafe control storage, trust failure or rollback.
pub async fn refresh() -> Result<Value> {
    enzimos_policy::operation::root_only()?;
    let _lock = enzimos_policy::operation::lock()?;
    let guard = enzimos_policy::storage_runtime::Guard::observe()?;
    require(
        files::read(Path::new(MODE), 64, Some(0), true)? == b"qualification-v1\n",
        "managed live update mode disabled",
    )?;
    require(
        !Path::new("/var/lib/pacman/db.lck").exists(),
        "Pacman transaction already active",
    )?;
    let dir = files::ensure_directory(Path::new(STATE), 0o700, 0)?;
    let config = json::decode(
        &files::read(Path::new(CONFIG), 65536, Some(0), true)?,
        65536,
    )?;
    json::fields(&config, "schema metadata_url targets_url channel lab_http")?;
    require(
        config["schema"] == 1,
        "unknown live TUF configuration schema",
    )?;
    let client = Client::new(
        &Path::new(STATE).join("tuf"),
        Path::new(ROOT),
        text(&config, "metadata_url")?,
        text(&config, "targets_url")?,
        text(&config, "channel")?,
        config["lab_http"].as_bool().unwrap_or_default(),
        0,
        Path::new("/etc/pacman.d/gnupg"),
    )?;

    // A failed refresh can still advance authenticated TUF role versions.
    // Invalidate the previous receipt before observing any newer metadata.
    write(
        &dir,
        "epoch.json",
        &value!({"schema":1,"status":"refreshing"}),
        LIMIT,
    )?;
    let verified = client.repository(Duration::from_secs(120)).await?;
    let repo = &verified.repository;
    let manifest = json::decode(
        &target_bytes(repo, &format!("live/{}.json", client.channel), LIMIT as u64).await?,
        LIMIT,
    )?;
    validate_manifest(&manifest)?;
    let manifest_sha256 = json::sha256(&json::canonical(&manifest)?);
    let watermark = value!({"sequence":manifest["sequence"],"manifest_sha256":manifest_sha256});
    let valid_until = [
        repo.root().signed.expires.as_second(),
        repo.timestamp().signed.expires.as_second(),
        repo.snapshot().signed.expires.as_second(),
        repo.targets().signed.expires.as_second(),
    ]
    .into_iter()
    .filter_map(|s| u64::try_from(s).ok())
    .min()
    .ok_or_else(|| Error("missing release expiry".into()))?
    .min(manifest["expires_at"].as_u64().unwrap_or_default());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error("system clock precedes epoch".into()))?
        .as_secs();
    require(valid_until > now, "live release epoch has expired")?;
    let prior = files::optional_relative(&dir, Path::new("epoch-watermark.json"))?;
    if let Some(prior) = prior {
        let previous = json::decode(&files::read_file(&prior, 4096, Some(0), true)?, 4096)?;
        epoch_unchanged_or_advances(&previous, &watermark)?;
    }
    guard.recheck()?;
    _lock.recheck()?;
    require(
        !Path::new("/var/lib/pacman/db.lck").exists(),
        "Pacman transaction became active",
    )?;
    verified.persist()?;
    write(&dir, "epoch-watermark.json", &watermark, 4096)?;
    write(
        &dir,
        "epoch.json",
        &value!({"schema":1,"verified_at":now,"valid_until":valid_until,
        "manifest_sha256":manifest_sha256,"manifest":manifest}),
        LIMIT,
    )?;
    Ok(
        value!({"schema":1,"sequence":watermark["sequence"],"valid_until":valid_until,
        "manifest_sha256":manifest_sha256}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_sequence_fences_rollback_and_equivocation() {
        let old = value!({"sequence":5,"manifest_sha256":"a"});
        assert!(epoch_unchanged_or_advances(&old, &old).is_ok());
        assert!(
            epoch_unchanged_or_advances(&old, &value!({"sequence":6,"manifest_sha256":"b"}))
                .is_ok()
        );
        assert!(
            epoch_unchanged_or_advances(&old, &value!({"sequence":4,"manifest_sha256":"a"}))
                .is_err()
        );
        assert!(
            epoch_unchanged_or_advances(&old, &value!({"sequence":5,"manifest_sha256":"b"}))
                .is_err()
        );
    }
}
