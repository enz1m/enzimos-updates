// SPDX-License-Identifier: MIT
use crate::{channel, package};
use async_trait::async_trait;
use aws_lc_rs::{digest, rand::SystemRandom, signature::Ed25519KeyPair};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, Utc};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use sha2::Digest;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::num::NonZeroU64;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use tough::{
    TargetName,
    editor::{RepositoryEditor, signed::SignedRole},
    key_source::KeySource,
    schema::{KeyHolder, Role, RoleKeys, RoleType, Root, Signed, Targets, Timestamp},
    sign::Sign,
};
use zeroize::Zeroizing;

struct PrivateKey(Zeroizing<Vec<u8>>);
impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey")
    }
}
#[async_trait]
impl KeySource for PrivateKey {
    async fn as_sign(
        &self,
    ) -> std::result::Result<Box<dyn Sign>, Box<dyn std::error::Error + Send + Sync + 'static>>
    {
        // Store PEM for offline tooling and decode to PKCS#8 DER for Tough.
        let text = std::str::from_utf8(&self.0)?;
        let body = text
            .strip_prefix("-----BEGIN PRIVATE KEY-----\n")
            .and_then(|s| s.strip_suffix("-----END PRIVATE KEY-----\n"))
            .ok_or_else(|| Error("unsupported private signing key encoding".into()))?;
        let encoded = Zeroizing::new(body.lines().collect::<String>());
        let der = Zeroizing::new(STANDARD.decode(encoded.as_bytes())?);
        Ok(Box::new(Ed25519KeyPair::from_pkcs8(&der)?))
    }
    async fn write(
        &self,
        _: &str,
        _: &str,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        Err(Box::new(Error("signing keys are read-only".into())))
    }
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
pub(crate) fn current_owner() -> u32 {
    unsafe { libc::geteuid() }
}
pub(crate) fn document<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let body = files::read(path, 5 * 1024 * 1024, Some(current_owner()), true)?;
    let v = json::decode(&body, 5 * 1024 * 1024)?;
    serde_json::from_value(v).map_err(|_| Error("invalid publisher metadata".into()))
}
fn time(days: i64) -> jiff::Timestamp {
    (Utc::now() + Duration::days(days))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        .parse()
        .expect("valid timestamp")
}
fn key_sources(keys: &Path, role: &str) -> Result<Vec<Box<dyn KeySource>>> {
    let directory = keys.join(role);
    let held = files::directory(&directory, Some(current_owner()))?;
    require(
        held.metadata()?.mode() & 0o077 == 0,
        "private signing directory permissions",
    )?;
    let mut paths = std::fs::read_dir(directory)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        if path.extension().is_none_or(|s| s != "pem") {
            continue;
        }
        require(out.len() < 16, "signing role key count bound")?;
        let body = files::read(&path, 65536, Some(current_owner()), true)?;
        require(
            std::fs::symlink_metadata(&path)?.mode() & 0o077 == 0,
            "private signing key permissions",
        )?;
        out.push(Box::new(PrivateKey(Zeroizing::new(body))) as Box<dyn KeySource>);
    }
    require(!out.is_empty(), "signing role unavailable")?;
    Ok(out)
}
pub(crate) fn separate(repo: &Path, keys: &Path) -> Result<()> {
    require(
        repo.is_absolute()
            && keys.is_absolute()
            && !repo.starts_with(keys)
            && !keys.starts_with(repo),
        "public repository and signing keys must be separate",
    )?;
    files::directory(
        repo.parent()
            .ok_or_else(|| Error("missing repository parent".into()))?,
        Some(current_owner()),
    )?;
    files::directory(
        keys.parent()
            .ok_or_else(|| Error("missing signing parent".into()))?,
        Some(current_owner()),
    )?;
    Ok(())
}
fn create_new_directory(path: &Path, mode: u32) -> Result<()> {
    files::create_directory(path, mode, current_owner())?;
    Ok(())
}
async fn generate(path: &Path) -> Result<tough::schema::key::Key> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| Error("signing key generation failed".into()))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| Error("signing key generation failed".into()))?;
    let encoded = Zeroizing::new(STANDARD.encode(pkcs8.as_ref()));
    let mut pem = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    files::atomic(path, pem.as_bytes(), 0o600, Some(current_owner()), false)?;
    Ok(<Ed25519KeyPair as Sign>::tuf_key(&pair))
}
pub async fn init(repo: &Path, keys: &Path) -> Result<Value> {
    separate(repo, keys)?;
    create_new_directory(repo, 0o755)?;
    create_new_directory(keys, 0o700)?;
    files::ensure_directory(&repo.join("metadata"), 0o755, current_owner())?;
    files::ensure_directory(&repo.join("targets"), 0o755, current_owner())?;
    let mut root = Root {
        spec_version: "1.0.31".into(),
        consistent_snapshot: true,
        version: NonZeroU64::new(1).unwrap(),
        expires: time(365),
        keys: HashMap::new(),
        roles: HashMap::new(),
        _extra: HashMap::new(),
    };
    for (role, name, threshold) in [
        (RoleType::Root, "root", 2),
        (RoleType::Targets, "targets", 2),
        (RoleType::Snapshot, "snapshot", 1),
        (RoleType::Timestamp, "timestamp", 1),
    ] {
        create_new_directory(&keys.join(name), 0o700)?;
        let mut ids = Vec::new();
        for index in 0..threshold {
            let key = generate(&keys.join(name).join(format!("{index}.pem"))).await?;
            let id = key
                .key_id()
                .map_err(|_| Error("signing key identity failed".into()))?;
            ids.push(id.clone());
            root.keys.insert(id, key);
        }
        root.roles.insert(
            role,
            RoleKeys {
                keyids: ids,
                threshold: NonZeroU64::new(threshold).unwrap(),
                _extra: HashMap::new(),
            },
        );
    }
    let signed = sign(root.clone(), &root, &key_sources(keys, "root")?).await?;
    public(&repo.join("metadata/1.root.json"), signed.buffer(), false)?;
    public(&repo.join("metadata/root.json"), signed.buffer(), false)?;
    Ok(
        value!({"status":"repository-initialized","root_threshold":2,"targets_threshold":2,"server_has_signing_keys":false}),
    )
}
fn public(path: &Path, body: &[u8], replace: bool) -> Result<()> {
    if !replace
        && let Some(old) = files::read_optional(path, 5 * 1024 * 1024, Some(current_owner()), true)?
    {
        require(old == body, "immutable metadata collision")?;
        return Ok(());
    }
    files::atomic_bounded(
        path,
        body,
        0o644,
        Some(current_owner()),
        replace,
        5 * 1024 * 1024,
    )
}
async fn sign<T: Role + serde::Serialize>(
    role: T,
    root: &Root,
    keys: &[Box<dyn KeySource>],
) -> Result<SignedRole<T>> {
    let signed = SignedRole::new(
        role,
        &KeyHolder::Root(root.clone()),
        keys,
        &SystemRandom::new(),
    )
    .await
    .map_err(|_| Error("publisher signature threshold failed".into()))?;
    root.verify_role(signed.signed())
        .map_err(|_| Error("publisher signature threshold failed".into()))?;
    Ok(signed)
}
pub(crate) fn root(repo: &Path) -> Result<Root> {
    let root: Signed<Root> = document(&repo.join("metadata/root.json"))?;
    root.signed
        .verify_role(&root)
        .map_err(|_| Error("invalid publisher root signatures".into()))?;
    require(
        root.signed.expires > jiff::Timestamp::now()
            && [RoleType::Root, RoleType::Targets].iter().all(|r| {
                root.signed
                    .roles
                    .get(r)
                    .is_some_and(|k| k.threshold.get() >= 2)
            }),
        "publisher root expired or thresholds weakened",
    )?;
    Ok(root.signed)
}
pub(crate) fn version(repo: &Path, root: &Root) -> Result<u64> {
    let path = repo.join("metadata/timestamp.json");
    if !path.exists() {
        return Ok(1);
    }
    let old: Signed<Timestamp> = document(&path)?;
    root.verify_role(&old)
        .map_err(|_| Error("invalid publisher timestamp".into()))?;
    old.signed
        .version
        .get()
        .checked_add(1)
        .ok_or_else(|| Error("publisher version overflow".into()))
}
#[allow(unsafe_code, reason = "Linux syscall ABI (renameat2).")]
pub async fn add_target(
    repo: &Path,
    editor: &mut RepositoryEditor,
    name: &str,
    path: &Path,
) -> Result<(u64, String)> {
    let parent = files::directory(
        path.parent()
            .ok_or_else(|| Error("target parent required".into()))?,
        Some(current_owner()),
    )?;
    let mut source = files::open_relative(
        &parent,
        Path::new(
            path.file_name()
                .ok_or_else(|| Error("target filename required".into()))?,
        ),
    )?;
    let before = source.metadata()?;
    require(
        before.nlink() == 1 && before.len() > 0 && before.len() <= channel::MAX_PACKAGE,
        "target size bound",
    )?;
    let temporary = tempfile::Builder::new()
        .prefix(".publisher-target-")
        .tempdir_in(repo)?;
    let inspected = temporary.path().join("target");
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&inspected)?;
    // Async futures embed locals that survive an await. Keep the streaming
    // buffer on the heap so nested publish futures fit ordinary worker stacks.
    let mut buffer = vec![0; 256 * 1024];
    let mut copied = 0;
    loop {
        let n = source.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        copied += n as u64;
        require(copied <= before.len(), "publisher target changed")?;
        output.write_all(&buffer[..n])?;
    }
    let after = source.metadata()?;
    require(
        copied == before.len()
            && (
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
        "publisher target changed",
    )?;
    output.sync_all()?;
    drop(output);
    let target = tough::schema::Target::from_path(&inspected)
        .await
        .map_err(|_| Error("target inspection failed".into()))?;
    let sha = target
        .hashes
        .sha256
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let target_name = TargetName::new(name).map_err(|_| Error("invalid target name".into()))?;
    require(
        target_name.raw() == name && !name.split('/').any(|p| matches!(p, "" | "." | "..")),
        "invalid target name",
    )?;
    let path = Path::new(name);
    let parent = repo
        .join("targets")
        .join(path.parent().unwrap_or_else(|| Path::new("")));
    files::ensure_directory(&parent, 0o755, current_owner())?;
    let destination = parent.join(format!(
        "{sha}.{}",
        path.file_name().unwrap().to_str().unwrap()
    ));
    if std::fs::symlink_metadata(&destination).is_ok() {
        let directory = files::directory(&parent, Some(current_owner()))?;
        let mut file =
            files::open_relative(&directory, Path::new(destination.file_name().unwrap()))?;
        let (bytes, expected_sha) = enzimos_platform::stream_copy::hash(
            &mut file,
            channel::MAX_PACKAGE,
            Some(current_owner()),
        )?;
        require(
            expected_sha == sha && bytes == target.length,
            "immutable target collision",
        )?;
    } else {
        std::fs::set_permissions(
            &inspected,
            std::os::unix::fs::PermissionsExt::from_mode(0o644),
        )?;
        let a = std::ffi::CString::new(inspected.as_os_str().as_encoded_bytes()).unwrap();
        let b = std::ffi::CString::new(destination.as_os_str().as_encoded_bytes()).unwrap();
        require(
            unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    a.as_ptr(),
                    libc::AT_FDCWD,
                    b.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } == 0,
            "immutable target publication refused",
        )?;
        std::fs::File::open(&parent)?.sync_all()?;
    }
    editor
        .add_target(target_name, target)
        .map_err(|_| Error("target registration failed".into()))?;
    Ok((copied, sha))
}
fn previous_channel(
    repo: &Path,
    signed: &Signed<Targets>,
    channel_name: &str,
) -> Result<Option<Value>> {
    let filename = format!("{channel_name}.json");
    let name = TargetName::new(format!("channels/{filename}"))
        .map_err(|_| Error("invalid previous channel target name".into()))?;
    let Some(target) = signed.signed.targets.get(&name) else {
        return Ok(None);
    };
    let sha = target.hashes.sha256.as_ref();
    let prefix = sha.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let body = files::read(
        &repo
            .join("targets/channels")
            .join(format!("{prefix}.{filename}")),
        channel::MAX_CHANNEL_JSON,
        Some(current_owner()),
        true,
    )?;
    require(
        body.len() as u64 == target.length && sha2::Sha256::digest(&body)[..] == *sha,
        "previous channel differs from signed target",
    )?;
    let cohort = json::decode(&body, channel::MAX_CHANNEL_JSON)?;
    require(
        cohort["channel"] == channel_name,
        "previous channel identity differs",
    )?;
    Ok(Some(cohort))
}

// Preserve the other channel's artifacts and the plugin catalog across publication.
fn superseded_targets(
    repo: &Path,
    previous: &Signed<Targets>,
    channel_name: &str,
) -> Result<Vec<TargetName>> {
    let other = if channel_name == "main" {
        "testing"
    } else {
        "main"
    };
    let mut keep = std::collections::BTreeSet::new();
    if let Some(cohort) = previous_channel(repo, previous, other)? {
        keep.insert(format!("channels/{other}.json"));
        for row in cohort["packages"].as_array().into_iter().flatten() {
            for key in ["target", "signature"] {
                if let Some(target) = row[key].as_str() {
                    keep.insert(target.to_owned());
                }
            }
        }
        if let Some(database) = cohort["database"]["target"].as_str() {
            keep.insert(database.to_owned());
        }
    }
    Ok(previous
        .signed
        .targets
        .keys()
        .filter(|name| !name.raw().starts_with("plugins/") && !keep.contains(name.raw()))
        .cloned()
        .collect())
}
pub async fn publish(
    repo: &Path,
    keys: &Path,
    packages: &Path,
    database: &Path,
    channel_name: &str,
    days: i64,
) -> Result<Value> {
    separate(repo, keys)?;
    require(
        matches!(channel_name, "main" | "testing") && (1..=30).contains(&days),
        "channel/lifetime bound",
    )?;
    let _lock = files::Lock::acquire(&repo.join(".publish.lock"), current_owner())?;
    rotation_guard(repo)?;
    let root = root(repo)?;
    let version = version(repo, &root)?;
    let mut editor = RepositoryEditor::new(repo.join("metadata/root.json"))
        .await
        .map_err(|_| Error("publisher root unavailable".into()))?;
    let mut sequence = 1;
    if repo.join("metadata/targets.json").exists() {
        let previous: Signed<Targets> = document(&repo.join("metadata/targets.json"))?;
        root.verify_role(&previous)
            .map_err(|_| Error("invalid previous targets signatures".into()))?;
        if let Some(cohort) = previous_channel(repo, &previous, channel_name)? {
            sequence = cohort["sequence"]
                .as_u64()
                .filter(|old| *old > 0)
                .and_then(|old| old.checked_add(1))
                .ok_or_else(|| Error("invalid previous channel sequence".into()))?;
        }
        let stale = superseded_targets(repo, &previous, channel_name)?;
        editor
            .targets(previous)
            .map_err(|_| Error("invalid previous targets".into()))?;
        // Retain only referenced signed targets to stay within the client's 5 MiB cap.
        for name in stale {
            editor
                .remove_target(&name)
                .map_err(|_| Error("stale target removal failed".into()))?;
        }
    }
    let mut rows = Vec::new();
    let mut cohort_bytes = 0;
    let mut paths = std::fs::read_dir(packages)?
        .map(|p| p.map(|p| p.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    for archive in paths {
        let name = archive
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| Error("package filename".into()))?;
        if !name.ends_with(".pkg.tar.zst") {
            continue;
        }
        require(
            rows.len() < channel::MAX_PACKAGES && channel::filename(name),
            "package count/name bound",
        )?;
        let original = package::identity(&archive)?;
        require(
            enzimos_policy::package_archive::filename_matches(
                name,
                original["name"].as_str().unwrap(),
                original["version"].as_str().unwrap(),
            ),
            "package filename does not match its inspected identity",
        )?;
        let target_info = tough::schema::Target::from_path(&archive)
            .await
            .map_err(|_| Error("package inspection failed".into()))?;
        let sha = target_info
            .hashes
            .sha256
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let target = format!("packages/{sha}/{name}");
        let (bytes, actual_sha) = add_target(repo, &mut editor, &target, &archive).await?;
        require(sha == actual_sha, "package changed during publishing")?;
        let published = repo
            .join("targets/packages")
            .join(&sha)
            .join(format!("{sha}.{name}"));
        let inspected = package::identity(&published)?;
        require(inspected == original, "published package identity changed")?;
        let signature = archive.with_file_name(format!("{name}.sig"));
        require(
            std::fs::symlink_metadata(&signature)?.len() <= 65536,
            "signature size bound",
        )?;
        let (signature_bytes, _) =
            add_target(repo, &mut editor, &format!("{target}.sig"), &signature).await?;
        cohort_bytes += bytes + signature_bytes;
        require(
            cohort_bytes <= channel::MAX_TOTAL,
            "cohort total byte bound",
        )?;
        rows.push(value!({"name":inspected["name"],"version":inspected["version"],"file":name,"target":target,"signature":format!("{target}.sig"),"bytes":bytes,"sha256":sha}));
    }
    let dbinfo = tough::schema::Target::from_path(database)
        .await
        .map_err(|_| Error("database inspection failed".into()))?;
    let dbsha = dbinfo
        .hashes
        .sha256
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let dbtarget = format!("databases/{dbsha}/verified.db");
    let (dbbytes, actual) = add_target(repo, &mut editor, &dbtarget, database).await?;
    require(actual == dbsha, "database changed during publishing")?;
    require(
        cohort_bytes + dbbytes <= channel::MAX_TOTAL,
        "cohort total byte bound",
    )?;
    let expiry =
        (Utc::now() + Duration::days(days)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let cohort = value!({"schema":1,"channel":channel_name,"architecture":"x86_64","sequence":sequence,"expires":expiry,"packages":rows,"database":{"target":dbtarget,"bytes":dbbytes,"sha256":dbsha}});
    channel::validate(&cohort, channel_name, Utc::now())?;
    package::verify_database(
        &repo
            .join("targets/databases")
            .join(&dbsha)
            .join(format!("{dbsha}.verified.db")),
        cohort["packages"].as_array().unwrap(),
    )?;
    let temp = tempfile::Builder::new()
        .prefix(".publisher-channel-")
        .tempdir_in(repo)?;
    let body = json::canonical(&cohort)?;
    files::atomic_bounded(
        &temp.path().join("channel.json"),
        &body,
        0o600,
        Some(current_owner()),
        false,
        channel::MAX_CHANNEL_JSON,
    )?;
    add_target(
        repo,
        &mut editor,
        &format!("channels/{channel_name}.json"),
        &temp.path().join("channel.json"),
    )
    .await?;
    commit_editor(
        repo,
        keys,
        editor,
        version,
        expiry
            .parse()
            .map_err(|_| Error("invalid publisher expiry".into()))?,
    )
    .await?;
    Ok(
        value!({"status":"channel-published","channel":channel_name,"sequence":sequence,"packages":rows.len(),"expires":expiry}),
    )
}
/// Publish the live release manifest alongside existing repository targets.
///
/// # Errors
///
/// Refuses invalid manifests, stale release sequences or insufficient signing authority.
pub async fn publish_live(
    repo: &Path,
    keys: &Path,
    channel_name: &str,
    path: &Path,
) -> Result<Value> {
    use crate::live_epoch::{LIMIT, epoch_unchanged_or_advances, validate_manifest};
    separate(repo, keys)?;
    require(
        matches!(channel_name, "main" | "testing"),
        "unsupported live channel",
    )?;
    let _lock = files::Lock::acquire(&repo.join(".publish.lock"), current_owner())?;
    rotation_guard(repo)?;
    let root = root(repo)?;
    let version = version(repo, &root)?;
    let body = files::read(path, LIMIT, Some(current_owner()), true)?;
    let manifest = json::decode(&body, LIMIT)?;
    validate_manifest(&manifest)?;
    let expiry = manifest["expires_at"]
        .as_i64()
        .and_then(|n| jiff::Timestamp::from_second(n).ok())
        .ok_or_else(|| Error("invalid live release expiry".into()))?;
    require(
        expiry > jiff::Timestamp::now() && expiry <= time(30),
        "live release expiry outside publication window",
    )?;
    let mut editor = RepositoryEditor::new(repo.join("metadata/root.json"))
        .await
        .map_err(|_| Error("publisher root unavailable".into()))?;
    let name = format!("live/{channel_name}.json");
    let digest = json::sha256(&json::canonical(&manifest)?);
    if repo.join("metadata/targets.json").exists() {
        let previous: Signed<Targets> = document(&repo.join("metadata/targets.json"))?;
        root.verify_role(&previous)
            .map_err(|_| Error("invalid previous targets signatures".into()))?;
        let target_name =
            TargetName::new(name.as_str()).map_err(|_| Error("invalid live target name".into()))?;
        if let Some(target) = previous.signed.targets.get(&target_name) {
            let old_sha = target
                .hashes
                .sha256
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let old = files::read(
                &repo
                    .join("targets/live")
                    .join(format!("{old_sha}.{channel_name}.json")),
                LIMIT,
                Some(current_owner()),
                true,
            )?;
            require(
                old.len() as u64 == target.length && json::sha256(&old) == old_sha,
                "previous live manifest differs from signed target",
            )?;
            let old = json::decode(&old, LIMIT)?;
            validate_manifest(&old)?;
            epoch_unchanged_or_advances(
                &value!({"sequence":old["sequence"],"manifest_sha256":json::sha256(&json::canonical(&old)?)}),
                &value!({"sequence":manifest["sequence"],"manifest_sha256":digest}),
            )?;
        }
        editor
            .targets(previous)
            .map_err(|_| Error("invalid previous targets".into()))?;
    }
    let stage = tempfile::Builder::new()
        .prefix(".live-release-")
        .tempdir_in(repo)?;
    let input = stage.path().join("manifest.json");
    files::atomic_bounded(
        &input,
        &json::canonical(&manifest)?,
        0o600,
        Some(current_owner()),
        false,
        LIMIT,
    )?;
    add_target(repo, &mut editor, &name, &input).await?;
    commit_editor(repo, keys, editor, version, expiry).await?;
    Ok(
        value!({"status":"live-release-published","channel":channel_name,"sequence":manifest["sequence"],
        "manifest_sha256":digest}),
    )
}

pub async fn commit_editor(
    repo: &Path,
    keys: &Path,
    mut editor: RepositoryEditor,
    version: u64,
    expiry: jiff::Timestamp,
) -> Result<()> {
    let expiry = jiff::Timestamp::from_second(expiry.as_second())
        .map_err(|_| Error("invalid publisher expiry".into()))?;
    let version =
        NonZeroU64::new(version).ok_or_else(|| Error("invalid publisher version".into()))?;
    editor
        .targets_version(version)
        .map_err(|_| Error("invalid targets version".into()))?;
    editor
        .targets_expires(expiry)
        .map_err(|_| Error("invalid targets expiry".into()))?;
    editor
        .snapshot_version(version)
        .snapshot_expires(expiry)
        .timestamp_version(version)
        .timestamp_expires(time(1).min(expiry));
    let mut keys_all = Vec::new();
    for role in ["targets", "snapshot", "timestamp"] {
        keys_all.extend(key_sources(keys, role)?);
    }
    let signed = editor
        .sign(&keys_all)
        .await
        .map_err(|_| Error("publisher signature threshold failed".into()))?;
    let temp = tempfile::Builder::new()
        .prefix(".publisher-metadata-")
        .tempdir_in(repo)?;
    signed
        .write(temp.path())
        .await
        .map_err(|_| Error("metadata staging failed".into()))?;
    for role in ["targets", "snapshot"] {
        let name = format!("{version}.{role}.json");
        let body = files::read(
            &temp.path().join(&name),
            5 * 1024 * 1024,
            Some(current_owner()),
            true,
        )?;
        public(&repo.join("metadata").join(name), &body, false)?;
        public(
            &repo.join("metadata").join(format!("{role}.json")),
            &body,
            true,
        )?;
    }
    let body = files::read(
        &temp.path().join("timestamp.json"),
        channel::MAX_JSON,
        Some(current_owner()),
        true,
    )?;
    public(&repo.join("metadata/timestamp.json"), &body, true)
}

/// Renew the timestamp against its signed, versioned snapshot.
///
/// # Errors
/// Returns an error if publication is busy or either document fails verification.
pub async fn renew_timestamp(repo: &Path, keys: &Path) -> Result<Value> {
    separate(repo, keys)?;
    let _lock = files::Lock::acquire(&repo.join(".publish.lock"), current_owner())?;
    rotation_guard(repo)?;
    let root = root(repo)?;
    let old: Signed<Timestamp> = document(&repo.join("metadata/timestamp.json"))?;
    root.verify_role(&old)
        .map_err(|_| Error("invalid publisher timestamp".into()))?;
    let entry = old
        .signed
        .meta
        .get("snapshot.json")
        .ok_or_else(|| Error("publisher timestamp lacks a snapshot".into()))?;
    let body = files::read(
        &repo.join(format!("metadata/{}.snapshot.json", entry.version)),
        5 * 1024 * 1024,
        Some(current_owner()),
        true,
    )?;
    require(
        entry
            .length
            .is_none_or(|length| length == body.len() as u64)
            && entry.hashes.as_ref().is_none_or(|hashes| {
                digest::digest(&digest::SHA256, &body).as_ref() == hashes.sha256.as_ref()
            }),
        "publisher snapshot does not match timestamp",
    )?;
    let snapshot: Signed<tough::schema::Snapshot> =
        serde_json::from_value(json::decode(&body, 5 * 1024 * 1024)?)
            .map_err(|_| Error("invalid publisher snapshot".into()))?;
    require(
        snapshot.signed.version == entry.version,
        "publisher snapshot version does not match timestamp",
    )?;
    root.verify_role(&snapshot)
        .map_err(|_| Error("invalid publisher snapshot".into()))?;
    require(
        snapshot.signed.expires > jiff::Timestamp::now(),
        "expired snapshot requires new release",
    )?;
    let mut timestamp = old.signed;
    timestamp.version = timestamp
        .version
        .checked_add(1)
        .ok_or_else(|| Error("timestamp version overflow".into()))?;
    timestamp.expires = time(1).min(snapshot.signed.expires);
    let version = timestamp.version.get();
    let signed = sign(timestamp, &root, &key_sources(keys, "timestamp")?).await?;
    public(&repo.join("metadata/timestamp.json"), signed.buffer(), true)?;
    Ok(value!({"status":"timestamp-renewed","version":version}))
}

pub(crate) fn rotation_guard(repo: &Path) -> Result<()> {
    let mut count = 0;
    for entry in std::fs::read_dir(repo)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| Error("invalid publisher state".into()))?;
        if name.starts_with(".root-rotation-") && name.ends_with(".json") {
            count += 1;
            require(count <= 128, "root rotation history bound")?;
            let receipt: Value = document(&path)?;
            require(
                receipt["phase"] == "complete",
                "root rotation outcome requires inspection; no replay",
            )?;
        }
    }
    Ok(())
}
#[allow(unsafe_code, reason = "Linux syscall ABI (renameat2).")]
fn rename_new(from: &Path, to: &Path) -> Result<()> {
    let a = std::ffi::CString::new(from.as_os_str().as_encoded_bytes())
        .map_err(|_| Error("invalid key path".into()))?;
    let b = std::ffi::CString::new(to.as_os_str().as_encoded_bytes())
        .map_err(|_| Error("invalid key path".into()))?;
    require(
        unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0,
        "key rotation path already exists",
    )?;
    std::fs::File::open(to.parent().unwrap())?.sync_all()?;
    Ok(())
}
pub async fn rotate_root(repo: &Path, keys: &Path) -> Result<Value> {
    separate(repo, keys)?;
    let _lock = files::Lock::acquire(&repo.join(".publish.lock"), current_owner())?;
    rotation_guard(repo)?;
    let old = root(repo)?;
    let mut fresh = old.clone();
    let version = old
        .version
        .get()
        .checked_add(1)
        .ok_or_else(|| Error("root version overflow".into()))?;
    fresh.version = NonZeroU64::new(version).unwrap();
    fresh.expires = time(365);
    let stage = keys.join(format!("root-next-v{version}"));
    create_new_directory(&stage, 0o700)?;
    let mut ids = Vec::new();
    for index in 0..2 {
        let key = generate(&stage.join(format!("{index}.pem"))).await?;
        let id = key
            .key_id()
            .map_err(|_| Error("root key identity failed".into()))?;
        ids.push(id.clone());
        fresh.keys.insert(id, key);
    }
    let old_role = fresh
        .roles
        .get(&RoleType::Root)
        .ok_or_else(|| Error("root role unavailable".into()))?
        .clone();
    fresh.roles.insert(
        RoleType::Root,
        RoleKeys {
            keyids: ids,
            threshold: NonZeroU64::new(2).unwrap(),
            _extra: HashMap::new(),
        },
    );
    for old_id in old_role.keyids {
        if !fresh.roles.values().any(|r| r.keyids.contains(&old_id)) {
            fresh.keys.remove(&old_id);
        }
    }
    let old_signed = SignedRole::new(
        fresh.clone(),
        &KeyHolder::Root(old.clone()),
        &key_sources(keys, "root")?,
        &SystemRandom::new(),
    )
    .await
    .map_err(|_| Error("old root signing threshold failed".into()))?;
    let fresh_keys = key_sources(keys, &format!("root-next-v{version}"))?;
    let new_signed = sign(fresh.clone(), &fresh, &fresh_keys).await?;
    let signed = new_signed
        .add_old_signatures(old_signed.signed().signatures.clone())
        .map_err(|_| Error("root cross-signing failed".into()))?;
    old.verify_role(signed.signed())
        .map_err(|_| Error("old root signature threshold failed".into()))?;
    fresh
        .verify_role(signed.signed())
        .map_err(|_| Error("new root signature threshold failed".into()))?;
    let receipt_path = repo.join(format!(".root-rotation-{}.json", old.version));
    let mut receipt = value!({"schema":1,"phase":"prepared","from_version":old.version.get(),"version":version,"root_sha256":json::sha256(signed.buffer())});
    files::atomic(
        &receipt_path,
        &json::canonical(&receipt)?,
        0o600,
        Some(current_owner()),
        false,
    )?;
    // Old private keys remain outside the public repository. A prepared receipt
    // prevents publishing or rotating again across any uncertain intermediate state.
    rename_new(
        &keys.join("root"),
        &keys.join(format!("root-v{}", old.version)),
    )?;
    rename_new(&stage, &keys.join("root"))?;
    public(
        &repo.join("metadata").join(format!("{version}.root.json")),
        signed.buffer(),
        false,
    )?;
    public(&repo.join("metadata/root.json"), signed.buffer(), true)?;
    receipt["phase"] = value!("complete");
    files::atomic(
        &receipt_path,
        &json::canonical(&receipt)?,
        0o600,
        Some(current_owner()),
        true,
    )?;
    Ok(value!({"status":"root-rotated","version":version}))
}
