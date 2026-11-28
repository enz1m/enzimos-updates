// SPDX-License-Identifier: MIT
use crate::{
    channel, package,
    transport::{Fetcher, origin},
};
use chrono::Utc;
use enzimos_platform::{Error, Result, files, json, require};
use futures_util::StreamExt;
use serde_json::{Value, json as value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tough::{Repository, RepositoryLoader, TargetName};
use url::Url;

pub struct Client {
    pub state: PathBuf,
    root: Vec<u8>,
    metadata_url: Url,
    targets_url: Url,
    pub channel: String,
    lab: bool,
    owner: u32,
    pub keyring: PathBuf,
    /// Private synchronization fixture for explicit lab clients; production queries chrony.
    pub time_synced: PathBuf,
}
pub struct VerifiedRepository {
    pub repository: Repository,
    cache: tempfile::TempDir,
    destination: PathBuf,
    owner: u32,
}
impl VerifiedRepository {
    pub fn persist(&self) -> Result<()> {
        persist_metadata(self.cache.path(), &self.destination, self.owner, true)
    }
}
fn persist_metadata(source: &Path, destination: &Path, owner: u32, time: bool) -> Result<()> {
    for entry in std::fs::read_dir(source)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| Error("invalid TUF cache filename".into()))?;
        if name == "latest_known_time.json" && !time {
            continue;
        }
        require(
            matches!(
                name,
                "root.json"
                    | "timestamp.json"
                    | "snapshot.json"
                    | "targets.json"
                    | "latest_known_time.json"
            ),
            "unknown TUF cache needs review",
        )?;
        let body = protected_read(&path, owner, 5 * 1024 * 1024)?;
        let v = json::decode(&body, 5 * 1024 * 1024)?;
        if name == "root.json" {
            thresholds(&v)?;
        }
        files::atomic_bounded(
            &destination.join(name),
            &body,
            0o600,
            Some(owner),
            true,
            5 * 1024 * 1024,
        )?;
    }
    // tough deletes timestamp/snapshot (and targets) when their keys rotate;
    // mirror that, or an old fast-forwarded file comes back on the next run.
    for name in ["timestamp.json", "snapshot.json", "targets.json"] {
        if !source.join(name).exists() && std::fs::symlink_metadata(destination.join(name)).is_ok()
        {
            std::fs::remove_file(destination.join(name))?;
        }
    }
    Ok(())
}
/// Remove staging left by an interrupted refresh or download (SIGKILL, power
/// loss): they are only ever created under the state lock, which we hold.
fn sweep_interrupted(state: &Path, owner: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for entry in std::fs::read_dir(state)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(name.starts_with(".tuf-refresh-") || name.starts_with("download-")) {
            continue;
        }
        let m = std::fs::symlink_metadata(entry.path())?;
        if m.is_dir() && m.uid() == owner {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}
fn protected_read(path: &Path, owner: u32, limit: usize) -> Result<Vec<u8>> {
    files::read(path, limit, Some(owner), true)
}
fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut body = json::canonical(v)?;
    body.push(b'\n');
    Ok(body)
}
pub(crate) fn digest_file(path: &Path) -> Result<(u64, String)> {
    let parent = files::directory(
        path.parent()
            .ok_or_else(|| Error("missing cohort parent".into()))?,
        None,
    )?;
    let mut file = files::open_relative(
        &parent,
        Path::new(
            path.file_name()
                .ok_or_else(|| Error("missing cohort filename".into()))?,
        ),
    )?;
    let before = file.metadata()?;
    require(
        before.nlink() == 1 && before.len() <= channel::MAX_PACKAGE,
        "unsafe cohort file",
    )?;
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut buffer = [0; 256 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        require(count <= channel::MAX_PACKAGE, "cohort file growth")?;
        hash.update(&buffer[..n]);
    }
    let after = file.metadata()?;
    require(
        count == before.len()
            && (
                before.ino(),
                before.len(),
                before.mtime_nsec(),
                before.ctime_nsec(),
                before.mtime(),
                before.ctime(),
            ) == (
                after.ino(),
                after.len(),
                after.mtime_nsec(),
                after.ctime_nsec(),
                after.mtime(),
                after.ctime(),
            ),
        "cohort file changed during hashing",
    )?;
    Ok((count, format!("{:x}", hash.finalize())))
}
fn thresholds(root: &Value) -> Result<()> {
    require(
        root["signed"]["_type"] == "root",
        "invalid reviewed TUF root",
    )?;
    for role in ["root", "targets"] {
        require(
            root["signed"]["roles"][role]["threshold"]
                .as_u64()
                .is_some_and(|n| n >= 2),
            "TUF signature thresholds weakened",
        )?;
    }
    Ok(())
}
impl Client {
    pub fn new(
        state: &Path,
        root: &Path,
        metadata: &str,
        targets: &str,
        channel: &str,
        lab: bool,
        owner: u32,
        keyring: &Path,
    ) -> Result<Self> {
        require(matches!(channel, "main" | "testing"), "unsupported channel")?;
        files::ensure_directory(state, 0o700, owner)?;
        let root_owner = std::fs::symlink_metadata(root)?.uid();
        require(
            root_owner == 0 || root_owner == owner,
            "reviewed root owner",
        )?;
        let root = protected_read(root, root_owner, channel::MAX_JSON)?;
        thresholds(&json::decode(&root, channel::MAX_JSON)?)?;
        origin(metadata, lab)?;
        origin(targets, lab)?;
        let url = |s: &str| {
            Url::parse(&(s.trim_end_matches('/').to_owned() + "/"))
                .map_err(|_| Error("invalid update URL".into()))
        };
        Ok(Self {
            state: state.to_owned(),
            root,
            metadata_url: url(metadata)?,
            targets_url: url(targets)?,
            channel: channel.into(),
            lab,
            owner,
            keyring: keyring.to_owned(),
            time_synced: "/run/systemd/timesync/synchronized".into(),
        })
    }
    fn time_ahead(&self, latest: &Value) -> bool {
        let Some(time) = latest
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        else {
            return false;
        };
        time > Utc::now() + chrono::Duration::minutes(5)
            && if self.lab {
                std::fs::symlink_metadata(&self.time_synced)
                    .is_ok_and(|m| m.is_file() && m.uid() == self.owner && m.mode() & 0o022 == 0)
            } else {
                crate::refresh_clock::synchronized().unwrap_or(false)
            }
    }
    fn binding(&self) -> Value {
        value!({"schema":1,"root_sha256":json::sha256(&self.root),"metadata_url":self.metadata_url.as_str(),"targets_url":self.targets_url.as_str()})
    }
    pub async fn repository(&self, budget: Duration) -> Result<VerifiedRepository> {
        let binding = self.state.join("repository.json");
        let previous = files::read_optional(&binding, channel::MAX_JSON, Some(self.owner), true)?;
        if let Some(body) = &previous {
            require(
                json::decode(body, channel::MAX_JSON)? == self.binding(),
                "update repository changed; reenroll explicitly",
            )?;
        }
        let metadata = self.state.join("metadata");
        files::ensure_directory(&metadata, 0o700, self.owner)?;
        let stage = tempfile::Builder::new()
            .prefix(".tuf-refresh-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.state)?;
        for entry in std::fs::read_dir(&metadata)? {
            let path = entry?.path();
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| Error("invalid TUF cache filename".into()))?;
            require(
                matches!(
                    name,
                    "root.json"
                        | "timestamp.json"
                        | "snapshot.json"
                        | "targets.json"
                        | "latest_known_time.json"
                ),
                "unknown TUF cache needs review",
            )?;
            let body = protected_read(&path, self.owner, 5 * 1024 * 1024)?;
            let v = json::decode(&body, 5 * 1024 * 1024)?;
            if name == "latest_known_time.json" && self.time_ahead(&v) {
                // A clock that was once ahead and is now NTP-corrected would otherwise
                // fail every refresh; metadata versions still refuse rollback.
                eprintln!("enzimos-updates: dropping future TUF latest known time {v}");
                continue;
            }
            files::atomic_bounded(
                &stage.path().join(name),
                &body,
                0o600,
                Some(self.owner),
                false,
                5 * 1024 * 1024,
            )?;
        }
        let root = files::read_optional(
            &metadata.join("root.json"),
            channel::MAX_JSON,
            Some(self.owner),
            true,
        )?
        .unwrap_or_else(|| self.root.clone());
        thresholds(&json::decode(&root, channel::MAX_JSON)?)?;
        let fetcher = Fetcher::new(
            &[self.metadata_url.as_str(), self.targets_url.as_str()],
            self.lab,
            budget,
        )?;
        let loaded =
            RepositoryLoader::new(&root, self.metadata_url.clone(), self.targets_url.clone())
                .transport(fetcher)
                .datastore(stage.path())
                .limits(tough::Limits {
                    max_root_updates: 32,
                    max_root_size: channel::MAX_JSON as u64,
                    max_targets_size: 5 * 1024 * 1024,
                    max_timestamp_size: channel::MAX_JSON as u64,
                    max_snapshot_size: channel::MAX_JSON as u64,
                })
                .load()
                .await;
        // Tough persists each verified role even when a later role fails. Commit
        // those observations durably so a failed refresh cannot reset rollback history.
        // The sampled time is kept only from a successful load.
        persist_metadata(stage.path(), &metadata, self.owner, loaded.is_ok())?;
        if previous.is_none() {
            files::atomic(
                &binding,
                &encode(&self.binding())?,
                0o600,
                Some(self.owner),
                false,
            )?;
        }
        let repo = loaded.map_err(|e| Error(format!("TUF repository verification failed: {e}")))?;
        Ok(VerifiedRepository {
            repository: repo,
            cache: stage,
            destination: metadata,
            owner: self.owner,
        })
    }
    pub async fn refresh(&self, download: bool) -> Result<Value> {
        self.refresh_checked(download, &|| Ok(())).await
    }
    pub async fn refresh_checked(
        &self,
        download: bool,
        check: &(dyn Fn() -> Result<()> + Send + Sync),
    ) -> Result<Value> {
        check()?;
        let _lock = files::Lock::acquire(&self.state.join("lock"), self.owner)?;
        sweep_interrupted(&self.state, self.owner)?;
        let repo = self.repository(Duration::from_secs(1800)).await?;
        let result = self
            .refresh_repository(&repo.repository, download, check)
            .await;
        repo.persist()?;
        result
    }
    /// The recorded download of these exact channel bytes is still published. Only
    /// current signing authority is rechecked here: admission and the worker rehash.
    fn unchanged(&self, old: &Value, body: &[u8], cohort: &Value, download: bool) -> Result<bool> {
        crate::client_status::validate(old, &self.channel)?;
        let path = self.state.join(old["cohort"].as_str().unwrap());
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
            Ok(m) if !m.is_dir() => return Ok(false),
            Ok(_) => {}
        }
        files::directory(&path, Some(self.owner))?;
        if protected_read(
            &path.join("channel.json"),
            self.owner,
            channel::MAX_CHANNEL_JSON,
        )? != body
        {
            return Ok(false);
        }
        if download {
            for row in cohort["packages"].as_array().unwrap() {
                let file = row["file"].as_str().unwrap();
                let archive = path.join("packages").join(file);
                package::verify_signature(
                    &archive,
                    &archive.with_file_name(format!("{file}.sig")),
                    &self.keyring,
                )?;
            }
        }
        Ok(true)
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (renameat2).")]
    async fn refresh_repository(
        &self,
        repo: &Repository,
        download: bool,
        check: &(dyn Fn() -> Result<()> + Send + Sync),
    ) -> Result<Value> {
        check()?;
        let target = format!("channels/{}.json", self.channel);
        let body = target_bytes(repo, &target, channel::MAX_CHANNEL_JSON as u64).await?;
        let cohort = json::decode(&body, channel::MAX_CHANNEL_JSON)?;
        channel::validate(&cohort, &self.channel, Utc::now())?;
        let digest = json::sha256(&body);
        let previous = self.state.join(format!("status-{}.json", self.channel));
        if let Some(old) =
            files::read_optional(&previous, channel::MAX_JSON, Some(self.owner), true)?
        {
            let old = json::decode(&old, channel::MAX_JSON)?;
            let seq = cohort["sequence"].as_u64().unwrap();
            let previous = old["sequence"]
                .as_u64()
                .ok_or_else(|| Error("invalid channel history".into()))?;
            require(
                seq >= previous && (seq != previous || old["channel_sha256"] == digest),
                "channel sequence rollback or changed without sequence",
            )?;
            if old["downloaded"] == true
                && seq == previous
                && self.unchanged(&old, &body, &cohort, download)?
            {
                return Ok(old);
            }
        }
        let packages = cohort["packages"].as_array().unwrap();
        let mut status = value!({"schema":1,"channel":self.channel,"sequence":cohort["sequence"],"expires":cohort["expires"],"channel_sha256":digest,"packages":packages.len(),"downloaded":false});
        if download {
            let name = format!("cohort-{}-{}", self.channel, cohort["sequence"]);
            // Verified targets survive failed or interrupted attempts here (never swept);
            // they are reused only after matching the current signed length and hash.
            let partial = self.state.join(format!("partial-{}", self.channel));
            let held = files::ensure_directory(&partial, 0o700, self.owner)?;
            require(
                held.metadata()?.uid() == self.owner && held.metadata()?.mode() & 0o777 == 0o700,
                "unsafe partial download directory",
            )?;
            let mut targets = Vec::new();
            for row in packages {
                let file = row["file"].as_str().unwrap();
                targets.push(target_info(
                    repo,
                    row["target"].as_str().unwrap(),
                    file.into(),
                    row["bytes"].as_u64().unwrap(),
                    Some(row["sha256"].as_str().unwrap()),
                )?);
                targets.push(target_info(
                    repo,
                    row["signature"].as_str().unwrap(),
                    format!("{file}.sig"),
                    65536,
                    None,
                )?);
            }
            let db = &cohort["database"];
            targets.push(target_info(
                repo,
                db["target"].as_str().unwrap(),
                "verified.db".into(),
                db["bytes"].as_u64().unwrap(),
                Some(db["sha256"].as_str().unwrap()),
            )?);
            require(
                targets.iter().map(|target| target.length).sum::<u64>() <= channel::MAX_TOTAL,
                "cohort total byte bound",
            )?;
            prune_partial(&partial, &targets)?;
            // Cache copies need space too; only same-length partials are likely reused.
            let needed = targets
                .iter()
                .filter(|t| {
                    std::fs::symlink_metadata(partial.join(&t.file))
                        .map_or(true, |m| m.len() != t.length)
                })
                .map(|t| t.length)
                .sum::<u64>();
            require_space(&self.state, needed, "update download")?;
            let cache = crate::cache::Cache::load(&self.state, &self.channel, self.owner)?;
            for t in &targets {
                fetch_partial(repo, &cache, &partial, t, self.owner, check).await?;
            }
            for row in packages {
                let file = row["file"].as_str().unwrap();
                let archive = partial.join(file);
                require(
                    package::identity(&archive)?
                        == value!({"name":row["name"],"version":row["version"]}),
                    "package identity mismatch",
                )?;
                package::verify_signature(
                    &archive,
                    &partial.join(format!("{file}.sig")),
                    &self.keyring,
                )?;
            }
            package::verify_database(&partial.join("verified.db"), packages)?;
            let stage = tempfile::Builder::new()
                .prefix("download-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in(&self.state)?;
            let destination = stage.path().join("packages");
            files::ensure_directory(&destination, 0o700, self.owner)?;
            for t in &targets {
                std::fs::rename(partial.join(&t.file), destination.join(&t.file))?;
            }
            std::fs::File::open(&destination)?.sync_all()?;
            held.sync_all()?;
            let mut inventory = serde_json::Map::new();
            for entry in std::fs::read_dir(&destination)? {
                let path = entry?.path();
                let (bytes, sha) = digest_file(&path)?;
                inventory.insert(
                    path.file_name()
                        .unwrap()
                        .to_str()
                        .ok_or_else(|| Error("invalid cohort filename".into()))?
                        .into(),
                    value!({"bytes":bytes,"sha256":sha}),
                );
            }
            let admission = value!({"schema":1,"files":inventory,"expires_at":cohort["expires"],"signature_policy":"Required TrustedOnly"});
            files::atomic(
                &stage.path().join("admission.json"),
                &encode(&admission)?,
                0o600,
                Some(self.owner),
                false,
            )?;
            files::atomic_bounded(
                &stage.path().join("channel.json"),
                &body,
                0o600,
                Some(self.owner),
                false,
                channel::MAX_CHANNEL_JSON,
            )?;
            let final_path = self.state.join(&name);
            if final_path.exists() {
                files::directory(&final_path, Some(self.owner))?;
                require(
                    protected_read(
                        &final_path.join("channel.json"),
                        self.owner,
                        channel::MAX_CHANNEL_JSON,
                    )? == body,
                    "previous cohort's authenticated channel bytes changed",
                )?;
                let old = json::decode(
                    &protected_read(
                        &final_path.join("admission.json"),
                        self.owner,
                        channel::MAX_JSON,
                    )?,
                    channel::MAX_JSON,
                )?;
                require(old == admission, "previous cohort differs")?;
                for (file, row) in admission["files"].as_object().unwrap() {
                    let (bytes, sha) = digest_file(&final_path.join("packages").join(file))?;
                    require(
                        row["bytes"] == bytes && row["sha256"] == sha,
                        "previous cohort damaged",
                    )?;
                }
            } else {
                let source =
                    std::ffi::CString::new(stage.path().as_os_str().as_encoded_bytes()).unwrap();
                let target =
                    std::ffi::CString::new(final_path.as_os_str().as_encoded_bytes()).unwrap();
                require(
                    unsafe {
                        libc::renameat2(
                            libc::AT_FDCWD,
                            source.as_ptr(),
                            libc::AT_FDCWD,
                            target.as_ptr(),
                            libc::RENAME_NOREPLACE,
                        )
                    } == 0,
                    "cohort publication refused",
                )?;
                std::fs::File::open(&self.state)?.sync_all()?;
            }
            status["downloaded"] = value!(true);
            status["cohort"] = value!(&name);
            files::atomic(
                &self.state.join(format!("download-{}.json", self.channel)),
                &encode(&value!({"cohort":name}))?,
                0o600,
                Some(self.owner),
                true,
            )?;
            crate::cache::retain_two(&self.state, &self.channel, &name, self.owner)?;
            // Every kept target moved into the published cohort.
            std::fs::remove_dir(&partial)?;
        }
        files::atomic(&previous, &encode(&status)?, 0o600, Some(self.owner), true)?;
        Ok(status)
    }
}
pub async fn target_bytes(repo: &Repository, name: &str, max: u64) -> Result<Vec<u8>> {
    let name = TargetName::new(name).map_err(|_| Error("invalid TUF target name".into()))?;
    let info = repo
        .targets()
        .signed
        .targets
        .get(&name)
        .ok_or_else(|| Error("unsigned target".into()))?;
    require(info.length > 0 && info.length <= max, "target size bound")?;
    let stream = repo
        .read_target(&name)
        .await
        .map_err(|e| Error(format!("target verification failed: {e}")))?
        .ok_or_else(|| Error("unsigned target".into()))?;
    futures_util::pin_mut!(stream);
    let mut body = Vec::new();
    while let Some(bytes) = stream.next().await {
        let bytes = bytes.map_err(|e| Error(format!("target verification failed: {e}")))?;
        require(
            (body.len() as u64).saturating_add(bytes.len() as u64) <= max,
            "target size bound",
        )?;
        body.extend_from_slice(&bytes);
    }
    require(body.len() as u64 == info.length, "target length mismatch")?;
    Ok(body)
}
struct Target {
    name: TargetName,
    file: String,
    length: u64,
    sha256: Vec<u8>,
}
fn target_info(
    repo: &Repository,
    name: &str,
    file: String,
    size: u64,
    sha: Option<&str>,
) -> Result<Target> {
    let name = TargetName::new(name).map_err(|_| Error("invalid TUF target name".into()))?;
    let info = repo
        .targets()
        .signed
        .targets
        .get(&name)
        .ok_or_else(|| Error("unsigned target".into()))?;
    require(
        if let Some(sha) = sha {
            info.length == size && info.hashes.sha256.as_ref() == decode_hash(sha)?.as_slice()
        } else {
            info.length > 0 && info.length <= size
        },
        "channel/target mismatch",
    )?;
    Ok(Target {
        length: info.length,
        sha256: info.hashes.sha256.as_ref().to_vec(),
        name,
        file,
    })
}
const INCOMING: &str = ".incoming";
/// Leftovers from an older cohort or an interrupted transfer are never reused.
fn prune_partial(partial: &Path, targets: &[Target]) -> Result<()> {
    let expected = targets
        .iter()
        .map(|t| t.file.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    for (count, entry) in std::fs::read_dir(partial)?.enumerate() {
        require(
            count < channel::MAX_COHORT_FILES + 7,
            "partial download bound",
        )?;
        let entry = entry?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|n| expected.contains(n))
        {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}
/// A kept target is untrusted until it matches the current signed length and hash.
fn reusable(partial: &Path, target: &Target, owner: u32) -> Result<bool> {
    let path = partial.join(&target.file);
    let m = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
        Ok(m) => m,
    };
    let hex = target
        .sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let keep = m.is_file()
        && m.uid() == owner
        && m.mode() & 0o077 == 0
        && m.nlink() == 1
        && m.len() == target.length
        && digest_file(&path).is_ok_and(|(n, d)| n == target.length && d == hex);
    if !keep {
        std::fs::remove_file(&path)?;
    }
    Ok(keep)
}
async fn fetch_partial(
    repo: &Repository,
    cache: &crate::cache::Cache,
    partial: &Path,
    target: &Target,
    owner: u32,
    check: &(dyn Fn() -> Result<()> + Send + Sync),
) -> Result<()> {
    check()?;
    if reusable(partial, target, owner)? {
        return Ok(());
    }
    let incoming = partial.join(INCOMING);
    if std::fs::symlink_metadata(&incoming).is_ok() {
        std::fs::remove_file(&incoming)?;
    }
    if !cache.copy(&target.file, &incoming, target.length, &target.sha256)? {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&incoming)?;
        let stream = repo
            .read_target(&target.name)
            .await
            .map_err(|e| Error(format!("target verification failed: {e}")))?
            .ok_or_else(|| Error("unsigned target".into()))?;
        futures_util::pin_mut!(stream);
        let mut count = 0;
        while let Some(bytes) = stream.next().await {
            check()?;
            let bytes = bytes.map_err(|e| Error(format!("target verification failed: {e}")))?;
            count += bytes.len() as u64;
            require(count <= target.length, "target size bound")?;
            file.write_all(&bytes)?;
        }
        require(count == target.length, "target length mismatch")?;
        file.sync_all()?;
    }
    // Tough has verified the complete stream (or the cache matched the current hash).
    std::fs::rename(&incoming, partial.join(&target.file))?;
    Ok(())
}
const SPACE_RESERVE: u64 = 1 << 30;
#[allow(unsafe_code, reason = "Linux syscall ABI (fstatvfs).")]
pub(crate) fn require_space(path: &Path, bytes: u64, what: &str) -> Result<()> {
    use std::os::fd::AsRawFd;
    let held = files::directory(path, None)?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    require(
        unsafe { libc::fstatvfs(held.as_raw_fd(), &mut s) } == 0,
        "free space unavailable",
    )?;
    let available = (s.f_bavail as u64).saturating_mul(s.f_frsize as u64);
    let needed = bytes.saturating_add(SPACE_RESERVE);
    require(
        available >= needed,
        &format!(
            "insufficient free space for {what}: {} MiB needed, {} MiB available",
            needed >> 20,
            available >> 20
        ),
    )
}
fn decode_hash(s: &str) -> Result<Vec<u8>> {
    require(s.len() == 64, "invalid target hash")?;
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let digit = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            Ok(
                digit(p[0]).ok_or_else(|| Error("invalid target hash".into()))? * 16
                    + digit(p[1]).ok_or_else(|| Error("invalid target hash".into()))?,
            )
        })
        .collect()
}
