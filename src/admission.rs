// SPDX-License-Identifier: MIT
//! Independent verified copies become a live cohort only under the native lock.
use crate::{cache, channel, client::Client, package};
use enzimos_platform::{Error, Result, files, json, mount_identity, require, stream_copy};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeSet,
    ffi::CString,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};
pub const COHORT: &str = "/var/lib/enzimos-update-cohort";
pub const CONFIG: &str = "/etc/enzimos/update-pacman.conf";
pub fn configuration() -> String {
    format!(
        "[options]\nArchitecture = x86_64\nCacheDir = {COHORT}/packages\nLogFile = /var/log/pacman-enzimos-api.log\nSigLevel = Required TrustedOnly DatabaseOptional\nLocalFileSigLevel = Required TrustedOnly\nCheckSpace\n[verified]\nServer = file://{COHORT}/packages\n"
    )
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .ok_or_else(|| Error("cohort identity field".into()))
}
fn private(path: &Path, owner: u32) -> Result<std::fs::File> {
    let held = files::directory(path, Some(owner))?;
    require(
        held.metadata()?.uid() == owner && held.metadata()?.mode() & 0o777 == 0o700,
        "unsafe private cohort",
    )?;
    Ok(held)
}
fn directory_identity(file: &std::fs::File) -> Result<Value> {
    let m = file.metadata()?;
    Ok(
        value!({"inode":[m.dev(),m.ino(),m.mode(),m.uid(),m.gid()],"mount":mount_identity::id(file.as_fd(),true)?}),
    )
}
fn receipt_readback(path: &Path, record: &Value) -> Result<()> {
    require(
        files::read(path, 8192, Some(0), true)? == json::canonical(record)?,
        "durable admission receipt readback differs",
    )
}
pub struct VerifiedCohort {
    pub channel: Value,
    pub admission: Value,
    packages: std::fs::File,
    source: crate::cohort_source::Source,
    inputs: crate::cohort_files::Members,
    owner: u32,
}
impl VerifiedCohort {
    pub fn load(source: &Path, kind: &str, owner: u32) -> Result<Self> {
        let original = crate::cohort_source::Source::open(source, owner)?;
        let channel = original.metadata("channel.json", owner)?;
        channel::validate(&channel, kind, chrono::Utc::now())?;
        let admission = original.metadata("admission.json", owner)?;
        json::fields(&admission, "schema files expires_at signature_policy")?;
        require(
            admission["schema"].as_u64() == Some(1)
                && admission["signature_policy"] == "Required TrustedOnly"
                && admission["expires_at"] == channel["expires"],
            "invalid cohort admission",
        )?;
        let rows = admission["files"]
            .as_object()
            .ok_or_else(|| Error("cohort file identities".into()))?;
        let mut expected = BTreeSet::from(["verified.db".to_owned()]);
        for p in channel["packages"].as_array().unwrap() {
            let name = text(p, "file")?;
            expected.insert(name.into());
            expected.insert(format!("{name}.sig"));
            require(
                rows.get(name)
                    .is_some_and(|r| r["bytes"] == p["bytes"] && r["sha256"] == p["sha256"]),
                "cohort package binding changed",
            )?;
        }
        require(
            rows.keys().cloned().collect::<BTreeSet<_>>() == expected
                && rows["verified.db"]["bytes"] == channel["database"]["bytes"]
                && rows["verified.db"]["sha256"] == channel["database"]["sha256"],
            "cohort file set changed",
        )?;
        let packages = private(&source.join("packages"), owner)?;
        let actual = std::fs::read_dir(source.join("packages"))?
            .take(channel::MAX_COHORT_FILES + 1)
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<BTreeSet<_>>>()?;
        require(
            actual == expected.iter().map(std::ffi::OsString::from).collect(),
            "cohort directory file set changed",
        )?;
        let mut total = 0u64;
        for (name, row) in rows {
            json::fields(row, "bytes sha256")?;
            let bytes = row["bytes"]
                .as_u64()
                .filter(|n| *n > 0 && *n <= channel::MAX_PACKAGE)
                .ok_or_else(|| Error("cohort byte bound".into()))?;
            if name.ends_with(".sig") {
                require(bytes <= 65536, "package signature bound")?;
            }
            total = total
                .checked_add(bytes)
                .ok_or_else(|| Error("cohort byte overflow".into()))?;
            require(total <= channel::MAX_TOTAL, "cohort total byte bound")?;
            enzimos_policy::identity::sha(text(row, "sha256")?)?;
        }
        original.recheck(owner, &packages)?;
        let inputs = crate::cohort_files::Members::open(&packages, &admission["files"], owner)?;
        Ok(Self {
            channel,
            admission,
            packages,
            source: original,
            inputs,
            owner,
        })
    }
    pub fn recheck(&self) -> Result<()> {
        self.source.recheck(self.owner, &self.packages)?;
        self.inputs.recheck(&self.packages)?;
        require(
            self.source.metadata("channel.json", self.owner)? == self.channel
                && self.source.metadata("admission.json", self.owner)? == self.admission,
            "original authenticated cohort metadata differs",
        )?;
        channel::validate(
            &self.channel,
            self.channel["channel"].as_str().unwrap(),
            chrono::Utc::now(),
        )
    }
    pub fn bind_status(&self, status: &Value, kind: &str) -> Result<()> {
        self.recheck()?;
        crate::client_status::validate(status, kind)?;
        require(
            status["downloaded"] == true
                && status["sequence"] == self.channel["sequence"]
                && status["expires"] == self.channel["expires"]
                && status["packages"].as_u64()
                    == Some(self.channel["packages"].as_array().unwrap().len() as u64)
                && status["channel_sha256"] == self.source.channel_sha256,
            "download status differs from original authenticated channel bytes",
        )
    }
    pub fn verify_stage(&self, destination: &Path, owner: u32, keyring: &Path) -> Result<()> {
        self.recheck()?;
        let root = private(destination, owner)?;
        let output = private(&destination.join("packages"), owner)?;
        let root_identity = directory_identity(&root)?;
        let package_identity = directory_identity(&output)?;
        let members = files::directory_names(&root, 4)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        require(
            members
                == ["admission.json", "packages"]
                    .into_iter()
                    .map(std::ffi::OsString::from)
                    .collect(),
            "published cohort contains an unknown or interrupted member",
        )?;
        require(
            mount_identity::id(root.as_fd(), true)? == mount_identity::id(output.as_fd(), true)?,
            "admitted packages cannot cross another mount",
        )?;
        let inputs = crate::cohort_files::Members::open(&output, &self.admission["files"], owner)?;
        for row in self.channel["packages"].as_array().unwrap() {
            let name = text(row, "file")?;
            require(
                enzimos_policy::package_archive::identity(inputs.get(name)?)?
                    == value!({"name":row["name"],"version":row["version"]}),
                "published cohort package identity differs",
            )?;
            enzimos_policy::package_signature::verify(
                inputs.get(name)?,
                inputs.get(&format!("{name}.sig"))?,
                keyring,
            )?;
        }
        package::verify_database(
            &destination.join("packages/verified.db"),
            self.channel["packages"].as_array().unwrap(),
        )?;
        let manifest = files::open_relative(&root, Path::new("admission.json"))?;
        require(
            manifest.metadata()?.mode() & 0o7777 == 0o600
                && mount_identity::id(manifest.as_fd(), true)?
                    == mount_identity::id(root.as_fd(), true)?,
            "published manifest protection or mount differs",
        )?;
        require(
            json::decode(
                &files::read_file(&manifest, channel::MAX_JSON, Some(owner), true)?,
                channel::MAX_JSON,
            )? == self.admission,
            "published admission manifest differs",
        )?;
        inputs.recheck(&output)?;
        require(
            directory_identity(&private(destination, owner)?)? == root_identity
                && directory_identity(&private(&destination.join("packages"), owner)?)?
                    == package_identity,
            "original published cohort replaced during verification",
        )?;
        self.recheck()
    }
    pub fn stage(&self, destination: &Path, owner: u32, keyring: &Path) -> Result<()> {
        self.recheck()?;
        private(destination, owner)?;
        let output = files::create_directory(&destination.join("packages"), 0o700, owner)?;
        for (name, row) in self.admission["files"].as_object().unwrap() {
            let mut input = self.inputs.get(name)?.try_clone()?;
            stream_copy::verified(
                &mut input,
                &output,
                name,
                row["bytes"].as_u64().unwrap(),
                text(row, "sha256")?,
                owner,
            )?;
        }
        for row in self.channel["packages"].as_array().unwrap() {
            let name = text(row, "file")?;
            let archive = destination.join("packages").join(name);
            require(
                package::identity(&archive)?
                    == value!({"name":row["name"],"version":row["version"]}),
                "admitted package identity changed",
            )?;
            package::verify_signature(
                &archive,
                &destination.join("packages").join(format!("{name}.sig")),
                keyring,
            )?;
        }
        package::verify_database(
            &destination.join("packages/verified.db"),
            self.channel["packages"].as_array().unwrap(),
        )?;
        files::atomic(
            &destination.join("admission.json"),
            &json::canonical(&self.admission)?,
            0o600,
            Some(owner),
            false,
        )?;
        private(destination, owner)?.sync_all()?;
        self.verify_stage(destination, owner, keyring)
    }
}
/// preflight must check all native transition journals, mounted identities and
/// current authority. It runs under the same lock as update/backup/recovery.
#[allow(unsafe_code, reason = "Linux syscall ABI (renameat2).")]
pub fn admit<F: FnMut() -> Result<()>>(
    client: &Client,
    status: &Value,
    mut preflight: F,
) -> Result<Value> {
    enzimos_policy::operation::root_only()?;
    crate::client_status::validate(status, &client.channel)?;
    require(status["downloaded"] == true, "verified download required")?;
    let name = text(status, "cohort")?;
    let sequence = cache::cohort_name(name, &client.channel)?;
    require(
        status["sequence"].as_u64() == Some(sequence),
        "cohort status changed",
    )?;
    let _download = files::Lock::acquire(&client.state.join("lock"), 0)?;
    if let Some(result) = already_admitted(client, status, name)? {
        preflight()?;
        retire_cached(client, name);
        return Ok(result);
    }
    let source = VerifiedCohort::load(&client.state.join(name), &client.channel, 0)?;
    source.bind_status(status, &client.channel)?;
    let admission_digest = json::fingerprint(&source.admission)?;
    require(
        source.channel["sequence"].as_u64() == Some(sequence),
        "cohort status changed",
    )?;
    let _native = enzimos_policy::operation::lock()?;
    preflight()?;
    let receipt = Path::new(enzimos_policy::operation::CONTROL).join("update-admission.json");
    let prior = if let Some(body) = files::read_optional(&receipt, 8192, Some(0), true)? {
        let prior = json::decode(&body, 8192)?;
        enzimos_policy::update_admission::validate(&prior)?;
        require(
            prior["schema"].as_u64() == Some(1),
            "admission receipt schema",
        )?;
        if prior["phase"] == "complete" {
            Some(prior)
        } else {
            // An interrupted admission is not replayed: this fresh, independently
            // verified admission replaces the destination and the configuration
            // whole, so whichever side of the exchange the crash left is fine.
            None
        }
    } else {
        None
    };
    match std::fs::symlink_metadata("/var/lib/pacman/db.lck") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(Error("package transaction active or unknown".into())),
    }
    let destination = Path::new(COHORT);
    if prior
        .as_ref()
        .is_some_and(|p| p["cohort"] == name && p["admission_sha256"] == admission_digest)
    {
        source.verify_stage(destination, 0, &client.keyring)?;
        require(
            files::read(Path::new(CONFIG), 65536, Some(0), true)? == configuration().as_bytes(),
            "unchanged admission has a different fixed pacman configuration",
        )?;
        preflight()?;
        retire_cached(client, name);
        return Ok(unchanged(status));
    }
    // Staging and retained previous cohorts (up to 4 GiB each) from earlier or
    // interrupted admissions are never needed again; this lock owns their names.
    sweep_staging(destination.parent().unwrap())?;
    let mut bytes = 0u64;
    for row in source.admission["files"].as_object().unwrap().values() {
        bytes = bytes.saturating_add(row["bytes"].as_u64().unwrap());
    }
    crate::client::require_space(destination.parent().unwrap(), bytes, "update admission")?;
    let parent = files::directory(destination.parent().unwrap(), Some(0))?;
    let parent_identity = directory_identity(&parent)?;
    let mount = mount_identity::id(parent.as_fd(), true)?;
    let temporary_name = format!(".enzimos-cohort-{}", files::random_hex(16)?);
    let temporary = destination.parent().unwrap().join(&temporary_name);
    files::create_directory(&temporary, 0o700, 0)?;
    source.stage(&temporary, 0, &client.keyring)?;
    let staged = private(&temporary, 0)?;
    let staged_identity = directory_identity(&staged)?;
    require(
        staged_identity["mount"].as_u64() == Some(mount),
        "staged cohort cannot cross another mount",
    )?;
    preflight()?;
    channel::validate(&source.channel, &client.channel, chrono::Utc::now())?;
    let previous = match std::fs::symlink_metadata(destination) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
        Ok(_) => {
            let old = private(destination, 0)?;
            require(
                mount_identity::id(old.as_fd(), true)? == mount,
                "cohort destination is a mount",
            )?;
            Some((directory_identity(&old)?, old))
        }
    };
    let replace = previous.is_some();
    let mut record = value!({"schema":1,"phase":"prepared","cohort":name,"admission_sha256":json::fingerprint(&source.admission)?,"retained_previous":if replace{Some(&temporary_name)}else{None}});
    enzimos_policy::update_admission::transition(None, &record)?;
    files::atomic(&receipt, &json::canonical(&record)?, 0o600, Some(0), true)?;
    receipt_readback(&receipt, &record)?;
    require(
        directory_identity(&parent)? == parent_identity
            && directory_identity(&files::directory(destination.parent().unwrap(), Some(0))?)?
                == parent_identity
            && directory_identity(&private(&temporary, 0)?)? == staged_identity,
        "original cohort parent or staged directory replaced before publication",
    )?;
    if let Some((identity, held)) = &previous {
        require(
            directory_identity(held)? == *identity
                && directory_identity(&private(destination, 0)?)? == *identity,
            "original previous cohort replaced before exchange",
        )?;
    }
    let from = CString::new(temporary_name).unwrap();
    let to = CString::new(destination.file_name().unwrap().as_encoded_bytes()).unwrap();
    require(
        unsafe {
            libc::renameat2(
                parent.as_raw_fd(),
                from.as_ptr(),
                parent.as_raw_fd(),
                to.as_ptr(),
                if replace {
                    libc::RENAME_EXCHANGE
                } else {
                    libc::RENAME_NOREPLACE
                },
            )
        } == 0,
        "cohort publication incomplete; inspect receipt",
    )?;
    parent.sync_all()?;
    require(
        directory_identity(&private(destination, 0)?)? == staged_identity
            && directory_identity(&staged)? == staged_identity
            && directory_identity(&files::directory(destination.parent().unwrap(), Some(0))?)?
                == parent_identity,
        "published cohort is not the original independently verified directory",
    )?;
    if let Some((identity, held)) = &previous {
        require(
            directory_identity(held)? == *identity
                && directory_identity(&private(&temporary, 0)?)? == *identity,
            "retained previous cohort differs after exchange",
        )?;
    }
    files::atomic(
        Path::new(CONFIG),
        configuration().as_bytes(),
        0o644,
        Some(0),
        true,
    )?;
    source.verify_stage(destination, 0, &client.keyring)?;
    require(
        files::read(Path::new(CONFIG), 65536, Some(0), true)? == configuration().as_bytes(),
        "published update configuration readback differs",
    )?;
    preflight()?;
    let prepared = record.clone();
    record["phase"] = value!("complete");
    enzimos_policy::update_admission::transition(Some(&prepared), &record)?;
    files::atomic(&receipt, &json::canonical(&record)?, 0o600, Some(0), true)?;
    receipt_readback(&receipt, &record)?;
    // The exchanged-out previous cohort is not referenced once admission completes.
    if replace {
        let _ = std::fs::remove_dir_all(&temporary);
    }
    retire_cached(client, name);
    let mut result = status.clone();
    result["admitted"] = value!(true);
    result["reboot_requested"] = value!(false);
    Ok(result)
}
fn unchanged(status: &Value) -> Value {
    let mut result = status.clone();
    result["admitted"] = value!(true);
    result["reboot_requested"] = value!(false);
    result["unchanged"] = value!(true);
    result
}
fn retire_cached(client: &Client, name: &str) {
    // Admission already completed; a cohort kept for review must not undo that.
    if let Err(e) = cache::retire_before(&client.state, &client.channel, name, 0) {
        eprintln!("enzimos-updates: older cached cohort retained: {e}");
    }
}
/// The completed receipt already names this exact cached cohort and admission
/// manifest, so nothing would change. Member bytes and signatures are not rehashed
/// here: the worker verifies the admitted copy against current authority before apply.
fn already_admitted(client: &Client, status: &Value, name: &str) -> Result<Option<Value>> {
    let receipt = Path::new(enzimos_policy::operation::CONTROL).join("update-admission.json");
    let Some(body) = files::read_optional(&receipt, 8192, Some(0), true)? else {
        return Ok(None);
    };
    let prior = json::decode(&body, 8192)?;
    enzimos_policy::update_admission::validate(&prior)?;
    if prior["schema"].as_u64() != Some(1)
        || prior["phase"] != "complete"
        || prior["cohort"] != name
    {
        return Ok(None);
    }
    let source = crate::cohort_source::Source::open(&client.state.join(name), 0)?;
    let channel = source.metadata("channel.json", 0)?;
    let admission = source.metadata("admission.json", 0)?;
    channel::validate(&channel, &client.channel, chrono::Utc::now())?;
    let destination = Path::new(COHORT).join("admission.json");
    if source.channel_sha256 != status["channel_sha256"]
        || channel["sequence"] != status["sequence"]
        || json::fingerprint(&admission)? != prior["admission_sha256"]
        || files::read_optional(&destination, channel::MAX_JSON, Some(0), true)?
            .map(|b| json::decode(&b, channel::MAX_JSON))
            .transpose()?
            != Some(admission)
        || files::read_optional(Path::new(CONFIG), 65536, Some(0), true)?.as_deref()
            != Some(configuration().as_bytes())
    {
        return Ok(None);
    }
    Ok(Some(unchanged(status)))
}
fn sweep_staging(parent: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|n| n.starts_with(".enzimos-cohort-"))
        {
            continue;
        }
        let m = std::fs::symlink_metadata(entry.path())?;
        if m.is_dir() && m.uid() == 0 {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}
