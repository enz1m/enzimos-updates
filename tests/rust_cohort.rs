// SPDX-License-Identifier: MIT
use enzimos_platform::{files, json, process};
use enzimos_updates::{admission::VerifiedCohort, client::Client, package, publisher, server};
use serde_json::{Value, json as value};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
struct Signing {
    private: PathBuf,
    public: PathBuf,
    fingerprint: String,
}
// These fixtures start GPG from the same test process. A concurrent fork can
// temporarily retain a sibling's close-on-exec lock descriptor before exec.
static SIGNING_FIXTURES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn gpg(home: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut argv = vec![
        "--no-options",
        "--homedir",
        home.to_str().unwrap(),
        "--batch",
        "--no-tty",
    ];
    argv.extend_from_slice(args);
    let result = process::run(
        "/usr/bin/gpg",
        &argv,
        input,
        Duration::from_secs(30),
        256 * 1024,
    )
    .unwrap();
    assert!(
        result.status.success(),
        "private fixture GPG operation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}
impl Signing {
    #[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
    fn new(base: &Path) -> Self {
        let owner = unsafe { libc::geteuid() };
        let private = base.join("signing");
        let public = base.join("authority");
        files::create_directory(&private, 0o700, owner).unwrap();
        files::create_directory(&public, 0o700, owner).unwrap();
        gpg(
            &private,
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Rust cohort fixture <fixture@invalid.example>",
                "ed25519",
                "sign",
                "1d",
            ],
            &[],
        );
        let list = gpg(&private, &["--with-colons", "--list-keys"], &[]);
        let list = String::from_utf8(list).unwrap();
        let fingerprint = list
            .lines()
            .find(|s| s.starts_with("fpr:"))
            .unwrap()
            .split(':')
            .nth(9)
            .unwrap()
            .to_owned();
        let exported = gpg(&private, &["--export", &fingerprint], &[]);
        gpg(&public, &["--import"], &exported);
        gpg(
            &public,
            &["--import-ownertrust"],
            format!("{fingerprint}:5:\n").as_bytes(),
        );
        Self {
            private,
            public,
            fingerprint,
        }
    }
    fn sign(&self, path: &Path) {
        let sig = path.with_file_name(format!(
            "{}.sig",
            path.file_name().unwrap().to_str().unwrap()
        ));
        gpg(
            &self.private,
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--output",
                sig.to_str().unwrap(),
                "--detach-sign",
                path.to_str().unwrap(),
            ],
            &[],
        );
    }
    fn distrust(&self) {
        gpg(
            &self.public,
            &["--import-ownertrust"],
            format!("{}:2:\n", self.fingerprint).as_bytes(),
        );
    }
}
impl Drop for Signing {
    fn drop(&mut self) {
        for home in [&self.private, &self.public] {
            let _ = process::run(
                "/usr/bin/gpgconf",
                &["--homedir", home.to_str().unwrap(), "--kill", "gpg-agent"],
                &[],
                Duration::from_secs(5),
                65536,
            );
        }
    }
}
fn append<W: Write>(tar: &mut tar::Builder<W>, name: &str, body: &[u8]) {
    let mut h = tar::Header::new_gnu();
    h.set_size(body.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    tar.append_data(&mut h, name, body).unwrap();
}
fn archive(directory: &Path, name: &str, duplicate: bool) -> PathBuf {
    let path = directory.join(format!("{name}-1-1-x86_64.pkg.tar.zst"));
    let file = std::fs::File::create(&path).unwrap();
    let encoder = zstd::stream::write::Encoder::new(file, 1).unwrap();
    let mut tar = tar::Builder::new(encoder);
    let body = format!("pkgname = {name}\npkgver = 1-1\narch = x86_64\n");
    append(&mut tar, ".PKGINFO", body.as_bytes());
    if duplicate {
        append(&mut tar, ".PKGINFO", body.as_bytes());
    }
    append(
        &mut tar,
        &format!("usr/lib/modules/1-{name}/vmlinuz"),
        b"fixture kernel bytes",
    );
    let encoder = tar.into_inner().unwrap();
    encoder.finish().unwrap();
    path
}
fn database(path: &Path, archives: &[PathBuf]) -> Vec<Value> {
    use sha2::{Digest, Sha256};
    let file = std::fs::File::create(path).unwrap();
    let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
    let mut tar = tar::Builder::new(encoder);
    let mut rows = Vec::new();
    for archive in archives {
        let identity = package::identity(archive).unwrap();
        let body = std::fs::read(archive).unwrap();
        let name = identity["name"].as_str().unwrap();
        let filename = archive.file_name().unwrap().to_str().unwrap();
        let sha = format!("{:x}", Sha256::digest(&body));
        let desc = format!(
            "%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%FILENAME%\n{filename}\n\n%CSIZE%\n{}\n\n%SHA256SUM%\n{sha}\n",
            body.len()
        );
        append(&mut tar, &format!("{name}-1-1/desc"), desc.as_bytes());
        rows.push(
            value!({"name":name,"version":"1-1","file":filename,"bytes":body.len(),"sha256":sha}),
        );
    }
    tar.into_inner().unwrap().finish().unwrap();
    rows
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
async fn signed_packages_cache_current_authority_and_independent_admission_copy() {
    let _fixture = SIGNING_FIXTURES.lock().await;
    let work = std::path::PathBuf::from(
        std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    );
    let temp = tempfile::Builder::new()
        .prefix("rust-cohort-fixture-")
        .tempdir_in(work)
        .unwrap();
    let base = temp.path();
    let owner = unsafe { libc::geteuid() };
    let signing = Signing::new(base);
    let packages = base.join("inputs");
    files::create_directory(&packages, 0o700, owner).unwrap();
    let archives = vec![
        archive(&packages, "linux", false),
        archive(&packages, "linux-lts", false),
    ];
    for path in &archives {
        signing.sign(path);
        package::verify_signature(
            path,
            &path.with_file_name(format!(
                "{}.sig",
                path.file_name().unwrap().to_str().unwrap()
            )),
            &signing.public,
        )
        .unwrap();
    }
    let db = base.join("verified.db");
    database(&db, &archives);
    let repo = base.join("public");
    let keys = base.join("keys");
    publisher::init(&repo, &keys).await.unwrap();
    publisher::publish(&repo, &keys, &packages, &db, "main", 7)
        .await
        .unwrap();
    files::atomic(
        &base.join("root.json"),
        &std::fs::read(repo.join("metadata/root.json")).unwrap(),
        0o600,
        Some(owner),
        false,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let serving = repo.clone();
    let task = tokio::spawn(async move { server::serve_listener(&serving, listener).await });
    let client = Client::new(
        &base.join("state"),
        &base.join("root.json"),
        &format!("{url}/metadata"),
        &format!("{url}/targets"),
        "main",
        true,
        owner,
        &signing.public,
    )
    .unwrap();
    let status = client.refresh(true).await.unwrap();
    assert_eq!(status["downloaded"], true);
    let verified = VerifiedCohort::load(
        &client.state.join(status["cohort"].as_str().unwrap()),
        "main",
        owner,
    )
    .unwrap();
    let staged = base.join("staged");
    verified.bind_status(&status, "main").unwrap();
    let cached = client.state.join(status["cohort"].as_str().unwrap());
    assert_eq!(
        json::sha256(&std::fs::read(cached.join("channel.json")).unwrap()),
        status["channel_sha256"]
    );
    let mut forged = status.clone();
    forged["channel_sha256"] = value!("0".repeat(64));
    assert!(verified.bind_status(&forged, "main").is_err());
    files::create_directory(&staged, 0o700, owner).unwrap();
    verified.stage(&staged, owner, &signing.public).unwrap();
    verified
        .verify_stage(&staged, owner, &signing.public)
        .unwrap();
    assert_eq!(std::fs::read_dir(&staged).unwrap().count(), 2);
    files::atomic(
        &staged.join("unexpected.json"),
        b"{}",
        0o600,
        Some(owner),
        false,
    )
    .unwrap();
    assert!(
        verified
            .verify_stage(&staged, owner, &signing.public)
            .is_err()
    );
    std::fs::remove_file(staged.join("unexpected.json")).unwrap();
    assert_eq!(
        json::decode(
            &std::fs::read(staged.join("admission.json")).unwrap(),
            2 * 1024 * 1024
        )
        .unwrap(),
        verified.admission
    );
    use std::os::unix::fs::MetadataExt;
    for p in &archives {
        let filename = p.file_name().unwrap();
        assert_ne!(
            std::fs::metadata(staged.join("packages").join(filename))
                .unwrap()
                .ino(),
            std::fs::metadata(
                client
                    .state
                    .join(status["cohort"].as_str().unwrap())
                    .join("packages")
                    .join(filename)
            )
            .unwrap()
            .ino()
        );
    }
    // Publish new sequence over identical artifacts, then remove the network
    // artifact bytes. Only a current metadata hash match can satisfy this refresh.
    for _ in 0..2 {
        publisher::renew_timestamp(&repo, &keys).await.unwrap();
    }
    let publication = publisher::publish(&repo, &keys, &packages, &db, "main", 7)
        .await
        .unwrap();
    assert_eq!(publication["sequence"], 2);
    let timestamp: Value =
        serde_json::from_slice(&std::fs::read(repo.join("metadata/timestamp.json")).unwrap())
            .unwrap();
    assert_eq!(timestamp["signed"]["version"], 4);
    for directory in [
        repo.join("targets/packages"),
        repo.join("targets/databases"),
    ] {
        for e in std::fs::read_dir(directory).unwrap() {
            for file in std::fs::read_dir(e.unwrap().path()).unwrap() {
                std::fs::remove_file(file.unwrap().path()).unwrap();
            }
        }
    }
    let next = client.refresh(true).await.unwrap();
    assert!(next["sequence"].as_u64().unwrap() > status["sequence"].as_u64().unwrap());
    // A prior download does not freeze trust: current GPG authority is checked
    // on cached bytes and on the independent copy at admission.
    signing.distrust();
    assert!(client.refresh(true).await.is_err());
    let denied = base.join("denied");
    files::create_directory(&denied, 0o700, owner).unwrap();
    assert!(verified.stage(&denied, owner, &signing.public).is_err());
    assert!(!denied.join("admission.json").exists());
    let package_path = cached
        .join("packages")
        .join(archives[0].file_name().unwrap());
    let package_bytes = std::fs::read(&package_path).unwrap();
    files::atomic(&package_path, &package_bytes, 0o600, Some(owner), true).unwrap();
    assert!(verified.recheck().is_err());
    let fresh = VerifiedCohort::load(&cached, "main", owner).unwrap();
    // Byte equality does not authorize replacing an original retained metadata inode.
    let channel_bytes = std::fs::read(cached.join("channel.json")).unwrap();
    files::atomic(
        &cached.join("channel.json"),
        &channel_bytes,
        0o600,
        Some(owner),
        true,
    )
    .unwrap();
    assert!(fresh.recheck().is_err());
    let duplicate = base.join("duplicates");
    files::create_directory(&duplicate, 0o700, owner).unwrap();
    assert!(package::identity(&archive(&duplicate, "linux", true)).is_err());
    task.abort();
    let _ = task.await;
}
struct Delivery {
    signing: Signing,
    archives: Vec<PathBuf>,
    repo: PathBuf,
    client: Client,
    task: tokio::task::JoinHandle<enzimos_platform::Result<()>>,
    _temp: tempfile::TempDir,
}
impl Drop for Delivery {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
async fn delivery(prefix: &str) -> Delivery {
    let temp = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(std::path::PathBuf::from(
            std::env::var_os("ENZIMOS_TEST_TMPDIR")
                .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
        ))
        .unwrap();
    let base = temp.path().canonicalize().unwrap();
    let owner = unsafe { libc::geteuid() };
    let signing = Signing::new(&base);
    let packages = base.join("inputs");
    files::create_directory(&packages, 0o700, owner).unwrap();
    let archives = vec![
        archive(&packages, "linux", false),
        archive(&packages, "linux-lts", false),
    ];
    for path in &archives {
        signing.sign(path);
    }
    let db = base.join("verified.db");
    database(&db, &archives);
    let repo = base.join("public");
    let keys = base.join("keys");
    publisher::init(&repo, &keys).await.unwrap();
    publisher::publish(&repo, &keys, &packages, &db, "main", 7)
        .await
        .unwrap();
    files::atomic(
        &base.join("root.json"),
        &std::fs::read(repo.join("metadata/root.json")).unwrap(),
        0o600,
        Some(owner),
        false,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let serving = repo.clone();
    let task = tokio::spawn(async move { server::serve_listener(&serving, listener).await });
    let client = Client::new(
        &base.join("state"),
        &base.join("root.json"),
        &format!("{url}/metadata"),
        &format!("{url}/targets"),
        "main",
        true,
        owner,
        &signing.public,
    )
    .unwrap();
    Delivery {
        signing,
        archives,
        repo,
        client,
        task,
        _temp: temp,
    }
}
/// Remove every served copy of a target so only local bytes can satisfy it.
fn unserve(directory: &Path, suffix: &str) {
    for e in std::fs::read_dir(directory).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            unserve(&path, suffix);
        } else if path.to_str().unwrap().ends_with(suffix) {
            std::fs::remove_file(path).unwrap();
        }
    }
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn private_file(path: &Path, body: &[u8]) {
    files::atomic(path, body, 0o600, Some(unsafe { libc::geteuid() }), true).unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
async fn verified_partial_targets_survive_failed_attempts_and_mismatches_are_refused() {
    let _fixture = SIGNING_FIXTURES.lock().await;
    let d = delivery("rust-partial-fixture-").await;
    let partial = d.client.state.join("partial-main");
    files::create_directory(&partial, 0o700, unsafe { libc::geteuid() }).unwrap();
    let names = d
        .archives
        .iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let second = std::fs::read(&d.archives[1]).unwrap();
    let paused = d
        .client
        .refresh_checked(true, &|| {
            if partial.join(&names[0]).exists() {
                return Err(enzimos_platform::Error("metered network".into()));
            }
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(paused.to_string().contains("metered network"));
    assert_eq!(
        std::fs::read(partial.join(&names[0])).unwrap(),
        std::fs::read(&d.archives[0]).unwrap()
    );
    assert!(!partial.join(format!("{}.sig", names[0])).exists());

    // Same length, wrong bytes, and no network copy: the attempt must fail and
    // must not keep the mismatched file, while verified earlier targets stay.
    unserve(&d.repo.join("targets"), &format!(".{}", names[1]));
    private_file(&partial.join(&names[1]), &vec![0u8; second.len()]);
    assert!(d.client.refresh(true).await.is_err());
    assert!(!partial.join(&names[1]).exists());
    assert_eq!(
        std::fs::read(partial.join(&names[0])).unwrap(),
        std::fs::read(&d.archives[0]).unwrap()
    );
    assert!(partial.join(format!("{}.sig", names[0])).exists());
    // The next attempt reuses the kept target without the network and accepts
    // locally supplied bytes only because they match the current signed hash.
    unserve(&d.repo.join("targets"), &format!(".{}", names[0]));
    private_file(&partial.join(&names[1]), &second);
    private_file(&partial.join("stale-1-1-x86_64.pkg.tar.zst"), b"old cohort");
    let status = d.client.refresh(true).await.unwrap();
    assert_eq!(status["downloaded"], true);
    let cohort = d.client.state.join(status["cohort"].as_str().unwrap());
    for (name, archive) in names.iter().zip(&d.archives) {
        assert_eq!(
            std::fs::read(cohort.join("packages").join(name)).unwrap(),
            std::fs::read(archive).unwrap()
        );
    }
    assert!(!partial.exists());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unchanged_channel_skips_restaging_but_rechecks_current_authority() {
    let _fixture = SIGNING_FIXTURES.lock().await;
    use std::os::unix::fs::MetadataExt;
    let d = delivery("rust-unchanged-fixture-").await;
    let status = d.client.refresh(true).await.unwrap();
    let cohort = d.client.state.join(status["cohort"].as_str().unwrap());
    let package = cohort
        .join("packages")
        .join(d.archives[0].file_name().unwrap());
    let inode = std::fs::metadata(&package).unwrap().ino();
    // Neither the network nor the cache index could satisfy a restage.
    unserve(&d.repo.join("targets/packages"), "");
    unserve(&d.repo.join("targets/databases"), "");
    std::fs::remove_file(d.client.state.join("download-main.json")).unwrap();
    assert_eq!(d.client.refresh(true).await.unwrap(), status);
    assert_eq!(d.client.refresh(false).await.unwrap(), status);
    assert_eq!(std::fs::metadata(&package).unwrap().ino(), inode);
    d.signing.distrust();
    assert!(d.client.refresh(true).await.is_err());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn future_latest_known_time_is_dropped_only_when_clock_is_synchronized() {
    let _fixture = SIGNING_FIXTURES.lock().await;
    let mut d = delivery("rust-clock-fixture-").await;
    d.client.refresh(false).await.unwrap();
    let stored = d.client.state.join("metadata/latest_known_time.json");
    let future = format!(
        "\"{}\"",
        (chrono::Utc::now() + chrono::Duration::days(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    private_file(&stored, future.as_bytes());
    d.client.time_synced = d.client.state.join("not-synchronized");
    let error = d.client.refresh(false).await.unwrap_err().to_string();
    assert!(error.contains("System time stepped backward"), "{error}");
    assert_eq!(std::fs::read(&stored).unwrap(), future.as_bytes());
    d.client.time_synced = d.client.state.join("synchronized");
    private_file(&d.client.time_synced, b"");
    d.client.refresh(false).await.unwrap();
    let kept = std::fs::read_to_string(&stored).unwrap();
    let kept = chrono::DateTime::parse_from_rfc3339(kept.trim().trim_matches('"')).unwrap();
    assert!(kept <= chrono::Utc::now());
}
