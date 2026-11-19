// SPDX-License-Identifier: MIT
use enzimos_platform::{files, json};
use enzimos_updates::{client::Client, plugin_catalog as plugins, publisher, server, transport};
use serde_json::{Value, json as value};
use std::path::Path;
fn fixture() -> tempfile::TempDir {
    let work = std::path::PathBuf::from(
        std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    );
    tempfile::Builder::new()
        .prefix("rust-updates-fixture-")
        .tempdir_in(work)
        .unwrap()
}
fn package(version: &str) -> Value {
    value!({"format":1,"id":"clock","name":"Clock","version":version,"description":"Signed Rust fixture","permissions":["shell.bar"],"elements":[],"settings":[],"program":"print('fixture')"})
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn put(path: &Path, v: &Value) {
    files::atomic(
        path,
        &json::canonical(v).unwrap(),
        0o600,
        Some(unsafe { libc::geteuid() }),
        true,
    )
    .unwrap();
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn client(base: &Path, url: &str, state: &str) -> Client {
    Client::new(
        &base.join(state),
        &base.join("root.json"),
        &format!("{url}/metadata"),
        &format!("{url}/targets"),
        "main",
        true,
        unsafe { libc::geteuid() },
        Path::new("/nonexistent-keyring"),
    )
    .unwrap()
}
fn write_package(base: &Path, v: &Value) {
    put(&base.join("plugins/clock.json"), v);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
async fn signed_delivery_rotation_rollback_cache_and_confinement() {
    let temp = fixture();
    let b = temp.path();
    let repo = b.join("public");
    let keys = b.join("private");
    publisher::init(&repo, &keys).await.unwrap();
    std::fs::create_dir(b.join("plugins")).unwrap();
    write_package(b, &package("1.0.0"));
    plugins::publish(&repo, &keys, &b.join("plugins"), 7)
        .await
        .unwrap();
    let root = std::fs::read(repo.join("metadata/root.json")).unwrap();
    files::atomic(
        &b.join("root.json"),
        &root,
        0o600,
        Some(unsafe { libc::geteuid() }),
        false,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let serving = repo.clone();
    let task = tokio::spawn(async move { server::serve_listener(&serving, listener).await });
    let c = client(b, &url, "state");
    let result = plugins::refresh(&c, Some("clock")).await.unwrap();
    assert_eq!(result["catalog"]["sequence"], 1);
    for k in ["installed", "enabled", "permissions_granted"] {
        assert_eq!(result[k], false);
    }
    assert_eq!(
        std::fs::read(result["download"]["path"].as_str().unwrap()).unwrap(),
        json::canonical(&package("1.0.0")).unwrap()
    );
    let old = std::fs::read(repo.join("metadata/timestamp.json")).unwrap();
    publisher::rotate_root(&repo, &keys).await.unwrap();
    for version in ["1.0.1", "1.0.2", "1.0.3"] {
        write_package(b, &package(version));
        plugins::publish(&repo, &keys, &b.join("plugins"), 7)
            .await
            .unwrap();
        assert_eq!(
            plugins::refresh(&c, Some("clock")).await.unwrap()["download"]["version"],
            version
        );
    }
    assert_eq!(
        std::fs::read_dir(b.join("state/downloads"))
            .unwrap()
            .count(),
        2
    );
    let current = std::fs::read(repo.join("metadata/timestamp.json")).unwrap();
    std::fs::write(repo.join("metadata/timestamp.json"), &old).unwrap();
    assert!(plugins::refresh(&c, None).await.is_err());
    std::fs::write(repo.join("metadata/timestamp.json"), current).unwrap();
    // A correctly enrolled client cannot silently switch repositories.
    let changed = client(b, &format!("{url}/different"), "state");
    assert!(plugins::refresh(&changed, None).await.is_err());
    // Server walks every component without following symlinks, including ancestors.
    std::os::unix::fs::symlink(&keys, repo.join("targets/leak")).unwrap();
    let http = reqwest::Client::new();
    assert!(
        !http
            .get(format!("{url}/targets/leak/root/1.pem"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    for invalid in ["../clock", "/etc/shadow", "clock/other"] {
        assert!(plugins::refresh(&c, Some(invalid)).await.is_err());
    }
    // TUF target bytes are rejected after tampering, even if catalog metadata remains signed.
    for e in std::fs::read_dir(repo.join("targets/plugins/clock")).unwrap() {
        std::fs::write(e.unwrap().path(), b"{}").unwrap();
    }
    assert!(plugins::refresh(&c, Some("clock")).await.is_err());
    task.abort();
    let _ = task.await;
}
#[tokio::test]
async fn threshold_missing_key_and_uncertain_rotation_are_refused() {
    let temp = fixture();
    let b = temp.path();
    let repo = b.join("public");
    let keys = b.join("private");
    publisher::init(&repo, &keys).await.unwrap();
    std::fs::create_dir(b.join("plugins")).unwrap();
    write_package(b, &package("1.0"));
    let key = std::fs::read_dir(keys.join("targets"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(key).unwrap();
    assert!(
        plugins::publish(&repo, &keys, &b.join("plugins"), 7)
            .await
            .is_err()
    );
    put(
        &repo.join(".root-rotation-1.json"),
        &value!({"phase":"prepared"}),
    );
    assert!(publisher::rotate_root(&repo, &keys).await.is_err());
}
#[test]
fn strict_catalog_transport_and_target_names() {
    let expiry = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let digest = "a".repeat(64);
    let row = value!({"id":"clock","name":"Clock","version":"1","description":"A clock","target":format!("plugins/clock/{digest}.json"),"bytes":20,"sha256":digest});
    let valid = value!({"schema":1,"sequence":1,"expires":expiry,"plugins":[row]});
    plugins::validate(&valid).unwrap();
    for (field, replacement) in [
        ("target", value!("../../private/key")),
        ("bytes", value!(true)),
        ("id", value!("../clock")),
        ("name", value!("bad\u{202e}label")),
        ("sha256", value!("A".repeat(64))),
    ] {
        let mut bad = valid.clone();
        bad["plugins"][0][field] = replacement;
        assert!(plugins::validate(&bad).is_err());
    }
    let mut repeated = valid.clone();
    repeated["plugins"] = value!([valid["plugins"][0], valid["plugins"][0]]);
    assert!(plugins::validate(&repeated).is_err());
    for url in [
        "http://example.org/metadata",
        "https://user:pass@example.org/metadata",
        "https://example.org/%2e%2e/metadata",
        "file:///etc/shadow",
    ] {
        assert!(transport::origin(url, true).is_err());
    }
    for path in [
        "/targets/%2e%2e/private/key",
        "/targets//key",
        "/metadata/",
        "/targets/key%00",
    ] {
        assert!(server::request_path(path).is_err());
    }
    let mut bad = package("1");
    bad["id"] = value!("../clock");
    assert!(plugins::identity(&json::canonical(&bad).unwrap()).is_err());
}
