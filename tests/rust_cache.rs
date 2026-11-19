// SPDX-License-Identifier: MIT
use enzimos_platform::{files, json};
use enzimos_updates::cache::{self, Cache};
use std::{os::unix::fs::PermissionsExt, path::Path};
#[test]
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn cache_uses_current_hash_and_refuses_path_link_and_private_mode_changes() {
    let work = std::path::PathBuf::from(
        std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    );
    let temp = tempfile::Builder::new()
        .prefix("rust-cache-fixture-")
        .tempdir_in(work)
        .unwrap();
    let root = temp.path();
    let owner = unsafe { libc::geteuid() };
    let state = root.join("state");
    files::create_directory(&state, 0o700, owner).unwrap();
    let cohort = state.join("cohort-main-1");
    files::create_directory(&cohort, 0o700, owner).unwrap();
    let packages = cohort.join("packages");
    files::create_directory(&packages, 0o700, owner).unwrap();
    let destination = root.join("destination");
    files::create_directory(&destination, 0o700, owner).unwrap();
    files::atomic(
        &state.join("download-main.json"),
        br#"{"cohort":"cohort-main-1"}"#,
        0o600,
        Some(owner),
        false,
    )
    .unwrap();
    let name = "linux-1-1-x86_64.pkg.tar.zst";
    let body = b"verified package bytes";
    files::atomic(&packages.join(name), body, 0o600, Some(owner), false).unwrap();
    let sha = sha2::Sha256::digest(body);
    let cache = Cache::load(&state, "main", owner).unwrap();
    assert!(
        cache
            .copy(name, &destination.join("first"), body.len() as u64, &sha)
            .unwrap()
    );
    assert_eq!(std::fs::read(destination.join("first")).unwrap(), body);
    assert!(
        !cache
            .copy(
                name,
                &destination.join("wrong"),
                body.len() as u64,
                &[0; 32]
            )
            .unwrap()
    );
    assert!(!destination.join("wrong").exists());
    assert!(
        cache
            .copy("../escape", &destination.join("escape"), 1, &sha)
            .is_err()
    );
    std::fs::set_permissions(packages.join(name), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        cache
            .copy(name, &destination.join("public"), body.len() as u64, &sha)
            .is_err()
    );
    std::fs::remove_file(packages.join(name)).unwrap();
    std::os::unix::fs::symlink(destination.join("first"), packages.join(name)).unwrap();
    assert!(
        cache
            .copy(name, &destination.join("link"), body.len() as u64, &sha)
            .is_err()
    );
    assert!(cache::cohort_name("cohort-main-01", "main").is_err());
    assert!(cache::cohort_name("cohort-testing-1", "main").is_err());
    files::atomic(
        &state.join("download-main.json"),
        &json::canonical(&serde_json::json!({"cohort":"../../etc"})).unwrap(),
        0o600,
        Some(owner),
        true,
    )
    .unwrap();
    assert!(Cache::load(&state, "main", owner).is_err());
}
use sha2::Digest;
