// SPDX-License-Identifier: MIT
use enzimos_updates::package::verify_database;
use serde_json::{Value, json};
use std::io::Write;
fn row() -> Value {
    json!({"name":"linux","version":"1-1","file":"linux.pkg.tar.zst","bytes":8,"sha256":"a".repeat(64)})
}
fn desc() -> Vec<u8> {
    format!("%NAME%\nlinux\n\n%VERSION%\n1-1\n\n%FILENAME%\nlinux.pkg.tar.zst\n\n%CSIZE%\n8\n\n%SHA256SUM%\n{}\n","a".repeat(64)).into_bytes()
}
fn tar(directory: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let bytes = desc();
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    tar.append_data(&mut header, format!("{directory}/desc"), bytes.as_slice())
        .unwrap();
    tar.into_inner().unwrap()
}
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}
#[test]
fn tar_padding_and_concatenated_gzip_cannot_hide_a_duplicate_database_record() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("repo.db");
    let first = tar("linux-1-1");
    std::fs::write(&path, gzip(&first)).unwrap();
    assert!(verify_database(&path, &[row()]).is_ok());
    let mut padded = first.clone();
    padded.extend_from_slice(&first);
    std::fs::write(&path, gzip(&padded)).unwrap();
    assert!(verify_database(&path, &[row()]).is_err());
    let mut frames = gzip(&first);
    frames.extend(gzip(&first));
    std::fs::write(&path, frames).unwrap();
    assert!(verify_database(&path, &[row()]).is_err());
    std::fs::write(&path, gzip(&tar("foreign-1-1"))).unwrap();
    assert!(verify_database(&path, &[row()]).is_err());
    std::fs::write(&path, gzip(&first)).unwrap();
    assert!(verify_database(&path, &[row(), row()]).is_err());
}
#[test]
fn reaching_the_expanded_read_limit_does_not_count_as_database_eof() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("repo.db");
    let mut encoder = flate2::write::GzEncoder::new(
        std::fs::File::create(&path).unwrap(),
        flate2::Compression::fast(),
    );
    let body = tar("linux-1-1");
    encoder.write_all(&body).unwrap();
    let zeros = [0; 8192];
    for _ in 0..2048 {
        encoder.write_all(&zeros).unwrap();
    }
    encoder.finish().unwrap();
    assert!(verify_database(&path, &[row()]).is_err());
}
