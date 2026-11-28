// SPDX-License-Identifier: MIT
use chrono::{DateTime, Utc};
use enzimos_platform::{Error, Result, json, require};
use serde_json::Value;
use std::collections::BTreeSet;

pub use enzimos_platform::update_limits::{
    MAX_COHORT_BYTES as MAX_TOTAL, MAX_COHORT_FILES, MAX_PACKAGE_BYTES as MAX_PACKAGE, MAX_PACKAGES,
};
pub const MAX_JSON: usize = 2 * 1024 * 1024;
pub const MAX_CHANNEL_JSON: usize = 4 * 1024 * 1024;

fn text(v: &Value) -> Result<&str> {
    v.as_str()
        .ok_or_else(|| Error("invalid channel string".into()))
}
fn hash(v: &Value) -> Result<&str> {
    let s = text(v)?;
    require(
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "invalid channel SHA256",
    )?;
    Ok(s)
}
fn size(v: &Value, max: u64) -> Result<u64> {
    let n = v
        .as_u64()
        .ok_or_else(|| Error("invalid channel size".into()))?;
    require(n > 0 && n <= max, "channel size bound")?;
    Ok(n)
}
pub fn filename(s: &str) -> bool {
    s.len() <= 251
        && s.ends_with(".pkg.tar.zst")
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+:-".contains(&c))
}
pub fn validate(v: &Value, channel: &str, now: DateTime<Utc>) -> Result<()> {
    require(
        matches!(channel, "main" | "testing"),
        "unsupported update channel",
    )?;
    json::fields(
        v,
        "schema channel architecture sequence expires packages database",
    )?;
    require(
        v["schema"] == 1 && v["channel"] == channel && v["architecture"] == "x86_64",
        "unsupported update channel",
    )?;
    require(
        v["sequence"].as_u64().is_some_and(|n| n > 0),
        "invalid channel sequence",
    )?;
    let expiry = DateTime::parse_from_rfc3339(text(&v["expires"])?)
        .map_err(|_| Error("invalid channel expiry".into()))?;
    require(expiry > now, "update channel expired")?;
    let packages = v["packages"]
        .as_array()
        .ok_or_else(|| Error("package count bound".into()))?;
    require(
        !packages.is_empty() && packages.len() <= MAX_PACKAGES,
        "package count bound",
    )?;
    let (mut names, mut files, mut total) = (BTreeSet::new(), BTreeSet::new(), 0u64);
    for row in packages {
        json::fields(row, "name version file target signature bytes sha256")?;
        let name = text(&row["name"])?;
        require(
            name.len() <= 128
                && name
                    .as_bytes()
                    .first()
                    .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                && name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"@+_.-".contains(&c))
                && names.insert(name),
            "duplicate/invalid package name",
        )?;
        let version = text(&row["version"])?;
        require(
            version.len() <= 256
                && version
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && version
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".+_:~-".contains(&c)),
            "invalid package version",
        )?;
        let file = text(&row["file"])?;
        require(
            filename(file)
                && enzimos_policy::package_archive::filename_matches(file, name, version)
                && files.insert(file),
            "invalid package filename",
        )?;
        let sha = hash(&row["sha256"])?;
        let target = format!("packages/{sha}/{file}");
        require(
            row["target"] == target && row["signature"] == format!("{target}.sig"),
            "noncanonical package target",
        )?;
        total = total
            .checked_add(size(&row["bytes"], MAX_PACKAGE)?)
            .ok_or_else(|| Error("cohort size overflow".into()))?;
        require(total <= MAX_TOTAL, "cohort size bound")?;
    }
    require(
        names.contains("linux") && names.contains("linux-lts"),
        "complete regular and LTS kernel cohort required",
    )?;
    let db = &v["database"];
    json::fields(db, "target bytes sha256")?;
    let database_bytes = size(&db["bytes"], 32 * 1024 * 1024)?;
    require(total + database_bytes <= MAX_TOTAL, "cohort size bound")?;
    require(
        db["target"] == format!("databases/{}/verified.db", hash(&db["sha256"])?),
        "database bounds/path",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn package_row(name: &str) -> Value {
        let version = format!("1.{}-1", "0".repeat(100));
        let file = format!("{name}-{version}-x86_64.pkg.tar.zst");
        let sha256 = "c".repeat(64);
        let target = format!("packages/{sha256}/{file}");
        json!({
            "name": name, "version": version, "file": file, "target": target,
            "signature": format!("{target}.sig"), "bytes": 1, "sha256": sha256
        })
    }

    #[test]
    fn validates_and_decodes_a_full_channel_with_long_package_names() {
        let now = Utc::now();
        let mut packages = vec![package_row("linux"), package_row("linux-lts")];
        for i in 2..MAX_PACKAGES {
            packages.push(package_row(&format!("{}-{i:04}", "p".repeat(115))));
        }
        let sha256 = "d".repeat(64);
        let mut channel = json!({
            "schema": 1, "channel": "main", "architecture": "x86_64", "sequence": 1,
            "expires": (now + chrono::Duration::days(1)).to_rfc3339(),
            "packages": packages,
            "database": {"target": format!("databases/{sha256}/verified.db"), "bytes": 1, "sha256": sha256}
        });
        let bytes = json::canonical(&channel).unwrap();
        assert!(bytes.len() > MAX_JSON);
        validate(
            &json::decode(&bytes, MAX_CHANNEL_JSON).unwrap(),
            "main",
            now,
        )
        .unwrap();

        let packages = channel["packages"].as_array_mut().unwrap();
        packages.push(package_row("over-limit"));
        assert_eq!(
            validate(&channel, "main", now).unwrap_err().to_string(),
            "package count bound"
        );
    }
}
