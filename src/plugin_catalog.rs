// SPDX-License-Identifier: MIT
//! Signed discovery is deliberately separate from installation and permission grants.
use crate::{
    client::{Client, target_bytes},
    publisher,
};
use chrono::{Duration, Utc};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{collections::BTreeSet, path::Path, time::Duration as Budget};
use tough::{
    editor::RepositoryEditor,
    schema::{Signed, Targets},
};
pub const MAX_PACKAGE: usize = 1024 * 1024;
pub const MAX_CATALOG: usize = 128 * 1024;
pub const CATALOG_TARGET: &str = "plugins/catalog.json";
pub fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}
fn sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .ok_or_else(|| Error("plugin text field".into()))
}
fn label(s: &str, max: usize) -> Result<()> {
    require(!s.trim().is_empty()&&s.chars().count()<=max&&!s.chars().any(|c|c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')),"invalid plugin label")
}
pub fn identity(body: &[u8]) -> Result<Value> {
    let v = json::decode(body, MAX_PACKAGE)?;
    json::fields(
        &v,
        "format id name version description permissions elements settings program",
    )?;
    require(
        v["format"].as_u64() == Some(1) && id(text(&v, "id")?) && version(text(&v, "version")?),
        "plugin identity/format",
    )?;
    label(text(&v, "name")?, 64)?;
    label(text(&v, "description")?, 512)?;
    let program = text(&v, "program")?;
    require(
        program.len() <= 512 * 1024 && !program.contains('\0'),
        "plugin program bound",
    )?;
    // The shell's native Package parser owns permission, rendering and execution semantics.
    Ok(v)
}
pub fn validate(v: &Value) -> Result<()> {
    json::fields(v, "schema sequence expires plugins")?;
    require(
        v["schema"].as_u64() == Some(1) && v["sequence"].as_u64().is_some_and(|n| n > 0),
        "plugin catalog version",
    )?;
    let expiry = chrono::DateTime::parse_from_rfc3339(text(v, "expires")?)
        .map_err(|_| Error("plugin expiry".into()))?;
    require(expiry > Utc::now(), "plugin catalog expired")?;
    let rows = v["plugins"]
        .as_array()
        .ok_or_else(|| Error("plugin catalog rows".into()))?;
    require(rows.len() <= 32, "plugin catalog count")?;
    let mut seen = BTreeSet::new();
    for row in rows {
        json::fields(row, "id name version description target bytes sha256")?;
        let name = text(row, "id")?;
        let digest = text(row, "sha256")?;
        require(
            id(name) && seen.insert(name) && version(text(row, "version")?) && sha(digest),
            "plugin catalog identity",
        )?;
        label(text(row, "name")?, 64)?;
        label(text(row, "description")?, 512)?;
        require(
            row["bytes"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= MAX_PACKAGE as u64)
                && text(row, "target")? == format!("plugins/{name}/{digest}.json"),
            "plugin target binding",
        )?;
    }
    Ok(())
}
pub async fn publish(repo: &Path, keys: &Path, packages: &Path, days: i64) -> Result<Value> {
    publisher::separate(repo, keys)?;
    require((1..=30).contains(&days), "plugin lifetime bound")?;
    let owner = publisher::current_owner();
    let _lock = files::Lock::acquire(&repo.join(".publish.lock"), owner)?;
    publisher::rotation_guard(repo)?;
    let root = publisher::root(repo)?;
    let sequence = publisher::version(repo, &root)?;
    let mut editor = RepositoryEditor::new(repo.join("metadata/root.json"))
        .await
        .map_err(|_| Error("plugin publisher root".into()))?;
    if repo.join("metadata/targets.json").exists() {
        let previous: Signed<Targets> = publisher::document(&repo.join("metadata/targets.json"))?;
        root.verify_role(&previous)
            .map_err(|_| Error("previous plugin signatures".into()))?;
        editor
            .targets(previous)
            .map_err(|_| Error("previous plugin targets".into()))?;
    }
    let _held = files::directory(packages, Some(owner))?;
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let stage = tempfile::Builder::new()
        .prefix(".plugin-publish-")
        .tempdir_in(repo)?;
    let mut count = 0;
    for entry in std::fs::read_dir(packages)? {
        count += 1;
        require(count <= 128, "plugin source enumeration bound")?;
        let path = entry?.path();
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        require(rows.len() < 32, "plugin publisher count")?;
        let body = files::read(&path, MAX_PACKAGE, Some(owner), true)?;
        let item = identity(&body)?;
        let name = text(&item, "id")?;
        require(seen.insert(name.to_owned()), "duplicate plugin identity")?;
        let digest = json::sha256(&body);
        let target = format!("plugins/{name}/{digest}.json");
        let inspected = stage.path().join(format!("{name}.json"));
        files::atomic(&inspected, &body, 0o600, Some(owner), false)?;
        publisher::add_target(repo, &mut editor, &target, &inspected).await?;
        rows.push(value!({"id":name,"name":item["name"],"version":item["version"],"description":item["description"],"target":target,"bytes":body.len(),"sha256":digest}));
    }
    rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let expiry = Utc::now() + Duration::days(days);
    let catalog =
        value!({"schema":1,"sequence":sequence,"expires":expiry.to_rfc3339(),"plugins":rows});
    validate(&catalog)?;
    let body = json::canonical(&catalog)?;
    require(body.len() <= MAX_CATALOG, "plugin catalog bytes")?;
    let path = stage.path().join("catalog.json");
    files::atomic(&path, &body, 0o600, Some(owner), false)?;
    publisher::add_target(repo, &mut editor, CATALOG_TARGET, &path).await?;
    let expiry = expiry
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        .parse()
        .map_err(|_| Error("plugin expiry".into()))?;
    publisher::commit_editor(repo, keys, editor, sequence, expiry).await?;
    Ok(value!({"schema":1,"sequence":sequence,"plugins":rows.len(),"installed":false}))
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
pub async fn refresh(client: &Client, plugin: Option<&str>) -> Result<Value> {
    if let Some(name) = plugin {
        require(id(name), "invalid requested plugin")?;
    }
    let owner = unsafe { libc::geteuid() };
    let _lock = files::Lock::acquire(&client.state.join("lock"), owner)?;
    let repo = client.repository(Budget::from_secs(180)).await?;
    let result = refresh_verified(client, &repo.repository, plugin, owner).await;
    repo.persist()?;
    result
}
async fn refresh_verified(
    client: &Client,
    repo: &tough::Repository,
    plugin: Option<&str>,
    owner: u32,
) -> Result<Value> {
    let body = target_bytes(repo, CATALOG_TARGET, MAX_CATALOG as u64).await?;
    let catalog = json::decode(&body, MAX_CATALOG)?;
    validate(&catalog)?;
    let previous = client.state.join("catalog.json");
    if let Some(old) = files::read_optional(&previous, MAX_CATALOG, Some(owner), true)? {
        let v = json::decode(&old, MAX_CATALOG)?;
        let n = v["sequence"]
            .as_u64()
            .ok_or_else(|| Error("invalid prior plugin sequence".into()))?;
        let new = catalog["sequence"].as_u64().unwrap();
        require(
            new >= n && (new != n || body == old),
            "plugin catalog rollback or changed sequence",
        )?;
    }
    let mut result = value!({"schema":1,"catalog":catalog,"installed":false,"enabled":false,"permissions_granted":false});
    if let Some(name) = plugin {
        let row = catalog["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == name)
            .ok_or_else(|| Error("plugin absent from current catalog".into()))?;
        let package = target_bytes(repo, text(row, "target")?, MAX_PACKAGE as u64).await?;
        require(
            package.len() as u64 == row["bytes"].as_u64().unwrap()
                && json::sha256(&package) == text(row, "sha256")?,
            "plugin catalog/target mismatch",
        )?;
        let item = identity(&package)?;
        for k in ["id", "name", "version", "description"] {
            require(item[k] == row[k], "plugin package identity mismatch")?;
        }
        let downloads = client.state.join("downloads");
        files::ensure_directory(&downloads, 0o700, owner)?;
        let count = std::fs::read_dir(&downloads)?.take(129).count();
        require(count <= 128, "plugin cache filesystem bound")?;
        let index = client.state.join("downloads.json");
        let old = match files::read_optional(&index, MAX_CATALOG, Some(owner), true)? {
            Some(b) => json::decode(&b, MAX_CATALOG)?,
            None => value!([]),
        };
        let history = old
            .as_array()
            .ok_or_else(|| Error("plugin cache index".into()))?;
        require(history.len() <= 64, "plugin cache index bound")?;
        let mut seen = BTreeSet::new();
        for r in history {
            json::fields(r, "id sha256")?;
            require(
                id(text(r, "id")?)
                    && sha(text(r, "sha256")?)
                    && seen.insert((text(r, "id")?, text(r, "sha256")?)),
                "plugin cache entry",
            )?;
        }
        let entry = value!({"id":name,"sha256":row["sha256"]});
        let mut retained = history
            .iter()
            .filter(|r| **r != entry)
            .cloned()
            .collect::<Vec<_>>();
        retained.push(entry);
        let mut counts = std::collections::BTreeMap::new();
        retained.reverse();
        retained.retain(|r| {
            let n = counts
                .entry(r["id"].as_str().unwrap().to_owned())
                .or_insert(0);
            *n += 1;
            *n <= 2
        });
        retained.truncate(64);
        retained.reverse();
        let destination = downloads.join(format!("{name}-{}.json", text(row, "sha256")?));
        files::atomic(&destination, &package, 0o600, Some(owner), true)?;
        files::atomic(
            &index,
            &json::canonical(&value!(retained))?,
            0o600,
            Some(owner),
            true,
        )?;
        for r in history {
            if !retained.contains(r) {
                let path =
                    downloads.join(format!("{}-{}.json", text(r, "id")?, text(r, "sha256")?));
                if files::read_optional(&path, MAX_PACKAGE, Some(owner), true)?.is_some() {
                    std::fs::remove_file(path)?;
                }
            }
        }
        files::directory(&downloads, Some(owner))?.sync_all()?;
        result["download"] = value!({"path":destination,"bytes":package.len(),"sha256":row["sha256"],"id":item["id"],"version":item["version"]});
    }
    files::atomic(&previous, &body, 0o600, Some(owner), true)?;
    Ok(result)
}
