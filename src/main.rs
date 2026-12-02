// SPDX-License-Identifier: MIT
use enzimos_platform::{Error, Result, files, json, require};
use enzimos_updates::{client::Client, live_epoch, plugin_catalog, publisher, server};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
fn options(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>> {
    require(args.len().is_multiple_of(2), "expected named options")?;
    let mut out = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        require(
            allowed.contains(&pair[0].as_str())
                && !pair[1].starts_with("--")
                && !pair[1].contains('\0'),
            "unknown option",
        )?;
        require(
            out.insert(pair[0].clone(), pair[1].clone()).is_none(),
            "duplicate option",
        )?;
    }
    Ok(out)
}
fn option<'a>(v: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str> {
    v.get(name)
        .map(String::as_str)
        .ok_or_else(|| Error(format!("missing {name}")))
}
fn path(v: &BTreeMap<String, String>, name: &str) -> Result<PathBuf> {
    let p = PathBuf::from(option(v, name)?);
    require(p.is_absolute(), "absolute path required")?;
    Ok(p)
}
fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v[name]
        .as_str()
        .ok_or_else(|| Error("configuration text field".into()))
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn configured(config: &Path, plugin: bool) -> Result<Option<Client>> {
    let owner = unsafe { libc::geteuid() };
    if !plugin {
        require(owner == 0, "root authorization required")?;
    }
    let config_owner = std::fs::symlink_metadata(config)?.uid();
    require(
        config_owner == 0 || config_owner == owner,
        "configuration owner",
    )?;
    let v = json::decode(
        &files::read(config, 128 * 1024, Some(config_owner), true)?,
        128 * 1024,
    )?;
    if !plugin && v.get("source").is_some() {
        match v["source"].as_str() {
            Some("rolling") => {
                json::fields(&v, "schema source")?;
                require(
                    v["schema"] == 1 && config == Path::new("/etc/enzimos/updates.json"),
                    "rolling uses the installed update configuration",
                )?;
                return Ok(None);
            }
            Some("tuf-cohort") => {}
            _ => return Err(Error("unknown system update source".into())),
        }
    }
    json::fields(
        &v,
        if plugin {
            "schema root state metadata_url targets_url lab_http"
        } else if v.get("source").is_some() {
            "schema source root state metadata_url targets_url channel lab_http"
        } else {
            "schema root state metadata_url targets_url channel lab_http"
        },
    )?;
    require(
        v["schema"].as_u64() == Some(1) && v["lab_http"].is_boolean(),
        "configuration schema",
    )?;
    let lab = v["lab_http"].as_bool().unwrap();
    let state = Path::new(text(&v, "state")?);
    if !plugin {
        require(
            lab || state == Path::new("/var/lib/enzimos-control/updates"),
            "production TUF state must survive rollback",
        )?;
    }
    Client::new(
        state,
        Path::new(text(&v, "root")?),
        text(&v, "metadata_url")?,
        text(&v, "targets_url")?,
        if plugin { "main" } else { text(&v, "channel")? },
        lab,
        owner,
        Path::new("/etc/pacman.d/gnupg"),
    )
    .map(Some)
}
use std::os::unix::fs::MetadataExt;
async fn run() -> Result<Value> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let command = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| Error("missing command".into()))?;
    match command {
        "--help" | "help" => {
            require(args.len() == 1, "unexpected help options")?;
            println!(
                "enzimos-updates init|publish|plugin-publish|rotate-root|renew-timestamp|serve|check|refresh|apply|status|plugin-check|plugin-download|live-epoch-publish|live-epoch-refresh"
            );
            Ok(Value::Null)
        }
        "live-epoch-publish" => {
            let v = options(
                &args[1..],
                &["--repository", "--keys", "--channel", "--manifest"],
            )?;
            publisher::publish_live(
                &path(&v, "--repository")?,
                &path(&v, "--keys")?,
                option(&v, "--channel")?,
                &path(&v, "--manifest")?,
            )
            .await
        }
        "live-epoch-refresh" => {
            require(args.len() == 1, "unexpected live refresh options")?;
            live_epoch::refresh().await
        }
        "init" | "publish" | "rotate-root" | "renew-timestamp" | "plugin-publish" => {
            let allowed = match command {
                "publish" => vec![
                    "--repository",
                    "--keys",
                    "--packages",
                    "--database",
                    "--channel",
                ],
                "plugin-publish" => vec!["--repository", "--keys", "--packages"],
                _ => vec!["--repository", "--keys"],
            };
            let v = options(&args[1..], &allowed)?;
            let repo = path(&v, "--repository")?;
            let keys = path(&v, "--keys")?;
            match command {
                "init" => publisher::init(&repo, &keys).await,
                "rotate-root" => publisher::rotate_root(&repo, &keys).await,
                "renew-timestamp" => publisher::renew_timestamp(&repo, &keys).await,
                "plugin-publish" => {
                    plugin_catalog::publish(&repo, &keys, &path(&v, "--packages")?, 7).await
                }
                _ => {
                    publisher::publish(
                        &repo,
                        &keys,
                        &path(&v, "--packages")?,
                        &path(&v, "--database")?,
                        v.get("--channel").map_or("main", String::as_str),
                        7,
                    )
                    .await
                }
            }
        }
        "serve" => {
            let v = options(&args[1..], &["--repository", "--port"])?;
            let port = v
                .get("--port")
                .map(|s| s.parse::<u16>())
                .transpose()
                .map_err(|_| Error("server port".into()))?
                .unwrap_or(8080);
            require(port > 0, "server port")?;
            server::serve(&path(&v, "--repository")?, port).await?;
            Ok(Value::Null)
        }
        "check" | "refresh" | "apply" | "status" | "plugin-check" | "plugin-download" => {
            let plugin = command.starts_with("plugin-");
            let allowed = if command == "plugin-download" {
                vec!["--config", "--id"]
            } else {
                vec!["--config"]
            };
            let v = options(&args[1..], &allowed)?;
            let config = v
                .get("--config")
                .map_or("/etc/enzimos/updates.json", String::as_str);
            let client = configured(Path::new(config), plugin)?;
            let migration = !plugin
                && config == "/etc/enzimos/updates.json"
                && enzimos_policy::rolling_update::source()?
                    == enzimos_policy::rolling_update::Source::Migration;
            if client.is_none() || migration {
                return match command {
                    "apply" => enzimos_updates::apply_runtime::run_policy(&mut emit_progress),
                    "check" | "refresh" | "status" => enzimos_updates::rolling_client::run(command),
                    _ => Err(Error("rolling command refused".into())),
                };
            }
            let client = client.ok_or_else(|| Error("missing TUF enrollment".into()))?;
            if command == "status" {
                match files::read_optional(
                    &client.state.join(format!("status-{}.json", client.channel)),
                    2 * 1024 * 1024,
                    Some(0),
                    true,
                )? {
                    Some(b) => {
                        let status = json::decode(&b, 2 * 1024 * 1024)?;
                        enzimos_updates::client_status::validate(&status, &client.channel)?;
                        Ok(status)
                    }
                    None => Ok(value!({"status":"not-checked"})),
                }
            } else if command == "refresh" {
                enzimos_updates::refresh_runtime::refresh(&client).await
            } else if command == "apply" {
                enzimos_updates::apply_runtime::apply(&client, &mut emit_progress).await
            } else if plugin {
                plugin_catalog::refresh(
                    &client,
                    if command == "plugin-download" {
                        Some(option(&v, "--id")?)
                    } else {
                        None
                    },
                )
                .await
            } else {
                client.refresh(false).await
            }
        }
        _ => Err(Error("unknown or unavailable command".into())),
    }
}
fn emit_progress(phase: &Value) -> Result<()> {
    use std::io::Write;
    let mut bytes = json::canonical(phase)?;
    bytes.push(b'\n');
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&bytes)?;
    stdout.flush()?;
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
#[allow(unsafe_code, reason = "Linux syscall ABI (prctl, setrlimit).")]
async fn main() {
    let protected = {
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let descriptors = libc::rlimit {
            rlim_cur: enzimos_platform::update_limits::COHORT_NOFILE,
            rlim_max: enzimos_platform::update_limits::COHORT_NOFILE,
        };
        require(
            unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) } == 0
                && unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0
                && unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &descriptors) } == 0,
            "updates process protection unavailable",
        )
    };
    let result = match protected {
        Ok(()) => run().await,
        Err(error) => Err(error),
    };
    match result {
        Ok(v) => {
            if !v.is_null() {
                println!("{v}");
            }
        }
        Err(e) => {
            eprintln!("{}", value!({"status":"failed","message":e.to_string()}));
            std::process::exit(1);
        }
    }
}
