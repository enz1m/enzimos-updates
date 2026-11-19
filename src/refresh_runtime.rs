// SPDX-License-Identifier: MIT
//! Admission retains the initial transition and independent authority observations.
use crate::{admission, client::Client, refresh_network};
use enzimos_platform::{Result, require};
use enzimos_policy::{authority_mount::Authority, transition_idle::Snapshot};
use serde_json::Value;
pub async fn refresh(client: &Client) -> Result<Value> {
    validate(client)?;
    let checked = std::sync::Mutex::new(None::<std::time::Instant>);
    download_and_admit_checked(client, &|| {
        let mut last = checked
            .lock()
            .map_err(|_| enzimos_platform::Error("network policy unavailable".into()))?;
        if last.is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(1)) {
            refresh_network::observe()?;
            *last = Some(std::time::Instant::now());
        }
        Ok(())
    })
    .await
}
fn validate(client: &Client) -> Result<()> {
    enzimos_policy::namespaces::initial()?;
    enzimos_policy::operation::root_only()?;
    require(
        client.state == std::path::Path::new("/var/lib/enzimos-control/updates"),
        "admitted update cache must survive rollback in the independent control subvolume",
    )?;
    Ok(())
}
/// An explicit manual apply preserves its permission to use a metered network.
pub async fn download_and_admit(client: &Client) -> Result<Value> {
    download_and_admit_checked(client, &|| Ok(())).await
}
async fn download_and_admit_checked(
    client: &Client,
    check: &(dyn Fn() -> Result<()> + Send + Sync),
) -> Result<Value> {
    validate(client)?;
    let status = client.refresh_checked(true, check).await?;
    let mut original = None;
    admission::admit(client, &status, || {
        if original.is_none() {
            let snapshot = Snapshot::online()?;
            let authority = Authority::observe(&snapshot.guard)?;
            let hashes = authority.hashes()?;
            let cache = enzimos_platform::files::directory(&client.state, Some(0))?;
            require(
                enzimos_platform::mount_identity::id(std::os::fd::AsFd::as_fd(&cache), true)?
                    == snapshot.guard.control_mount_id(),
                "update cache must belong to the original independent control mount",
            )?;
            require(
                client.keyring == std::path::Path::new(enzimos_policy::authority_mount::PATH),
                "refresh requires the independent installed authority",
            )?;
            original = Some((snapshot, authority, hashes));
        }
        let (snapshot, authority, hashes) = original.as_ref().unwrap();
        snapshot.recheck()?;
        authority.recheck(&snapshot.guard)?;
        require(
            authority.hashes()? == *hashes,
            "original independent authority changed during admission",
        )
    })
}
