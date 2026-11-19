// SPDX-License-Identifier: MIT
//! Exact downloaded/check-only status binds the authenticated channel bytes.
use enzimos_platform::{Error, Result, json, require};
use serde_json::Value;
pub fn validate(body: &Value, channel: &str) -> Result<()> {
    let downloaded = body["downloaded"] == true;
    json::fields(
        body,
        if downloaded {
            "schema channel sequence expires channel_sha256 packages downloaded cohort"
        } else {
            "schema channel sequence expires channel_sha256 packages downloaded"
        },
    )?;
    require(
        body["schema"] == 1
            && body["channel"] == channel
            && matches!(channel, "main" | "testing")
            && body["downloaded"].is_boolean()
            && body["sequence"].as_u64().is_some_and(|n| n > 0)
            && body["packages"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= crate::channel::MAX_PACKAGES as u64),
        "update status exact scalar bindings",
    )?;
    enzimos_policy::identity::sha(
        body["channel_sha256"]
            .as_str()
            .ok_or_else(|| Error("status channel digest type".into()))?,
    )?;
    let expiry = body["expires"]
        .as_str()
        .ok_or_else(|| Error("status expiry type".into()))?;
    chrono::DateTime::parse_from_rfc3339(expiry)
        .map_err(|_| Error("status expiry encoding".into()))?;
    if downloaded {
        require(
            crate::cache::cohort_name(
                body["cohort"]
                    .as_str()
                    .ok_or_else(|| Error("status cohort type".into()))?,
                channel,
            )? == body["sequence"].as_u64().unwrap(),
            "status cohort differs from authenticated sequence",
        )?;
    }
    Ok(())
}
