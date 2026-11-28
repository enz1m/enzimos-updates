// SPDX-License-Identifier: MIT
//! Explicit apply admits verified downloads, then executes retained native policy.
use crate::{client::Client, refresh_runtime};
use enzimos_platform::{Error, Result, files, json, process, require};
use serde_json::{Value, json as value};
use std::{path::Path, time::Duration};
const POLICY: &str = "/usr/lib/enzimos-native/enzimos-policy";
#[derive(Default)]
pub struct Stream {
    buffer: Vec<u8>,
    phases: usize,
    terminal: Option<Value>,
    failure: Option<String>,
}
impl Stream {
    pub fn feed(
        &mut self,
        bytes: &[u8],
        progress: &mut dyn FnMut(&Value) -> Result<()>,
    ) -> Result<()> {
        for byte in bytes {
            require(
                self.terminal.is_none() && self.failure.is_none(),
                "native apply output after terminal receipt",
            )?;
            if *byte != b'\n' {
                require(self.buffer.len() < 65536, "native apply reply line bound")?;
                self.buffer.push(*byte);
                continue;
            }
            require(!self.buffer.is_empty(), "empty native apply reply")?;
            let line = std::mem::take(&mut self.buffer);
            let document = json::decode(&line, 65536)?;
            if document.get("phase").is_some() {
                json::fields(&document, "phase")?;
                let phases = ["capturing", "transferring", "finishing"];
                require(
                    self.phases < phases.len() && document["phase"] == phases[self.phases],
                    "native apply progress skipped or replayed",
                )?;
                self.phases += 1;
                progress(&document)?;
            } else if document.get("error").is_some() {
                json::fields(&document, "error")?;
                let message = document["error"]
                    .as_str()
                    .ok_or_else(|| Error("native apply error type".into()))?;
                require(
                    !message.is_empty() && message.len() <= 4096,
                    "native apply error bound",
                )?;
                self.failure = Some(message.into());
            } else if document["status"] == "failed-no-change" {
                json::fields(&document, "generation status message reboot_requested")?;
                require(
                    document["reboot_requested"] == false && (1..=2).contains(&self.phases),
                    "native failed rolling apply state differs",
                )?;
                let message = document["message"]
                    .as_str()
                    .filter(|message| !message.is_empty() && message.len() <= 1024)
                    .ok_or_else(|| Error("native rolling failure message differs".into()))?;
                self.failure = Some(message.into());
            } else {
                let postponed = document["status"] == "postponed";
                let noop = postponed || document["status"] == "up-to-date-no-new-generation";
                json::fields(
                    &document,
                    if noop {
                        "generation status reboot_requested"
                    } else {
                        "generation status reboot_requested installed_qualification"
                    },
                )?;
                let generation = document["generation"]
                    .as_str()
                    .ok_or_else(|| Error("native apply generation missing".into()))?;
                require(
                    generation.strip_prefix("api-").is_some_and(|id| {
                        id.len() == 32
                            && id
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    }) && document["reboot_requested"] == false
                        && if noop {
                            self.phases == 1
                        } else {
                            self.phases == 3
                                && document["status"] == "prepared-not-rebooted"
                                && document["installed_qualification"] == false
                        },
                    "native apply terminal behavior differs",
                )?;
                self.terminal = Some(
                    value!({"generation":generation,"status":if postponed {"postponed"} else if noop {"up-to-date"} else {"prepared-not-rebooted"},"reboot_requested":false}),
                );
            }
        }
        Ok(())
    }
    pub fn finish(self, success: bool) -> Result<Value> {
        require(self.buffer.is_empty(), "truncated native apply reply")?;
        if let Some(message) = self.failure {
            return Err(Error(message));
        }
        require(
            success,
            "native apply failed; retained transaction requires review",
        )?;
        self.terminal
            .ok_or_else(|| Error("native apply lacks a terminal receipt".into()))
    }
}
pub async fn apply(
    client: &Client,
    progress: &mut dyn FnMut(&Value) -> Result<()>,
) -> Result<Value> {
    refresh_runtime::download_and_admit(client).await?;
    run_policy(progress)
}

pub fn run_policy(progress: &mut dyn FnMut(&Value) -> Result<()>) -> Result<Value> {
    let parent = files::directory(Path::new("/usr/lib/enzimos-native"), Some(0))?;
    let image = files::open_relative(&parent, Path::new("enzimos-policy"))?;
    let mut stream = Stream::default();
    let output = process::run_pinned_stream(
        POLICY,
        &image,
        &["update", "apply"],
        &[],
        Duration::from_secs(3600),
        2 * 1024 * 1024,
        &[],
        &mut |bytes| stream.feed(bytes, progress),
    )?;
    stream.finish(output.status.success())
}
