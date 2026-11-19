// SPDX-License-Identifier: MIT
use chrono::{Duration, Utc};
use enzimos_updates::channel;
use serde_json::{Value, json};

fn channel_document() -> Value {
    let digest = "a".repeat(64);
    let packages = ["linux", "linux-lts"].map(|name| {
        let file = format!("{name}-1-1-x86_64.pkg.tar.zst");
        let target = format!("packages/{digest}/{file}");
        json!({"name":name,"version":"1-1","file":file,"target":target,
               "signature":format!("{target}.sig"),"bytes":1,"sha256":digest})
    });
    json!({"schema":1,"channel":"main","architecture":"x86_64","sequence":1,
           "expires":(Utc::now()+Duration::hours(1)).to_rfc3339(),"packages":packages,
           "database":{"target":format!("databases/{digest}/verified.db"),"bytes":1,"sha256":digest}})
}

#[test]
fn reject_signed_aliases_before_download_or_admission() {
    let valid = channel_document();
    channel::validate(&valid, "main", Utc::now()).unwrap();
    for file in [
        "vendor-linux.pkg.tar.zst",
        "linux-2-1-x86_64.pkg.tar.zst",
        "linux-lts-1-1-x86_64.pkg.tar.zst",
    ] {
        let mut document = valid.clone();
        let row = &mut document["packages"][0];
        let target = format!("packages/{}/{file}", "a".repeat(64));
        row["file"] = json!(file);
        row["target"] = json!(target);
        row["signature"] = json!(format!("{target}.sig"));
        let error = channel::validate(&document, "main", Utc::now()).unwrap_err();
        assert_eq!(error.0, "invalid package filename");
    }
}
