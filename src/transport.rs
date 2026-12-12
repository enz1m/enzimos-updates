// SPDX-License-Identifier: MIT
use async_trait::async_trait;
use enzimos_platform::{Error, Result, require};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use tough::{Transport, TransportError, TransportErrorKind, TransportStream};
use url::Url;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Origin {
    scheme: String,
    host: String,
    port: u16,
}
/// Preserve python-tuf's published layout while Tough prepends the digest to
/// the entire logical name. Metadata and its signed hashes remain unchanged.
pub fn repository_target_path(relative: &str) -> Result<String> {
    let (first, rest) = relative.split_once('/').unwrap_or((relative, ""));
    let (digest, name) = first
        .split_once('.')
        .ok_or_else(|| Error("consistent target digest required".into()))?;
    require(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && !name.is_empty(),
        "consistent target digest required",
    )?;
    let logical = if rest.is_empty() {
        name.to_owned()
    } else {
        format!("{name}/{rest}")
    };
    require(
        logical.split('/').all(|s| !matches!(s, "" | "." | ".."))
            && !logical.contains(['\\', '\0']),
        "canonical target path required",
    )?;
    let path = std::path::Path::new(&logical);
    let file = path
        .file_name()
        .and_then(|p| p.to_str())
        .ok_or_else(|| Error("target filename".into()))?;
    let parent = path.parent().and_then(|p| p.to_str()).unwrap_or("");
    Ok(if parent.is_empty() {
        format!("{digest}.{file}")
    } else {
        format!("{parent}/{digest}.{file}")
    })
}
pub fn origin(raw: &str, lab: bool) -> Result<Origin> {
    // URL parsers normalize dot segments. Check the supplied text first so an
    // ambiguous enrollment URL is refused instead of silently canonicalized.
    let rest = raw
        .split_once("://")
        .ok_or_else(|| Error("invalid update URL".into()))?
        .1;
    let path = rest.find('/').map_or("", |i| &rest[i..]);
    let decoded = percent_decode_str(path)
        .decode_utf8()
        .map_err(|_| Error("invalid update URL encoding".into()))?;
    require(
        !decoded.contains('\\')
            && !decoded.chars().any(char::is_control)
            && decoded.split('/').all(|s| !matches!(s, "." | "..")),
        "noncanonical update URL",
    )?;
    let url = Url::parse(raw).map_err(|_| Error("invalid update URL".into()))?;
    require(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid update URL",
    )?;
    let host = url
        .host()
        .ok_or_else(|| Error("invalid update URL host".into()))?;
    let loopback = matches!(host,url::Host::Ipv4(ip) if ip==std::net::Ipv4Addr::LOCALHOST || ip==std::net::Ipv4Addr::new(10,0,2,2))
        || matches!(host,url::Host::Ipv6(ip) if ip==std::net::Ipv6Addr::LOCALHOST);
    require(
        url.scheme() == "https" || lab && url.scheme() == "http" && loopback,
        "HTTPS required; lab HTTP only on loopback/QEMU host",
    )?;
    Ok(Origin {
        scheme: url.scheme().into(),
        host: host.to_string(),
        port: url
            .port_or_known_default()
            .ok_or_else(|| Error("invalid update URL port".into()))?,
    })
}
// Only a machine administrator may route the privileged verifier. Never
// import session variables or evaluate a desktop PAC script in this process.
fn update_proxy(config: &[u8]) -> Result<reqwest::Proxy> {
    let invalid = || Error("invalid system update proxy".into());
    let text = std::str::from_utf8(config).map_err(|_| invalid())?.trim();
    let url = Url::parse(text).map_err(|_| invalid())?;
    require(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !text.chars().any(char::is_whitespace),
        "invalid system update proxy",
    )?;
    reqwest::Proxy::https(url).map_err(|_| invalid())
}

#[derive(Clone, Debug)]
pub struct Fetcher {
    client: reqwest::Client,
    allowed: BTreeSet<Origin>,
    metadata_prefix: String,
    targets_prefix: String,
    lab: bool,
    budget: Duration,
}
impl Fetcher {
    pub fn new(urls: &[&str], lab: bool, budget: Duration) -> Result<Self> {
        let allowed = urls
            .iter()
            .map(|u| origin(u, lab))
            .collect::<Result<BTreeSet<_>>>()?;
        let mut builder = reqwest::Client::builder().no_proxy();
        if !lab
            && let Some(config) = enzimos_platform::files::read_optional(
                std::path::Path::new("/etc/enzimos-update-proxy.conf"),
                1024,
                Some(0),
                true,
            )?
        {
            builder = builder.proxy(update_proxy(&config)?);
        }
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(20))
            .user_agent("enzimOS-updates/2")
            .build()
            .map_err(|_| Error("TLS transport unavailable".into()))?;
        let metadata_prefix = Url::parse(
            urls.first()
                .ok_or_else(|| Error("metadata origin required".into()))?,
        )
        .map_err(|_| Error("invalid metadata origin".into()))?
        .path()
        .trim_end_matches('/')
        .to_owned()
            + "/";
        let targets_prefix = Url::parse(
            urls.get(1)
                .ok_or_else(|| Error("target origin required".into()))?,
        )
        .map_err(|_| Error("invalid target origin".into()))?
        .path()
        .trim_end_matches('/')
        .to_owned()
            + "/";
        Ok(Self {
            client,
            allowed,
            metadata_prefix,
            targets_prefix,
            lab,
            budget,
        })
    }
}
#[async_trait]
impl Transport for Fetcher {
    async fn fetch(&self, mut url: Url) -> std::result::Result<TransportStream, TransportError> {
        let failure = || TransportError::new(TransportErrorKind::Other, "configured update origin");
        let requested = origin(url.as_str(), self.lab).map_err(|_| failure())?;
        if !self.allowed.contains(&requested) {
            return Err(failure());
        }
        // The budget covers one metadata file or one target, not the whole refresh:
        // a large cohort on a slow link completes target by target across attempts.
        let deadline = Instant::now() + self.budget;
        if let Some(relative) = url.path().strip_prefix(&self.targets_prefix) {
            let path = repository_target_path(relative).map_err(|_| failure())?;
            url.set_path(&(self.targets_prefix.clone() + &path));
        }
        let response = tokio::time::timeout(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(20)),
            self.client.get(url.clone()).send(),
        )
        .await
        .map_err(|_| failure())?
        .map_err(|_| failure())?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(TransportError::new(
                TransportErrorKind::FileNotFound,
                "configured update origin",
            ));
        }
        if !response.status().is_success() || response.url() != &url {
            return Err(failure());
        }
        if url.path().starts_with(&self.metadata_prefix) {
            let mut stream = response.bytes_stream();
            let mut body = Vec::new();
            while let Some(chunk) = tokio::time::timeout(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(20)),
                stream.next(),
            )
            .await
            .map_err(|_| failure())?
            {
                let chunk = chunk.map_err(|_| failure())?;
                if body.len().saturating_add(chunk.len()) > 5 * 1024 * 1024 {
                    return Err(failure());
                }
                body.extend_from_slice(&chunk);
            }
            let md =
                enzimos_platform::json::decode(&body, 5 * 1024 * 1024).map_err(|_| failure())?;
            if md["signed"]["_type"] == "root" {
                for role in ["root", "targets"] {
                    if !md["signed"]["roles"][role]["threshold"]
                        .as_u64()
                        .is_some_and(|n| n >= 2)
                    {
                        return Err(failure());
                    }
                }
            }
            return Ok(Box::pin(futures_util::stream::once(std::future::ready(
                Ok(body.into()),
            ))));
        }
        // Each read is bounded by both the inactivity timeout and this target's
        // deadline, including a server which stalls immediately before expiry.
        let stream =
            futures_util::stream::unfold(response.bytes_stream(), move |mut stream| async move {
                if Instant::now() >= deadline {
                    return Some((
                        Err(TransportError::new(
                            TransportErrorKind::Other,
                            "update time budget",
                        )),
                        stream,
                    ));
                }
                match tokio::time::timeout(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(20)),
                    stream.next(),
                )
                .await
                {
                    Ok(Some(Ok(bytes))) => Some((Ok(bytes), stream)),
                    Ok(None) => None,
                    _ => Some((
                        Err(TransportError::new(
                            TransportErrorKind::Other,
                            "update stream unavailable",
                        )),
                        stream,
                    )),
                }
            });
        Ok(Box::pin(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_proxy_requires_a_plain_endpoint() {
        assert!(update_proxy(b"http://proxy.example:3128\n").is_ok());
        assert!(update_proxy(b"https://[::1]:8080").is_ok());
        for value in [
            "",
            "file:///config",
            "http://name:password@proxy.example",
            "https://proxy.example/policy.pac",
            "http://proxy.example?a=b",
        ] {
            assert!(update_proxy(value.as_bytes()).is_err());
        }
    }

    #[tokio::test]
    async fn https_uses_connect_and_refuses_a_failed_tunnel() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = format!("http://{}", listener.local_addr().unwrap());
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(update_proxy(config.as_bytes()).unwrap())
            .build()
            .unwrap();
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            tokio::io::BufReader::new(&mut socket)
                .read_line(&mut line)
                .await
                .unwrap();
            assert_eq!(line, "CONNECT updates.example:443 HTTP/1.1\r\n");
            socket
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        };
        let request = client
            .get("https://updates.example/metadata/root.json")
            .send();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_, response) = tokio::join!(server, request);
            assert!(response.is_err());
        })
        .await
        .unwrap();
    }
}
