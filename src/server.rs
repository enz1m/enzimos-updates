// SPDX-License-Identifier: MIT
use enzimos_platform::{Result, files, require};
use percent_encoding::percent_decode_str;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub fn request_path(raw: &str) -> Result<PathBuf> {
    require(
        raw.len() <= 4096 && raw.starts_with('/') && !raw.contains('#'),
        "invalid release request path",
    )?;
    let name = percent_decode_str(raw.split('?').next().unwrap_or(raw))
        .decode_utf8()
        .map_err(|_| enzimos_platform::Error("invalid release path encoding".into()))?;
    require(
        !name.contains('\\') && !name.chars().any(char::is_control),
        "invalid release request path",
    )?;
    let parts = name
        .strip_prefix('/')
        .unwrap()
        .split('/')
        .collect::<Vec<_>>();
    require(
        parts.len() >= 2
            && parts.len() <= 64
            && matches!(parts[0], "metadata" | "targets")
            && parts.iter().all(|s| !matches!(*s, "" | "." | "..")),
        "invalid release request path",
    )?;
    Ok(parts.iter().collect())
}
async fn response(stream: &mut TcpStream, status: &str) -> Result<()> {
    stream
        .write_all(
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    Ok(())
}
async fn handle(mut stream: TcpStream, root: Arc<File>) -> Result<()> {
    let mut input = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let mut bytes = [0; 1024];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut bytes))
            .await
            .map_err(|_| enzimos_platform::Error("release request timeout".into()))??;
        if n == 0 {
            return Ok(());
        }
        input.extend_from_slice(&bytes[..n]);
        if input.len() > 16384 {
            return response(&mut stream, "431 Request Header Fields Too Large").await;
        }
        if input.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let Ok(text) = std::str::from_utf8(&input) else {
        return response(&mut stream, "400 Bad Request").await;
    };
    let first = text
        .split("\r\n")
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>();
    if first.len() != 3 || !matches!(first[2], "HTTP/1.0" | "HTTP/1.1") {
        return response(&mut stream, "400 Bad Request").await;
    }
    if !matches!(first[0], "GET" | "HEAD") {
        return response(&mut stream, "405 Method Not Allowed").await;
    }
    let file = request_path(first[1]).and_then(|p| files::open_relative(&root, &p));
    let Ok(file) = file else {
        return response(&mut stream, "404 Not Found").await;
    };
    let size = file.metadata()?.len();
    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nContent-Type: application/octet-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    if first[0] == "HEAD" {
        return Ok(());
    }
    let mut file = tokio::fs::File::from_std(file);
    let mut remaining = size;
    let mut buffer = vec![0; 256 * 1024];
    while remaining > 0 {
        let bound = remaining.min(buffer.len() as u64) as usize;
        let n = file.read(&mut buffer[..bound]).await?;
        require(n > 0, "release file changed during transfer")?;
        stream.write_all(&buffer[..n]).await?;
        remaining -= n as u64;
    }
    Ok(())
}
pub async fn serve(repository: &Path, port: u16) -> Result<()> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    serve_listener(repository, listener).await
}
pub async fn serve_listener(repository: &Path, listener: TcpListener) -> Result<()> {
    require(
        listener.local_addr()?.ip().is_loopback(),
        "repository server must remain loopback",
    )?;
    let root = Arc::new(files::directory(repository, None)?);
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let root = root.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(Duration::from_secs(1800), handle(stream, root)).await;
        });
    }
}
