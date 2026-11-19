// SPDX-License-Identifier: MIT
//! Only the PID1-owned supervisor runs pacman; its child receives a private view.
use crate::worker_handoff::Received;
use enzimos_platform::{Error, Result, fd_packet::Packet, files, process_identity, require};
use enzimos_policy::{authority_hook_proxy, operation, update_worker_record};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
const PACMAN: &str = "/usr/bin/pacman";
const LIMIT: u64 = 32 * 1024 * 1024;
struct SetupStatus(*mut libc::c_int);
impl SetupStatus {
    #[allow(unsafe_code, reason = "Linux syscall ABI (mmap).")]
    fn new() -> Result<Self> {
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        require(
            pointer != libc::MAP_FAILED,
            "pacman setup status unavailable",
        )?;
        Ok(Self(pointer.cast()))
    }
    #[allow(unsafe_code, reason = "Native pointer or callback ABI.")]
    fn phase(&self) -> i32 {
        unsafe { std::ptr::read_volatile(self.0) }
    }
}
impl Drop for SetupStatus {
    #[allow(unsafe_code, reason = "Linux syscall ABI (munmap).")]
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.0.cast(), 4096);
        }
    }
}
fn image() -> Result<File> {
    let parent = files::directory(Path::new("/usr/bin"), Some(0))?;
    let file = files::open_relative(&parent, Path::new("pacman"))?;
    let metadata = file.metadata()?;
    require(
        metadata.uid() == 0 && metadata.mode() & 0o022 == 0 && metadata.mode() & 0o111 != 0,
        "worker pacman installation authority refused",
    )?;
    require(
        files::read_file(&file, 32 * 1024 * 1024, Some(0), true)?.starts_with(b"\x7fELF"),
        "worker requires native pacman",
    )?;
    Ok(file)
}
fn stat(pid: u32) -> Result<process_identity::Stat> {
    let body = files::read_kernel(&PathBuf::from(format!("/proc/{pid}/stat")), 8192)?;
    process_identity::parse_stat(
        std::str::from_utf8(&body).map_err(|_| Error("pacman stat encoding".into()))?,
        pid,
    )
}
#[allow(unsafe_code, reason = "Linux syscall ABI (fcntl).")]
fn nonblocking(fd: i32) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    require(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0,
        "worker output pipe setup refused",
    )
}
#[allow(unsafe_code, reason = "Linux syscall ABI (syscall).")]
fn detached(source: &File) -> Result<File> {
    let raw = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            source.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::O_CLOEXEC | 1,
        )
    } as i32;
    require(raw >= 0, "original worker directory mount clone failed")?;
    Ok(unsafe { File::from_raw_fd(raw) })
}
pub struct Runner {
    child: Child,
    pub process: process_identity::Retained,
    hooks: Packet,
    _child_hooks: Packet,
    _image: File,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    log: File,
    length: u64,
    failed_hook: bool,
    tail: Vec<u8>,
    hook_count: usize,
    deadline: Instant,
    reaped: bool,
    status: Option<ExitStatus>,
    eof: [bool; 2],
}
impl Drop for Runner {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // PID1 owns descendant cleanup. Retain the journal and transaction view.
    }
}
impl Runner {
    /// Caller has already verified the cohort and durably entered `running`.
    #[allow(unsafe_code, reason = "Fork-child setup must run before exec.")]
    pub fn start(context: &Received) -> Result<Self> {
        context.recheck()?;
        require(
            context.journal["phase"] == "running",
            "worker execution requires running checkpoint",
        )?;
        let image = image()?;
        let (hooks, child_hooks) = Packet::pair()?;
        let hook_fd = child_hooks.as_fd().as_raw_fd();
        // Clone while the retained sources still belong to this initial
        // namespace. Detached trees can then be attached by the private child.
        let module_mount = detached(&context.modules)?;
        let boot_mount = detached(&context.boot_stage)?;
        context.recheck()?;
        let module_fd = module_mount.as_raw_fd();
        let boot_fd = boot_mount.as_raw_fd();
        let root = CString::new("/").unwrap();
        let modules = CString::new("/usr/lib/modules").unwrap();
        let boot = CString::new("/boot").unwrap();
        let parent = std::process::id() as i32;
        let id = context.request["id"].as_str().unwrap();
        let path = Path::new(operation::STATE).join(format!("{id}-pacman.log"));
        let directory = files::directory(Path::new(operation::STATE), Some(0))?;
        let log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        require(
            log.metadata()?.uid() == 0
                && log.metadata()?.mode() & 0o7777 == 0o600
                && log.metadata()?.nlink() == 1,
            "private pacman log authority refused",
        )?;
        log.sync_all()?;
        directory.sync_all()?;
        let mut command = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()));
        let setup = SetupStatus::new()?;
        let setup_pointer = setup.0 as usize;
        command
            .arg0(PACMAN)
            .args([
                "--config",
                update_worker_record::CONFIG,
                "-Syu",
                "--noconfirm",
            ])
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env(authority_hook_proxy::FD_ENV, hook_fd.to_string())
            .env(authority_hook_proxy::PID_ENV, parent.to_string())
            .env(authority_hook_proxy::ID_ENV, id)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                let status = setup_pointer as *mut libc::c_int;
                std::ptr::write_volatile(status, 1);
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                    || libc::getppid() != parent
                {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                std::ptr::write_volatile(status, 2);
                if libc::unshare(libc::CLONE_NEWNS) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                std::ptr::write_volatile(status, 3);
                if libc::mount(
                    std::ptr::null(),
                    root.as_ptr(),
                    std::ptr::null(),
                    libc::MS_PRIVATE | libc::MS_REC,
                    std::ptr::null(),
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                std::ptr::write_volatile(status, 4);
                if libc::fcntl(hook_fd, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Attach the already detached original trees only in this child.
                for (index, (clone, target)) in [(module_fd, &modules), (boot_fd, &boot)]
                    .into_iter()
                    .enumerate()
                {
                    std::ptr::write_volatile(status, 6 + index as i32 * 2);
                    let moved = libc::syscall(
                        libc::SYS_move_mount,
                        clone,
                        c"".as_ptr(),
                        libc::AT_FDCWD,
                        target.as_ptr(),
                        4u32,
                    );
                    let error = std::io::Error::last_os_error();
                    libc::close(clone);
                    if moved != 0 {
                        return Err(error);
                    }
                }
                std::ptr::write_volatile(status, 9);
                Ok(())
            });
        }
        let child = command.spawn().map_err(|error| {
            Error(format!(
                "pacman child setup failed: phase={} kind={:?} errno={:?}",
                setup.phase(),
                error.kind(),
                error.raw_os_error()
            ))
        })?;
        // Construct the owner immediately: every subsequent refusal kills/reaps it.
        struct Pending(Option<Child>);
        impl Drop for Pending {
            fn drop(&mut self) {
                if let Some(c) = &mut self.0 {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
        let mut pending = Pending(Some(child));
        let process = stat(pending.0.as_ref().unwrap().id())?;
        require(
            process.parent == std::process::id(),
            "pacman child ancestry changed",
        )?;
        let retained = process_identity::Retained::open(
            process.pid,
            process.start_ticks,
            0,
            &[PathBuf::from(PACMAN)],
        )?
        .pin_executable(&image)?;
        let stdout = pending
            .0
            .as_mut()
            .unwrap()
            .stdout
            .take()
            .ok_or_else(|| Error("pacman stdout unavailable".into()))?;
        let stderr = pending
            .0
            .as_mut()
            .unwrap()
            .stderr
            .take()
            .ok_or_else(|| Error("pacman stderr unavailable".into()))?;
        nonblocking(stdout.as_raw_fd())?;
        nonblocking(stderr.as_raw_fd())?;
        context.recheck()?;
        Ok(Self {
            child: pending.0.take().unwrap(),
            process: retained,
            hooks,
            _child_hooks: child_hooks,
            _image: image,
            stdout,
            stderr,
            log,
            length: 0,
            failed_hook: false,
            tail: Vec::new(),
            hook_count: 0,
            deadline: Instant::now() + Duration::from_secs(update_worker_record::RUNTIME_SECONDS),
            reaped: false,
            status: None,
            eof: [false; 2],
        })
    }
    fn output(&mut self, bytes: &[u8]) -> Result<()> {
        self.length = self
            .length
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| Error("worker log overflow".into()))?;
        require(self.length <= LIMIT, "worker package output bound exceeded")?;
        self.log.write_all(bytes)?;
        self.tail.extend_from_slice(bytes);
        self.failed_hook |= hook_failure(&self.tail);
        if self.tail.len() > 256 {
            self.tail.drain(..self.tail.len() - 256);
        }
        Ok(())
    }
    /// Called by the supervisor's bounded heartbeat loop; never adopts a changed request.
    pub fn step(&mut self, context: &Received) -> Result<Option<ExitStatus>> {
        context.recheck()?;
        require(
            Instant::now() < self.deadline,
            "worker transaction deadline; inspect unfinished receipt",
        )?;
        if crate::worker_hooks::handle(&self.hooks, context, &self.process)? {
            self.hook_count += 1;
            require(self.hook_count <= 32, "worker authority hook request bound")?;
        }
        for stream in 0..2 {
            for _ in 0..16 {
                let mut buffer = [0u8; 16384];
                let result = if stream == 0 {
                    self.stdout.read(&mut buffer)
                } else {
                    self.stderr.read(&mut buffer)
                };
                match result {
                    Ok(0) => {
                        self.eof[stream] = true;
                        break;
                    }
                    Ok(n) => self.output(&buffer[..n])?,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if !self.reaped {
            self.status = self.child.try_wait()?;
            self.reaped = self.status.is_some();
        }
        if self.eof == [true; 2]
            && let Some(status) = self.status
        {
            self.log.sync_all()?;
            require(
                status.success() && !self.failed_hook,
                "package transaction or hook failed; inspect retained log",
            )?;
            return Ok(Some(status));
        }
        if !self.reaped {
            self.process.recheck()?;
        }
        Ok(None)
    }
}
fn hook_failure(body: &[u8]) -> bool {
    [
        b"error: command failed to execute correctly".as_slice(),
        b"ERROR:".as_slice(),
    ]
    .iter()
    .any(|marker| body.windows(marker.len()).any(|window| window == *marker))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hook_failure_detects_split_output_without_matching_ordinary_messages() {
        let mut tail = b"error: command failed to exe".to_vec();
        assert!(!hook_failure(&tail));
        tail.extend_from_slice(b"cute correctly\n");
        assert!(hook_failure(&tail));
        assert!(hook_failure(b"mkinitcpio: ERROR: failed"));
        assert!(!hook_failure(b"transaction completed without errors"));
    }
}
