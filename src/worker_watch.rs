// SPDX-License-Identifier: MIT
//! Caller loss exits the PID1-owned supervisor, triggering whole-unit cleanup.
use crate::worker_handoff::Received;
use enzimos_platform::{Error, Result, require};
use std::{
    os::fd::{AsFd, AsRawFd, BorrowedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[allow(unsafe_code, reason = "Linux syscall ABI (poll).")]
fn ended(files: &[BorrowedFd<'_>], timeout: Duration) -> Result<bool> {
    require(
        files.len() == 2 && timeout <= Duration::from_secs(1),
        "worker lease poll bound",
    )?;
    let deadline = Instant::now() + timeout;
    loop {
        let mut polls = files
            .iter()
            .map(|fd| libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect::<Vec<_>>();
        let result = unsafe {
            libc::poll(
                polls.as_mut_ptr(),
                polls.len() as _,
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(1000) as i32,
            )
        };
        if result < 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            && Instant::now() < deadline
        {
            continue;
        }
        require(
            result >= 0
                && polls
                    .iter()
                    .all(|p| p.revents & (libc::POLLERR | libc::POLLNVAL) == 0),
            "worker lease observation unavailable",
        )?;
        return Ok(polls
            .iter()
            .any(|p| p.revents & (libc::POLLIN | libc::POLLHUP) != 0));
    }
}
pub struct Watch {
    done: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Watch {
    #[allow(unsafe_code, reason = "Linux syscall ABI (_exit).")]
    pub fn start(context: &Received) -> Result<Self> {
        context.recheck()?;
        let caller = context.caller_pidfd.try_clone()?;
        let client = context.client_pidfd.try_clone()?;
        let done = Arc::new(AtomicBool::new(false));
        let stopping = done.clone();
        let thread = std::thread::Builder::new()
            .name("update-caller-watch".into())
            .spawn(move || {
                while !stopping.load(Ordering::Acquire) {
                    let result = ended(
                        &[caller.as_fd(), client.as_fd()],
                        Duration::from_millis(100),
                    );
                    if stopping.load(Ordering::Acquire) {
                        return;
                    }
                    if !matches!(result, Ok(false)) {
                        // No destructor guesses about mounts or replay. The durable attempt
                        // remains incomplete while PID1 stops every process in this unit.
                        unsafe {
                            libc::_exit(2);
                        }
                    }
                }
            })
            .map_err(|_| Error("worker caller watcher unavailable".into()))?;
        Ok(Self {
            done,
            thread: Some(thread),
        })
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    #[test]
    #[allow(unsafe_code, reason = "Linux syscall ABI (syscall).")]
    fn kernel_lease_watch_reports_owned_child_exit_and_refuses_invalid_descriptors() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Child(
            std::process::Command::new("/usr/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id(), 0) as i32 };
        assert!(raw >= 0);
        let task = unsafe { std::fs::File::from_raw_fd(raw) };
        assert!(!ended(&[task.as_fd(), task.as_fd()], Duration::ZERO).unwrap());
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(ended(&[task.as_fd(), task.as_fd()], Duration::from_secs(1)).unwrap());
        assert!(ended(&[], Duration::ZERO).is_err());
    }
}
