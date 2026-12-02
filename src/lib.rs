// SPDX-License-Identifier: MIT
pub mod admission;
pub mod apply_runtime;
pub mod cache;
pub mod channel;
pub mod client;
pub mod client_status;
mod cohort_files;
mod cohort_source;
pub mod package;
pub mod plugin_catalog;
pub mod publisher;
mod refresh_clock;
pub mod refresh_network;
pub mod refresh_runtime;
pub mod rolling_client;
pub mod server;
pub mod transport;
pub mod worker_client;
pub mod worker_handoff;
pub mod worker_hooks;
pub mod worker_preflight;
pub mod worker_runner;
pub mod worker_supervisor;
pub mod worker_watch;

/// Managed Pacman release epoch publication and authenticated refresh.
pub mod live_epoch;
