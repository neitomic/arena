//! Host broker and in-guest agent for Firecracker sandboxes.
//!
//! `arenad` is the only process that opens `/dev/kvm` and the Firecracker
//! API socket. `arena-agent` runs inside the guest and speaks the vsock
//! protocol. The orchestrating agent talks to `arenad` through `arena`,
//! either on the local Unix socket or over a TCP connection that requires
//! a client certificate.

#[cfg(target_os = "linux")]
pub mod agent;
#[cfg(target_os = "linux")]
pub mod api;
#[cfg(target_os = "linux")]
pub mod auth;
#[cfg(target_os = "linux")]
pub mod build;
pub mod config;
#[cfg(target_os = "linux")]
pub mod daemon;
pub mod error;
#[cfg(target_os = "linux")]
pub mod forward;
#[cfg(target_os = "linux")]
pub mod gc;
#[cfg(target_os = "linux")]
pub mod hostfs;
pub mod http_codec;
#[cfg(target_os = "linux")]
pub mod hypervisor;
pub mod image;
#[cfg(target_os = "linux")]
pub mod jail;
#[cfg(target_os = "linux")]
pub mod metrics;
#[cfg(target_os = "linux")]
pub mod netns;
pub mod present;
pub mod protocol;
#[cfg(target_os = "linux")]
pub mod quota;
#[cfg(target_os = "linux")]
pub mod reclaim;
#[cfg(target_os = "linux")]
pub mod regallow;
#[cfg(target_os = "linux")]
pub mod runtime;
pub mod skill;
#[cfg(target_os = "linux")]
pub mod template;
pub mod tls;
pub mod tunnel;
pub mod volume;

pub const AGENT_VERSION: &str = "0.1.0";
pub const MAX_CHUNK: u64 = 64 * 1024 * 1024;
pub const VM_UID: u32 = 11_000;
pub const VM_GID: u32 = 11_000;
