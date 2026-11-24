//! Host broker and in-guest agent for Firecracker sandboxes.
//!
//! `arenad` is the only process that opens `/dev/kvm` and the Firecracker
//! API socket. `arena-agent` runs inside the guest and speaks the vsock
//! protocol. The orchestrating agent talks to `arenad` through `arena`.

pub mod agent;
pub mod api;
pub mod auth;
pub mod build;
pub mod config;
pub mod daemon;
pub mod error;
pub mod forward;
pub mod gc;
pub mod hostfs;
pub mod http_codec;
pub mod hypervisor;
pub mod jail;
pub mod metrics;
pub mod netns;
pub mod protocol;
pub mod quota;
pub mod reclaim;
pub mod regallow;
pub mod runtime;
pub mod template;

pub const AGENT_VERSION: &str = "0.1.0";
pub const MAX_CHUNK: u64 = 64 * 1024 * 1024;
pub const VM_UID: u32 = 11_000;
pub const VM_GID: u32 = 11_000;
