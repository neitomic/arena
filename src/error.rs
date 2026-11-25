use serde_json::json;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message)
    }

    pub fn checksum_mismatch() -> Self {
        Self::new(
            400,
            "checksum_mismatch",
            "X-File-Sha256 does not match the body",
        )
    }

    pub fn machine_config_mismatch(message: impl Into<String>) -> Self {
        Self::new(400, "machine_config_mismatch", message)
    }

    pub fn forbidden() -> Self {
        Self::new(
            403,
            "forbidden",
            "socket peer is not root and is not in arena-agents",
        )
    }

    pub fn unknown_template(message: impl Into<String>) -> Self {
        Self::new(404, "unknown_template", message)
    }

    pub fn unknown_sandbox() -> Self {
        Self::new(404, "unknown_sandbox", "sandbox does not exist")
    }

    pub fn reflink_unsupported(message: impl Into<String>) -> Self {
        Self::new(409, "reflink_unsupported", message)
    }

    pub fn firecracker_version_mismatch(message: impl Into<String>) -> Self {
        Self::new(409, "firecracker_version_mismatch", message)
    }

    pub fn sandbox_busy() -> Self {
        Self::new(409, "sandbox_busy", "an exec is already running")
    }

    pub fn ttl_expired() -> Self {
        Self::new(410, "ttl_expired", "sandbox ttl expired")
    }

    pub fn file_too_large() -> Self {
        Self::new(
            413,
            "file_too_large",
            "single write or requested read exceeds 64 MiB",
        )
    }

    pub fn sandbox_limit(message: impl Into<String>) -> Self {
        Self::new(429, "sandbox_limit", message)
    }

    pub fn disk_quota() -> Self {
        Self::new(
            507,
            "disk_quota",
            "rootfs allocated bytes exceeded rootfs_quota_bytes",
        )
    }

    pub fn guest_port_closed() -> Self {
        Self::new(
            502,
            "guest_port_closed",
            "dial to guest 10.0.0.2 failed (service may be bound to 127.0.0.1 or not listening)",
        )
    }

    pub fn guest_port_closed_msg(message: impl Into<String>) -> Self {
        Self::new(502, "guest_port_closed", message)
    }

    pub fn kvm_unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "kvm_unavailable", message)
    }

    pub fn cache_unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "cache_unavailable", message)
    }

    pub fn agent_timeout() -> Self {
        Self::new(504, "agent_timeout", "guest agent did not answer in time")
    }

    pub fn body(&self) -> String {
        json!({
            "error": { "code": self.code, "message": self.message }
        })
        .to_string()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}
