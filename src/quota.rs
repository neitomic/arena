use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaState {
    Ok,
    Warn,
    Exceeded,
}

pub fn allocated_bytes(meta: &Metadata) -> u64 {
    meta.blocks() * 512
}

pub fn quota_state(allocated: u64, quota: u64) -> QuotaState {
    if allocated > quota {
        QuotaState::Exceeded
    } else if quota > 0 && allocated * 100 >= quota * 80 {
        QuotaState::Warn
    } else {
        QuotaState::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warn_at_eighty_percent_and_destroy_over_quota() {
        assert_eq!(quota_state(7, 10), QuotaState::Ok);
        assert_eq!(quota_state(8, 10), QuotaState::Warn);
        assert_eq!(quota_state(10, 10), QuotaState::Warn);
        assert_eq!(quota_state(11, 10), QuotaState::Exceeded);
    }
}
