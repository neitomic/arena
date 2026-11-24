use std::fs;
use std::io;
use std::os::unix::io::AsRawFd;

use crate::error::ApiError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cred {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

pub fn peer_cred(fd: &impl AsRawFd) -> io::Result<Cred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Cred {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid as u32,
    })
}

pub fn parse_groups(status: &str) -> Vec<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Groups:"))
        .map(|rest| {
            rest.split_whitespace()
                .filter_map(|part| part.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Field 22 of `/proc/<pid>/stat` is starttime. `comm` may contain spaces.
pub fn parse_starttime(stat: &str) -> Option<u64> {
    let after = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After `)`, index 0 is state (field 3). starttime is field 22, so index 19.
    fields.get(19)?.parse().ok()
}

pub fn parse_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

pub fn allow(cred: Cred, groups: &[u32], allowed_gids: &[u32]) -> bool {
    if cred.uid == 0 {
        return true;
    }
    if allowed_gids.contains(&cred.gid) {
        return true;
    }
    groups.iter().any(|gid| allowed_gids.contains(gid))
}

pub fn authorize_pid(cred: Cred, allowed_gids: &[u32]) -> Result<(), ApiError> {
    if cred.uid == 0 || allowed_gids.contains(&cred.gid) {
        return Ok(());
    }
    let start_a = read_starttime(cred.pid).map_err(|_| ApiError::forbidden())?;
    let status = fs::read_to_string(format!("/proc/{}/status", cred.pid))
        .map_err(|_| ApiError::forbidden())?;
    let start_b = read_starttime(cred.pid).map_err(|_| ApiError::forbidden())?;
    if start_a != start_b || parse_uid(&status) != Some(cred.uid) {
        return Err(ApiError::forbidden());
    }
    let groups = parse_groups(&status);
    if allow(cred, &groups, allowed_gids) {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

fn read_starttime(pid: u32) -> io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_starttime(&stat).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stat"))
}

pub fn lookup_gids(names: &[String]) -> Vec<u32> {
    names.iter().filter_map(|name| lookup_gid(name)).collect()
}

pub fn lookup_gid(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    let ent = unsafe { libc::getgrnam(c.as_ptr()) };
    if ent.is_null() {
        None
    } else {
        Some(unsafe { (*ent).gr_gid })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplementary_group_is_enough() {
        let cred = Cred {
            uid: 1000,
            gid: 100,
            pid: 1,
        };
        assert!(allow(cred, &[1000, 42], &[42]));
        assert!(!allow(cred, &[1000], &[42]));
        assert!(allow(
            Cred {
                uid: 0,
                gid: 100,
                pid: 1
            },
            &[],
            &[42]
        ));
    }

    #[test]
    fn groups_line_and_starttime() {
        let status = "Name:\tx\nGroups:\t4 24 1000\n";
        assert_eq!(parse_groups(status), vec![4, 24, 1000]);
        // Field 22, index 19 after ')': state … priority nice nthreads itrealvalue starttime.
        let tail = [
            "S", "1", "1", "1", "0", "-1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "20", "0",
            "1", "0", "999", "0", "0",
        ];
        let stat = format!("123 (weird) name) {}", tail.join(" "));
        assert_eq!(parse_starttime(&stat), Some(999));
    }
}
