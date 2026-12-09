//! FreeBSD's process facts, straight from the kernel's sysctls (`kern.proc`).
//! The same permission checks Linux carries out for `/proc`'s copies apply:
//! a same-uid process or root may read; a setuid program escapes a sweep.
//! Environments and working folders also need debugging rights, which
//! `security.bsd.unprivileged_proc_debug=0` leaves to root alone.
//!
//! The `kern.proc` sysctls take the operation code and, where one applies,
//! the pid: `[CTL_KERN, KERN_PROC, op, pid]` — libkvm's mib shape, not the
//! three-part one `sysctlbyname` names suggest.
//!
//! Process starts are microseconds on the uptime clock: `kinfo_proc` adds the
//! boot time, which moves whenever the wall clock is set.

use std::io;

/// One sysctl's value, retrying with slack if it grew (`ENOMEM`) between
/// sizing and reading.
fn sysctl(mib: &[libc::c_int]) -> io::Result<Vec<u8>> {
    for _ in 0..4 {
        let mut size: libc::size_t = 0;
        if unsafe { libc::sysctl(mib.as_ptr(), mib.len() as _, std::ptr::null_mut(), &mut size, std::ptr::null(), 0) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut len = size.saturating_add(size / 4).saturating_add(256);
        let mut buf = vec![0u8; len];
        if unsafe { libc::sysctl(mib.as_ptr(), mib.len() as _, buf.as_mut_ptr().cast(), &mut len, std::ptr::null(), 0) }
            == 0
        {
            buf.truncate(len);
            return Ok(buf);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
    Err(io::Error::from_raw_os_error(libc::ENOMEM))
}

/// A sysctl holding one kernel struct, which this build's libc mirrors (FreeBSD 14+).
fn value<T>(mib: &[libc::c_int]) -> io::Result<T> {
    let bytes = sysctl(mib)?;
    if bytes.len() < std::mem::size_of::<T>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) })
}

/// `pid`'s `kinfo_proc` record (`ESRCH`: no such process).
pub(crate) fn kinfo(pid: i32) -> io::Result<libc::kinfo_proc> {
    value(&[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid])
}

fn micros(t: libc::timeval) -> u64 {
    t.tv_sec.max(0) as u64 * 1_000_000 + t.tv_usec.max(0) as u64
}

/// When this boot began, on the wall clock as it is set now (`kern.boottime`).
fn boot_time() -> io::Result<u64> {
    value(&[libc::CTL_KERN, libc::KERN_BOOTTIME]).map(micros)
}

/// `record`'s start on the uptime clock.
pub(crate) fn start(record: &libc::kinfo_proc) -> io::Result<u64> {
    Ok(micros(record.ki_start).saturating_sub(boot_time()?))
}

/// Every live process as (pid, parent pid, start on the uptime clock);
/// zombies left out, like the `/proc` walk on Linux.
pub(crate) fn processes() -> Vec<(i32, i32, u64)> {
    // One record per process: `KERN_PROC_ALL` repeats it for every thread.
    let (Ok(bytes), Ok(boot)) = (sysctl(&[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PROC]), boot_time()) else {
        return Vec::new();
    };
    let size = std::mem::size_of::<libc::kinfo_proc>();
    let Some(first) = bytes.get(..size) else { return Vec::new() };
    // Records are as long as the kernel's own struct, which a newer FreeBSD may grow.
    let first: libc::kinfo_proc = unsafe { std::ptr::read_unaligned(first.as_ptr().cast()) };
    bytes
        .chunks_exact((first.ki_structsize as usize).max(size))
        .filter_map(|entry| {
            let record: libc::kinfo_proc = unsafe { std::ptr::read_unaligned(entry.as_ptr().cast()) };
            let started = micros(record.ki_start).saturating_sub(boot);
            (record.ki_pid > 0 && record.ki_stat != libc::SZOMB).then_some((record.ki_pid, record.ki_ppid, started))
        })
        .collect()
}

/// NUL-separated `KEY=value` entries; a zombie has none.
pub(crate) fn environ(pid: i32) -> Option<Vec<u8>> {
    sysctl(&[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ENV, pid]).ok().filter(|env| !env.is_empty())
}

/// Its working folder: `kern.proc.cwd` hands back a `kinfo_file`, the
/// folder in its `kf_path` (what `procstat` reads).
pub(crate) fn process_cwd(pid: i32) -> Option<String> {
    let file = sysctl(&[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_CWD, pid]).ok()?;
    let path = file.get(std::mem::offset_of!(libc::kinfo_file, kf_path)..)?;
    let path = &path[..path.iter().position(|b| *b == 0).unwrap_or(path.len())];
    (!path.is_empty()).then(|| String::from_utf8_lossy(path).into_owned())
}

/// The facts about `pid`, if it is still there to read: its name (`ki_comm`,
/// like Linux's `/proc/comm`), command line (`kern.proc.args`) and folder.
pub(crate) fn about(pid: i32) -> Option<crate::foreground::Foreground> {
    let cwd = process_cwd(pid)?;
    let args = sysctl(&[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ARGS, pid]).ok()?;
    let argv: Vec<String> = args
        .split(|b| *b == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    let comm = kinfo(pid).map(|record| record.ki_comm).unwrap_or_default();
    let comm: Vec<u8> = comm.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    let name = String::from_utf8_lossy(&comm).trim_end().to_owned();
    (!argv.is_empty()).then_some(crate::foreground::Foreground { pid, name, argv, cwd })
}

/// Its executable's path (`kern.proc.pathname`).
pub(crate) fn process_exe(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut path = sysctl(&[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PATHNAME, pid.try_into().ok()?]).ok()?;
    path.truncate(path.iter().position(|b| *b == 0).unwrap_or(path.len()));
    (!path.is_empty()).then(|| std::ffi::OsString::from_vec(path).into())
}

/// The kernel's host UUID (`kern.hostuuid`, from /etc/hostid or SMBIOS at boot).
pub(crate) fn machine_id() -> Option<String> {
    hostuuid_id(&sysctl(&[libc::CTL_KERN, libc::KERN_HOSTUUID]).ok()?)
}

/// A machine identity from the host UUID's bytes: the sysctl returns it
/// NUL-terminated, and an unset box (or jail) is all zeros, which is no identity.
fn hostuuid_id(bytes: &[u8]) -> Option<String> {
    const ZERO: &str = "00000000-0000-0000-0000-000000000000";
    let id = std::str::from_utf8(bytes).ok()?.trim_end_matches('\0').trim();
    (!id.is_empty() && id != ZERO && id != "0").then(|| id.to_string())
}

/// This boot's start: the closest FreeBSD has to Linux's boot_id. Setting the
/// wall clock moves it too, which only costs a pending restart its saved environment.
pub(crate) fn boot_id() -> io::Result<Option<String>> {
    match boot_time()? {
        0 => Err(io::Error::other("boot identity is empty")),
        boot => Ok(Some(boot.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_finds_self_and_excludes_zombies() {
        let me = std::process::id() as i32;
        assert!(processes().iter().any(|(pid, ..)| *pid == me));

        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe { libc::_exit(0) };
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while kinfo(child).is_ok_and(|r| r.ki_stat != libc::SZOMB) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!processes().iter().any(|(pid, ..)| *pid == child), "zombie excluded");
        unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
    }

    #[test]
    fn a_child_starts_on_the_uptime_clock_and_is_gone_once_reaped() {
        use crate::platform::ProcessState;
        let uptime = || {
            let mut t: libc::timespec = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_UPTIME, &mut t) }, 0);
            t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1_000
        };
        let before = uptime();
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let after = uptime();
        let pid = child.id();
        let (.., listed) = processes().into_iter().find(|(p, ..)| *p == pid as i32).expect("the child is listed");
        assert!((before..=after).contains(&listed), "{before} <= {listed} <= {after}");
        let ProcessState::Alive(p) = crate::platform::resume_process(pid) else { panic!("the child is alive") };
        let me = (listed, std::process::id(), unsafe { libc::geteuid() }.to_string());
        assert_eq!((p.identity.start, p.parent, p.user), me);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(matches!(crate::platform::resume_process(pid), ProcessState::Gone));
    }

    #[test]
    fn about_reads_self_cwd_and_arguments() {
        let me = std::process::id() as i32;
        let fg = about(me).expect("self foreground readable");
        assert_eq!(fg.pid, me);
        assert!(!fg.name.is_empty());
        assert!(!fg.argv.is_empty());
        assert_eq!(
            std::path::PathBuf::from(&fg.cwd).canonicalize().unwrap(),
            std::env::current_dir().unwrap().canonicalize().unwrap()
        );
        assert_eq!(process_exe(me as u32), Some(std::env::current_exe().unwrap()));
    }

    #[test]
    fn boot_and_machine_identities_are_well_formed() {
        let boot = crate::platform::boot_id().expect("kern.boottime readable").expect("non-empty boot id");
        assert!(!boot.is_empty() && !boot.contains('\0'));
        if let Some(id) = crate::platform::machine_id() {
            assert!(!id.is_empty() && !id.contains('\0'));
            assert_ne!(id, "00000000-0000-0000-0000-000000000000");
        }
    }

    #[test]
    fn a_set_hostuuid_is_the_identity_and_an_unset_one_is_none() {
        assert_eq!(
            hostuuid_id(b"06f0d638-4ded-4e20-a302-a1b2c3d4e5f6\0"),
            Some("06f0d638-4ded-4e20-a302-a1b2c3d4e5f6".into())
        );
        // The guard between the sysctl's NUL-terminated zeros and "no identity":
        // this jail's exact value, which must never count as a machine.
        assert_eq!(hostuuid_id(b"00000000-0000-0000-0000-000000000000\0"), None);
        assert_eq!(hostuuid_id(b"\0"), None);
        assert_eq!(hostuuid_id(b""), None);
    }
}
