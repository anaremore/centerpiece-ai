//! The OS memory limit of the PDF worker process (Issue #77b, `docs/DECISIONS.md` ADR-055): the
//! only `unsafe` code of this crate, kept to the two system calls `process-wrap` does not expose.
//!
//! - **Windows:** [`limit_job`] adds `JOB_OBJECT_LIMIT_PROCESS_MEMORY` (committed private memory),
//!   `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` = 1 (the worker cannot start a process) and
//!   `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` (no error dialog) to the kill-on-close Job
//!   Object `process-wrap` put the worker in, keeping every flag already set, then reads the
//!   limits back and fails unless they are in force. The supervisor calls it after the spawn and
//!   before it writes a single byte of the PDF to the worker.
//! - **Unix:** [`limit_on_exec`] sets `RLIMIT_DATA` (the heap and every private writable mapping
//!   on Linux ≥ 4.7) and `RLIMIT_CORE` = 0 (no core dump holding the PDF) in the forked child,
//!   before `exec`, so the worker never runs without them.

use std::io;

/// Adds the memory, process-count and no-dialog limits to the worker's Job Object.
///
/// # Errors
///
/// Any failure of the system calls, or limits that do not read back as set. The caller then kills
/// the worker before it is given the PDF.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn limit_job(
    job: &process_wrap::tokio::JobObjectHandle,
    max_bytes: usize,
) -> io::Result<()> {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};

    use windows::Win32::{
        Foundation::HANDLE,
        System::JobObjects::{
            JobObjectExtendedLimitInformation, QueryInformationJobObject,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        },
    };

    let handle = HANDLE(job.as_handle().as_raw_handle());
    let size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .map_err(io::Error::other)?;
    let query = |info: &mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION| -> io::Result<()> {
        // SAFETY: `handle` is the live job handle that `job` borrows for this whole function;
        // `info` is a properly aligned, writable `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` and `size`
        // is exactly its size, as `JobObjectExtendedLimitInformation` requires.
        unsafe {
            QueryInformationJobObject(
                Some(handle),
                JobObjectExtendedLimitInformation,
                std::ptr::from_mut(info).cast(),
                size,
                None,
            )
        }
        .map_err(io::Error::other)
    };

    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    query(&mut info)?;
    // Setting the extended limits replaces all of them: keep what `process-wrap` set (above all
    // kill-on-close) and add ours.
    let wanted = JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    info.BasicLimitInformation.LimitFlags |= wanted;
    info.BasicLimitInformation.ActiveProcessLimit = 1;
    info.ProcessMemoryLimit = max_bytes;
    // SAFETY: as above; `info` is a fully initialized, properly aligned
    // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` that outlives the call, and `size` is its size.
    unsafe {
        SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&info).cast(),
            size,
        )
    }
    .map_err(io::Error::other)?;

    let mut check = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    query(&mut check)?;
    let flags = check.BasicLimitInformation.LimitFlags;
    if !flags.contains(wanted | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
        || check.ProcessMemoryLimit != max_bytes
        || check.BasicLimitInformation.ActiveProcessLimit != 1
    {
        return Err(io::Error::other(
            "the worker's Job Object limits did not take effect",
        ));
    }
    Ok(())
}

/// The most committed memory any process of the worker's job has used so far.
///
/// # Errors
///
/// A failure of the system call.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn peak_process_memory(job: &process_wrap::tokio::JobObjectHandle) -> io::Result<u64> {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};

    use windows::Win32::{
        Foundation::HANDLE,
        System::JobObjects::{
            JobObjectExtendedLimitInformation, QueryInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        },
    };

    let handle = HANDLE(job.as_handle().as_raw_handle());
    let size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .map_err(io::Error::other)?;
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: as in `limit_job`.
    unsafe {
        QueryInformationJobObject(
            Some(handle),
            JobObjectExtendedLimitInformation,
            std::ptr::from_mut(&mut info).cast(),
            size,
            None,
        )
    }
    .map_err(io::Error::other)?;
    Ok(info.PeakProcessMemoryUsed as u64)
}

/// Makes the child set its memory and core-dump limits between `fork` and `exec`.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn limit_on_exec(command: &mut tokio::process::Command, max_bytes: u64) {
    let memory = libc::rlimit {
        rlim_cur: max_bytes as libc::rlim_t,
        rlim_max: max_bytes as libc::rlim_t,
    };
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the closure runs in the forked child before `exec`. It only calls `setrlimit`, which
    // is async-signal-safe, on two `rlimit` values copied into it, and allocates nothing
    // (`io::Error::last_os_error` is a plain OS error code). A failure makes the spawn fail, so the
    // worker never runs without its limits.
    unsafe {
        command.pre_exec(move || {
            if libc::setrlimit(libc::RLIMIT_DATA, &memory) != 0
                || libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
