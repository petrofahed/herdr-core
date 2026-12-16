use super::*;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStringExt;

fn folded_pipe_name(name: &OsStr) -> impl Iterator<Item = u16> + '_ {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Wdk::System::SystemServices::RtlUpcaseUnicodeChar;
    name.encode_wide().map(|unit| unsafe { RtlUpcaseUnicodeChar(unit) })
}

pub(crate) fn holder_socket(socket: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for unit in folded_pipe_name(socket.file_name().unwrap_or(socket.as_os_str())) {
        digest.update(unit.to_le_bytes());
    }
    // A separate namespace from the old .holder.sock names, independent of the socket length.
    socket.with_file_name(format!("hc-holder-{:x}.sock", digest.finalize()))
}

/// Older holders keep their session's log open even if their registry has no PID map.
pub(crate) fn holder_log_processes(log: &Path) -> io::Result<BTreeMap<u32, u64>> {
    use windows_sys::Win32::System::RestartManager::*;
    let path = wide(std::path::absolute(log)?.as_os_str());
    let result =
        |code: u32| if code == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) };
    unsafe {
        let mut id = 0;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        result(RmStartSession(&mut id, 0, key.as_mut_ptr()))?;
        let processes = (|| {
            result(RmRegisterResources(id, 1, &path.as_ptr(), 0, null(), 0, null()))?;
            let mut entries: Vec<RM_PROCESS_INFO> = Vec::new();
            loop {
                let mut needed = 0;
                let mut count = entries.len() as u32;
                let data = if entries.is_empty() { null_mut() } else { entries.as_mut_ptr() };
                let status = RmGetList(id, &mut needed, &mut count, data, &mut 0);
                if status == ERROR_MORE_DATA {
                    entries.resize(needed as usize, RM_PROCESS_INFO::default());
                    continue;
                }
                result(status)?;
                return Ok(entries[..count as usize]
                    .iter()
                    .map(|entry| {
                        let process = entry.Process;
                        (process.dwProcessId, filetime_ticks(process.ProcessStartTime))
                    })
                    .collect());
            }
        })();
        RmEndSession(id);
        processes
    }
}

fn filetime_ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

pub(crate) fn holder_peer_identity(stream: &Stream) -> io::Result<(u32, u64)> {
    let mut pid = 0;
    check(unsafe { GetNamedPipeServerProcessId(stream.0.raw(), &mut pid) })?;
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let [mut start, mut exit, mut kernel, mut user]: [FILETIME; 4] = unsafe { zeroed() };
    check(unsafe { GetProcessTimes(process.as_raw_handle(), &mut start, &mut exit, &mut kernel, &mut user) })?;
    Ok((pid, filetime_ticks(start)))
}

/// Discover only the legacy holder and the generations belonging to this session.
pub(crate) fn holder_endpoints(legacy: &Path, prefix: &str) -> io::Result<Vec<PathBuf>> {
    let dir = legacy.parent().expect("holder socket has a parent");
    let pattern = format!("{prefix}*.sock");
    let legacy_name = legacy.as_os_str();
    let legacy_key: Vec<_> = folded_pipe_name(legacy_name).collect();
    let prefix_key: Vec<_> = folded_pipe_name(OsStr::new(prefix)).collect();
    let extension: Vec<_> = folded_pipe_name(OsStr::new(".sock")).collect();
    let mut sockets = Vec::new();
    for query in [legacy_name, OsStr::new(&pattern)] {
        let names = find_names(query).map_err(|error| {
            io::Error::new(error.kind(), format!("cannot discover holders for {}: {error}", legacy.display()))
        })?;
        for name in names {
            let path = dir.join(name);
            let key: Vec<_> = folded_pipe_name(path.as_os_str()).collect();
            let generation =
                key.strip_prefix(prefix_key.as_slice()).and_then(|rest| rest.strip_suffix(extension.as_slice()));
            if key == legacy_key
                || generation.is_some_and(|id| {
                    matches!(id.len(), crate::paths::HOLDER_ID | 32)
                        && id.iter().all(|&unit| u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_hexdigit()))
                })
            {
                sockets.push(path);
            }
        }
    }
    sockets.sort();
    sockets.dedup();
    Ok(sockets)
}

/// Holders are found by name, and a search cannot look below `\\.\pipe\`:
/// refuse a pipe name with another `\` in it rather than lose its holders.
pub fn check_socket(socket: &Path) -> Result<(), crate::rpc::RpcError> {
    let name = socket.to_string_lossy().replace('/', r"\").to_ascii_lowercase();
    let rest = name.strip_prefix(r"\\.\pipe\").or_else(|| name.strip_prefix(r"\\?\pipe\"));
    if !rest.is_some_and(|rest| rest.contains('\\')) {
        return Ok(());
    }
    Err(crate::rpc::RpcError::new(
        "usage",
        format!("the pipe name {} has a folder in it, so core could not find its holders", socket.display()),
        r"use a pipe name with no other \ after \\.\pipe\ (HC_SOCKET or socket in the config)",
    ))
}

/// The names a `FindFirstFileW` pattern matches: pipes under `\\.\pipe\`, files elsewhere.
fn find_names(pattern: &OsStr) -> io::Result<Vec<OsString>> {
    let pattern = wide(pattern);
    let mut data: WIN32_FIND_DATAW = unsafe { zeroed() };
    let handle = unsafe { FindFirstFileW(pattern.as_ptr(), &mut data) };
    if handle == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        return match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_FILE_NOT_FOUND | ERROR_NO_MORE_FILES) => Ok(Vec::new()),
            _ => Err(error),
        };
    }

    let mut names = Vec::new();
    let error = loop {
        let len = data.cFileName.iter().position(|&c| c == 0).unwrap_or(data.cFileName.len());
        names.push(OsString::from_wide(&data.cFileName[..len]));
        if unsafe { FindNextFileW(handle, &mut data) } == 0 {
            break io::Error::last_os_error();
        }
    };
    unsafe { FindClose(handle) };
    if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) { Ok(names) } else { Err(error) }
}

#[cfg(test)]
mod holder_discovery_tests {
    use super::*;

    #[test]
    fn discovers_only_the_named_sessions_legacy_and_current_holders() -> io::Result<()> {
        let stem = format!(r"\\.\pipe\herdr-test-{}", crate::platform::random_hex());
        let legacy = PathBuf::from(format!("{stem}.holder.sock"));
        let prefix = format!("{stem}.holder.");
        let current = PathBuf::from(format!("{prefix}01234567.sock"));
        let older = PathBuf::from(format!("{prefix}0123456789abcdef0123456789abcdef.sock"));
        let other_session = PathBuf::from(format!("{stem}-other.holder.01234567.sock"));
        let overlapping_session = PathBuf::from(format!("{prefix}dev.holder.01234567.sock"));
        let non_hex_generation = PathBuf::from(format!("{prefix}not-hex0.sock"));
        let wrong_suffix = PathBuf::from(format!("{prefix}01234567.other"));

        assert!(holder_endpoints(&legacy, &prefix)?.is_empty());
        let _listeners = [
            listen(&legacy)?,
            listen(&current)?,
            listen(&older)?,
            listen(&other_session)?,
            listen(&overlapping_session)?,
            listen(&non_hex_generation)?,
            listen(&wrong_suffix)?,
        ];
        let found = holder_endpoints(&legacy, &prefix)?;
        let mut expected = vec![legacy, current, older];
        expected.sort();
        assert_eq!(found, expected);
        Ok(())
    }

    #[test]
    fn a_pipe_name_with_a_folder_is_refused() {
        for good in [r"\\.\pipe\herdr-core-me-default.sock", r"C:\Users\me\run\core.sock"] {
            assert!(check_socket(Path::new(good)).is_ok(), "{good}");
        }
        for bad in [r"\\.\pipe\team\core.sock", r"\\.\PIPE\a\b", "//./pipe/a/b", r"\\?\pipe\a\b"] {
            assert!(check_socket(Path::new(bad)).is_err(), "{bad}");
        }
    }
}
