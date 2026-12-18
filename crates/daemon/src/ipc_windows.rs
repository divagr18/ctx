//! Windows per-user restricted named pipe transport with SID-only DACL and peer PID inspection.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::ptr;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use ctx_protocol::error::{ErrorCode, ProtocolError};
#[cfg(windows)]
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};

/// Peer OS identity signals retrieved from a connected Windows named pipe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: Option<u32>,
}

/// Returns the current signed-in Windows user's SID string (e.g., `S-1-5-21-...`).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn current_user_sid_string() -> Result<String, ProtocolError> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle; OpenProcessToken writes `token`.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "OpenProcessToken failed",
        ));
    }

    let mut needed: u32 = 0;
    // SAFETY: Query required buffer size first.
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe { CloseHandle(token) };
        return Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "GetTokenInformation size query failed",
        ));
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buffer = vec![0usize; words];
    // SAFETY: buffer is usize-aligned and at least `needed` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "GetTokenInformation(TokenUser) failed",
        ));
    }

    // SAFETY: buffer is usize-aligned and holds a valid TOKEN_USER structure returned by Windows.
    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_wide: *mut u16 = ptr::null_mut();
    // SAFETY: token_user.User.Sid points into `buffer`.
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) };
    if ok == 0 || sid_wide.is_null() {
        return Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "ConvertSidToStringSidW failed",
        ));
    }

    // SAFETY: sid_wide is a NUL-terminated UTF-16 string allocated by Windows.
    let sid_string = unsafe {
        let mut len = 0usize;
        while *sid_wide.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_wide, len);
        let s = String::from_utf16_lossy(slice);
        LocalFree(sid_wide.cast());
        s
    };

    Ok(sid_string)
}

/// Computes the canonical per-user Windows named pipe path `\\.\pipe\ctx-v1-<sid>`.
#[cfg(windows)]
pub fn default_user_pipe_name() -> Result<String, ProtocolError> {
    let sid = current_user_sid_string()?;
    Ok(format!(r"\\.\pipe\ctx-v1-{sid}"))
}

/// Creates a Windows named pipe server instance restricted to the current user's SID via SDDL DACL.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn create_restricted_pipe_server(
    pipe_name: &str,
    first_instance: bool,
) -> Result<NamedPipeServer, ProtocolError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let sid = current_user_sid_string()?;
    // Protected DACL granting Generic All ONLY to the signed-in user SID (blocks other users & network).
    let sddl = format!("D:P(A;;GA;;;{sid})");
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sd: *mut c_void = ptr::null_mut();
    // SAFETY: wide is NUL-terminated UTF-16; Windows allocates `sd` freed below via LocalFree.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "failed creating user-SID security descriptor for named pipe",
        ));
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);

    // SAFETY: `sa` points to a valid SECURITY_ATTRIBUTES for the synchronous create call.
    let res = unsafe { opts.create_with_security_attributes_raw(pipe_name, (&raw mut sa).cast()) };

    // SAFETY: Free SDDL security descriptor allocated by Windows.
    unsafe {
        LocalFree(sd);
    }

    res.map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("failed creating restricted named pipe '{pipe_name}': {e}"),
        )
    })
}

/// Queries the connected peer's OS process ID from a Windows named pipe server handle.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn query_peer_identity(server: &NamedPipeServer) -> PeerIdentity {
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    let handle = server.as_raw_handle();
    let mut pid: u32 = 0;
    // SAFETY: `handle` is a valid connected named pipe handle owned by `server`.
    let ok = unsafe { GetNamedPipeClientProcessId(handle.cast(), &mut pid) };
    if ok != 0 && pid != 0 {
        PeerIdentity { pid: Some(pid) }
    } else {
        PeerIdentity { pid: None }
    }
}

/// Connects to a local Windows named pipe with bounded retry for `ERROR_PIPE_BUSY`.
#[cfg(windows)]
pub async fn connect_pipe_with_retry(
    pipe_name: &str,
    timeout: Duration,
) -> Result<NamedPipeClient, ProtocolError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(231) || e.kind() == std::io::ErrorKind::NotFound => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(ProtocolError::new(
                        ErrorCode::Timeout,
                        format!("timed out connecting to named pipe '{pipe_name}': {e}"),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Err(e) => {
                return Err(ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed connecting to named pipe '{pipe_name}': {e}"),
                ));
            }
        }
    }
}
