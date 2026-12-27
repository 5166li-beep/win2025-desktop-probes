use super::*;
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

// Minimal winsafer.h surface. Level handles must be released with SaferCloseLevel.
const SAFER_SCOPEID_USER: u32 = 2;
const SAFER_LEVELID_NORMALUSER: u32 = 0x20000;
const SAFER_LEVEL_OPEN: u32 = 1;
#[link(name = "advapi32")]
unsafe extern "system" {
    fn SaferCreateLevel(
        scope: u32,
        level: u32,
        flags: u32,
        out: *mut SAFER_LEVEL_HANDLE,
        reserved: *const std::ffi::c_void,
    ) -> i32;
    fn SaferComputeTokenFromLevel(
        level: SAFER_LEVEL_HANDLE,
        source: HANDLE,
        out: *mut HANDLE,
        flags: u32,
        reserved: *mut std::ffi::c_void,
    ) -> i32;
    fn SaferCloseLevel(level: SAFER_LEVEL_HANDLE) -> i32;
}

pub(super) unsafe fn open(process: HANDLE, access: u32) -> Result<Handle> {
    let mut token = null_mut();
    check(
        OpenProcessToken(process, access, &mut token),
        "OpenProcessToken",
    )?;
    Ok(Handle(token))
}

// SID-bearing results point back into the supplied aligned storage.
unsafe fn query<T>(
    token: HANDLE,
    class: TOKEN_INFORMATION_CLASS,
    buf: &mut T,
    field: &'static str,
) -> Result<()> {
    let mut bytes = 0;
    check(
        GetTokenInformation(
            token,
            class,
            (buf as *mut T).cast(),
            size_of::<T>() as u32,
            &mut bytes,
        ),
        field,
    )
}

pub(super) unsafe fn rid(token: HANDLE) -> Result<u32> {
    let mut buf = [0usize; 64];
    query(token, TokenIntegrityLevel, &mut buf, "TokenIntegrityLevel")?;
    let sid = (*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
    ensure!(
        !sid.is_null() && IsValidSid(sid) != 0,
        "invalid integrity SID"
    );
    let count = *GetSidSubAuthorityCount(sid);
    ensure!(count > 0, "empty integrity SID");
    Ok(*GetSidSubAuthority(sid, count as u32 - 1))
}

unsafe fn same_user_session(source: HANDLE, candidate: HANDLE) -> Result<()> {
    let mut a = [0usize; 64];
    let mut b = [0usize; 64];
    query(source, TokenUser, &mut a, "TokenUser(parent)")?;
    query(candidate, TokenUser, &mut b, "TokenUser(peer)")?;
    ensure!(
        EqualSid(
            (*a.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            (*b.as_ptr().cast::<TOKEN_USER>()).User.Sid
        ) != 0,
        "different user"
    );
    let (mut x, mut y) = (0u32, 0u32);
    query(source, TokenSessionId, &mut x, "TokenSessionId(parent)")?;
    query(candidate, TokenSessionId, &mut y, "TokenSessionId(peer)")?;
    ensure!(x == y, "different session");
    Ok(())
}

unsafe fn safer(source: HANDLE) -> Result<Handle> {
    let mut level = null_mut();
    check(
        SaferCreateLevel(
            SAFER_SCOPEID_USER,
            SAFER_LEVELID_NORMALUSER,
            SAFER_LEVEL_OPEN,
            &mut level,
            null(),
        ),
        "SaferCreateLevel",
    )?;
    let mut token = null_mut();
    let result = check(
        SaferComputeTokenFromLevel(level, source, &mut token, 0, null_mut()),
        "SaferComputeTokenFromLevel",
    );
    SaferCloseLevel(level);
    result?;
    ensure!(!token.is_null(), "no restricted token");
    Ok(Handle(token))
}

unsafe fn lua(source: HANDLE) -> Result<Handle> {
    let mut token = null_mut();
    check(
        CreateRestrictedToken(
            source,
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut token,
        ),
        "CreateRestrictedToken",
    )?;
    Ok(Handle(token))
}

// Never edit the caller, shell or linked token, or raise a lower label.
unsafe fn lower_restricted(token: HANDLE) -> Result<()> {
    let current = rid(token)?;
    if current == 8192 {
        return Ok(());
    }
    ensure!(current == 12288, "unexpected restricted RID {current}");
    #[repr(C)]
    #[derive(Default)]
    struct Label {
        info: TOKEN_MANDATORY_LABEL,
        sid: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
    }
    let mut label = Label::default();
    let mut bytes = size_of_val(&label.sid) as u32;
    let sid = label.sid.as_mut_ptr().cast();
    check(
        CreateWellKnownSid(WinMediumLabelSid, null_mut(), sid, &mut bytes),
        "CreateWellKnownSid",
    )?;
    label.info.Label = SID_AND_ATTRIBUTES {
        Sid: sid,
        Attributes: SE_GROUP_INTEGRITY as u32,
    };
    check(
        SetTokenInformation(
            token,
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32 + bytes,
        ),
        "SetTokenInformation(IL)",
    )
}

// Only the desktop shell of this same interactive account is eligible.
unsafe fn shell(row: &mut Value) -> Result<Handle> {
    let hwnd = GetShellWindow();
    ensure!(!hwnd.is_null(), "no desktop shell");
    let mut pid = 0;
    check(GetWindowThreadProcessId(hwnd, &mut pid) as i32, "shell PID")?;
    row["shell_pid"] = json!(pid);
    let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    check((!process.is_null()) as i32, "OpenProcess(shell)")?;
    let process = Handle(process);
    let mut buf = [0u16; 32768];
    let mut n = buf.len() as u32;
    check(
        QueryFullProcessImageNameW(process.0, 0, buf.as_mut_ptr(), &mut n),
        "shell image",
    )?;
    let image = String::from_utf16(&buf[..n as usize])?;
    let n = GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) as usize;
    check(n as i32, "system directory")?;
    ensure!(n < buf.len(), "system directory length");
    let expected = format!(r"{}\explorer.exe", String::from_utf16(&buf[..n])?);
    ensure!(
        image.eq_ignore_ascii_case(&expected) && window_pid(hwnd) == pid,
        "unexpected shell image"
    );
    let token = open(process.0, TOKEN_QUERY | TOKEN_DUPLICATE)?;
    row["shell_rid"] = json!(rid(token.0)?);
    Ok(token)
}

const PRIMARY: u32 = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY;

pub(super) unsafe fn prepare(route: Route, row: &mut Value) -> Result<Handle> {
    // CreateRestrictedToken preserves the source handle access mask.
    let access = if route.as_user() {
        PRIMARY | TOKEN_ADJUST_DEFAULT
    } else {
        TOKEN_QUERY
    };
    let source = open(GetCurrentProcess(), access)?;
    let token = match route {
        Route::Safer => safer(source.0)?,
        Route::Lua => lua(source.0)?,
        Route::Shell => shell(row)?,
        Route::Linked => {
            let mut linked = TOKEN_LINKED_TOKEN::default();
            query(source.0, TokenLinkedToken, &mut linked, "TokenLinkedToken")?;
            ensure!(!linked.LinkedToken.is_null(), "no linked token");
            Handle(linked.LinkedToken)
        }
    };
    same_user_session(source.0, token.0)?;
    if route.as_user() {
        lower_restricted(token.0)?;
    }
    let il = rid(token.0)?;
    row["token_rid"] = json!(il);
    ensure!(il == 8192, "candidate RID {il}");
    if route.as_user() {
        return Ok(token);
    }
    let mut primary = null_mut();
    check(
        DuplicateTokenEx(
            token.0,
            PRIMARY,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        ),
        "DuplicateTokenEx(medium)",
    )?;
    Ok(Handle(primary))
}

// Enable only an already assigned privilege for the duration of the call.
pub(super) unsafe fn with_impersonation<T>(
    row: &mut Value,
    create: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let token = open(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)?;
    let mut luid = LUID::default();
    check(
        LookupPrivilegeValueW(null(), SE_IMPERSONATE_NAME, &mut luid),
        "LookupPrivilegeValueW",
    )?;
    let desired = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let mut previous = TOKEN_PRIVILEGES::default();
    let mut bytes = 0;
    SetLastError(0);
    let ok = AdjustTokenPrivileges(
        token.0,
        0,
        &desired,
        size_of_val(&previous) as _,
        &mut previous,
        &mut bytes,
    );
    let error = GetLastError();
    if ok == 0 || error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32))
            .context("AdjustTokenPrivileges(enable)");
    }
    row["impersonation_enabled_temporarily"] = json!(previous.PrivilegeCount != 0);
    let result = create();
    if previous.PrivilegeCount != 0 {
        SetLastError(0);
        let ok = AdjustTokenPrivileges(token.0, 0, &previous, 0, null_mut(), null_mut());
        let error = GetLastError();
        if ok == 0 || error != 0 {
            row["restore_win32"] = json!(error);
            result?;
            return Err(io::Error::from_raw_os_error(error as i32))
                .context("AdjustTokenPrivileges(restore)");
        }
    }
    result
}
