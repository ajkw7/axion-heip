//! Restrictive file permissions for anything containing secret material:
//! `chmod 600` on Unix, and on Windows an access list that names only the
//! current user and no longer inherits entries from the folder. As with root
//! on Unix, a Windows administrator can still take the file over.

use crate::mode::SecurityMode;

/// Restricts `path` to its owner as strictly as `mode` demands: in production
/// mode it is an error if that fails or has no effect, as on file systems
/// without permissions. In demo mode it is only an attempt.
pub fn restrict_for(mode: SecurityMode, path: &str) -> std::io::Result<()> {
    let result = restrict_to_owner(path);
    if !mode.requires_restrictive_permissions() {
        return Ok(());
    }
    result?;
    if !is_restricted_to_owner(path)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the file can't be restricted to its owner",
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub fn restrict_to_owner(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o600); // rw for owner only
    std::fs::set_permissions(path, perms)
}

/// Fails if the file system has no access lists (FAT, some network shares).
#[cfg(windows)]
pub fn restrict_to_owner(path: &str) -> std::io::Result<()> {
    windows::restrict_to_owner(path)
}

#[cfg(unix)]
pub fn is_restricted_to_owner(path: &str) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    Ok(mode & 0o077 == 0)
}

#[cfg(windows)]
pub fn is_restricted_to_owner(path: &str) -> std::io::Result<bool> {
    windows::is_restricted_to_owner(path)
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::io::{Error, Result};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, EqualSid, GetAce, GetLengthSid, GetTokenInformation, InitializeAcl,
        TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn check(ok: i32) -> Result<()> {
        if ok == 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    fn check_code(code: u32) -> Result<()> {
        if code != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }

    fn wide(path: &str) -> Result<Vec<u16>> {
        if path.contains('\0') {
            return Err(Error::from(std::io::ErrorKind::InvalidInput));
        }
        Ok(path.encode_utf16().chain([0]).collect())
    }

    /// The account this process runs as: a `TOKEN_USER` followed by the SID it
    /// points to, in a buffer aligned for both.
    struct CurrentUser(Vec<u64>);

    impl CurrentUser {
        fn get() -> Result<Self> {
            let mut token: HANDLE = null_mut();
            check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
            let mut size = 0;
            // Only asks for the size, so this call is meant to fail.
            unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size) };
            let mut buffer = vec![0u64; (size as usize).max(size_of::<TOKEN_USER>()).div_ceil(8)];
            let result = check(unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * 8) as u32,
                    &mut size,
                )
            });
            unsafe { CloseHandle(token) };
            result.map(|()| Self(buffer))
        }

        fn sid(&self) -> PSID {
            unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }

    pub fn restrict_to_owner(path: &str) -> Result<()> {
        let path = wide(path)?;
        let user = CurrentUser::get()?;
        // ACCESS_ALLOWED_ACE already contains the first four bytes of the SID.
        let size = size_of::<ACL>()
            + size_of::<ACCESS_ALLOWED_ACE>()
            + unsafe { GetLengthSid(user.sid()) } as usize;
        let mut buffer = vec![0u32; size.div_ceil(4)];
        let acl = buffer.as_mut_ptr().cast::<ACL>();
        check(unsafe { InitializeAcl(acl, (buffer.len() * 4) as u32, ACL_REVISION) })?;
        check(unsafe { AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, user.sid()) })?;
        // PROTECTED is what drops the entries inherited from the folder.
        let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        check_code(unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                what,
                null_mut(),
                null_mut(),
                acl,
                null(),
            )
        })
    }

    pub fn is_restricted_to_owner(path: &str) -> Result<bool> {
        let path = wide(path)?;
        let user = CurrentUser::get()?;
        let mut acl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        check_code(unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            )
        })?;
        let restricted = unsafe { grants_only(acl, user.sid()) };
        unsafe { LocalFree(descriptor) };
        restricted
    }

    /// # Safety
    /// `acl` must be null or a valid ACL, and `user` a valid SID.
    unsafe fn grants_only(acl: *const ACL, user: PSID) -> Result<bool> {
        // No list at all means that everyone has access.
        if acl.is_null() {
            return Ok(false);
        }
        for index in 0..u32::from((*acl).AceCount) {
            let mut ace: *mut c_void = null_mut();
            check(GetAce(acl, index, &mut ace))?;
            match u32::from((*ace.cast::<ACE_HEADER>()).AceType) {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE => {
                    let sid = &raw mut (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart;
                    if EqualSid(sid.cast(), user) == 0 {
                        return Ok(false);
                    }
                }
                // Conditional and other rare entries may grant access too.
                _ => return Ok(false),
            }
        }
        Ok(true)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn restrict_to_owner_actually_changes_the_mode_bits() {
        let path = std::env::temp_dir().join("heip_secure_test_perms.txt");
        let path_str = path.to_str().unwrap();
        std::fs::write(path_str, b"secret").unwrap();

        // Start from something permissive to prove this function is the
        // one narrowing it, not just checking an already-narrow default.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path_str, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_restricted_to_owner(path_str).unwrap());

        restrict_to_owner(path_str).unwrap();
        assert!(
            is_restricted_to_owner(path_str).unwrap(),
            "expected group/other bits cleared after restrict_to_owner"
        );

        std::fs::remove_file(&path).ok();
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn restrict_to_owner_replaces_the_inherited_access_list() {
        // A folder that grants everyone access, so the file starts out open
        // whatever the permissions of the temporary folder are.
        let dir = std::env::temp_dir().join(format!("heip_secure_test_acl_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let everyone = "*S-1-1-0:(OI)(CI)R";
        let icacls = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", everyone])
            .output()
            .unwrap();
        assert!(icacls.status.success(), "{icacls:?}");
        let file = dir.join("secret.txt");
        let path = file.to_str().unwrap();
        std::fs::write(path, b"secret").unwrap();
        assert!(!is_restricted_to_owner(path).unwrap());

        restrict_to_owner(path).unwrap();
        assert!(is_restricted_to_owner(path).unwrap());

        // Still fully usable by the user who owns it.
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, b" kept"))
            .unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"secret kept");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failures_are_reported() {
        let missing = std::env::temp_dir().join("heip_secure_test_no_such_file");
        assert!(restrict_to_owner(missing.to_str().unwrap()).is_err());
        assert!(is_restricted_to_owner(missing.to_str().unwrap()).is_err());
    }
}

#[cfg(test)]
mod mode_tests {
    use super::*;

    #[test]
    fn only_production_mode_insists_on_permissions() {
        let missing = std::env::temp_dir().join("heip_secure_test_no_such_file_for_mode");
        let missing = missing.to_str().unwrap();
        assert!(restrict_for(SecurityMode::Production, missing).is_err());
        assert!(restrict_for(SecurityMode::Demo, missing).is_ok());
    }
}
