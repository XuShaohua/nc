/// Change working directory.
///
/// # Examples
///
/// ```
/// # struct CwdGuard(std::path::PathBuf);
/// # impl Drop for CwdGuard {
/// #     fn drop(&mut self) {
/// #         let _ = std::env::set_current_dir(&self.0);
/// #     }
/// # }
/// let tmpdir = tempfile::tempdir().unwrap();
/// let path = tmpdir.path().canonicalize().unwrap();
/// let path = path.to_str().unwrap();
/// let old_cwd = std::env::current_dir().unwrap();
/// # let _cwd_guard = CwdGuard(old_cwd.clone());
/// // Open folder directly.
/// let ret = unsafe { nc::chdir(path) };
/// assert!(ret.is_ok());
///
/// let mut buf = [0_u8; nc::PATH_MAX as usize + 1];
/// let ret = unsafe { nc::getcwd(&mut buf) };
/// assert!(ret.is_ok());
/// // Remove null-terminal char.
/// let path_len = ret.unwrap() as usize - 1;
/// let new_cwd = std::str::from_utf8(&buf[..path_len]);
/// assert_eq!(new_cwd, Ok(path));
/// std::env::set_current_dir(&old_cwd).unwrap();
/// ```
pub unsafe fn chdir<P: AsRef<Path>>(filename: P) -> Result<(), Errno> {
    let filename = CString::new(filename.as_ref());
    let filename_ptr = filename.as_ptr() as usize;
    unsafe { syscall1(SYS_CHDIR, filename_ptr).map(drop) }
}
