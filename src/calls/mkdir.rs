/// Create a directory.
///
/// # Examples
///
/// ```
/// let tmpdir = tempfile::tempdir().unwrap();
/// let path = tmpdir.path().join("nc-mkdir");
/// let path = path.to_str().unwrap();
/// let ret = unsafe { nc::mkdir(path, 0o755) };
/// assert!(ret.is_ok());
/// let ret = unsafe { nc::unlinkat(nc::AT_FDCWD, path, nc::AT_REMOVEDIR) };
/// assert!(ret.is_ok());
/// ```
pub unsafe fn mkdir<P: AsRef<Path>>(filename: P, mode: mode_t) -> Result<(), Errno> {
    let filename = CString::new(filename.as_ref());
    let filename_ptr = filename.as_ptr() as usize;
    let mode = mode as usize;
    unsafe { syscall2(SYS_MKDIR, filename_ptr, mode).map(drop) }
}
