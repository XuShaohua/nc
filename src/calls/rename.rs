/// Change name or location of a file.
///
/// # Examples
///
/// ```
/// let tmpdir = tempfile::tempdir().unwrap();
/// let path = tmpdir.path().join("nc-rename");
/// let path = path.to_str().unwrap();
/// let ret = unsafe { nc::openat(nc::AT_FDCWD, path, nc::O_WRONLY | nc::O_CREAT, 0o644) };
/// assert!(ret.is_ok());
/// let fd = ret.unwrap();
/// let ret = unsafe { nc::close(fd) };
/// assert!(ret.is_ok());
/// let new_path = tmpdir.path().join("nc-rename-new");
/// let new_path = new_path.to_str().unwrap();
/// let ret = unsafe { nc::rename(path, new_path) };
/// assert!(ret.is_ok());
/// let ret = unsafe { nc::unlinkat(nc::AT_FDCWD, new_path, 0) };
/// assert!(ret.is_ok());
/// ```
pub unsafe fn rename<P: AsRef<Path>>(oldfilename: P, newfilename: P) -> Result<(), Errno> {
    let oldfilename = CString::new(oldfilename.as_ref());
    let oldfilename_ptr = oldfilename.as_ptr() as usize;
    let newfilename = CString::new(newfilename.as_ref());
    let newfilename_ptr = newfilename.as_ptr() as usize;
    unsafe { syscall2(SYS_RENAME, oldfilename_ptr, newfilename_ptr).map(drop) }
}
