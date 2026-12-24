/// Change ownership of a file.
///
/// # Examples
///
/// ```
/// let filename = format!("/tmp/nc-fchown-{}", unsafe { nc::getpid() });
/// let fd = unsafe {
///     nc::openat(
///         nc::AT_FDCWD,
///         filename.as_str(),
///         nc::O_CREAT | nc::O_WRONLY | nc::O_TRUNC,
///         0o644
///     )
/// };
/// assert!(fd.is_ok());
/// let fd = fd.unwrap();
/// let ret = unsafe { nc::fchown(fd, 0, 0) };
/// if unsafe { nc::geteuid() } == 0 {
///     assert!(ret.is_ok());
/// } else {
///     assert_eq!(ret, Err(nc::EPERM));
/// }
/// let ret = unsafe { nc::close(fd) };
/// assert!(ret.is_ok());
/// let ret = unsafe { nc::unlinkat(nc::AT_FDCWD, filename.as_str(), 0) };
/// assert!(ret.is_ok());
/// ```
pub unsafe fn fchown(fd: i32, user: uid_t, group: gid_t) -> Result<(), Errno> {
    let fd = fd as usize;
    let user = user as usize;
    let group = group as usize;
    unsafe { syscall3(SYS_FCHOWN, fd, user, group).map(drop) }
}
