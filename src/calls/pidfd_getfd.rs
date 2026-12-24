/// Obtain a duplicate of another process's file descriptor.
///
/// # Examples
///
/// ```
/// const STDOUT_FD: i32 = 1;
///
/// let tmpdir = tempfile::tempdir().unwrap();
/// let path = tmpdir.path().join("nc-pidfdopen");
/// let path = path.to_str().unwrap();
///
/// // Pipe used by the child to signal that stdout has been redirected.
/// let mut ready = [-1_i32; 2];
/// let ret = unsafe { nc::pipe2(&mut ready, 0) };
/// assert!(ret.is_ok());
///
/// let pid = unsafe { nc::fork() };
/// assert!(pid.is_ok());
/// let pid = pid.unwrap();
/// if pid == 0 {
///     let ret = unsafe { nc::close(ready[0]) };
///     assert!(ret.is_ok());
///
///     println!("In child process, pid: {}", unsafe { nc::getpid() });
///     let fd = unsafe {
///         nc::openat(
///             nc::AT_FDCWD,
///             path,
///             nc::O_CREAT | nc::O_WRONLY | nc::O_TRUNC,
///             0o644,
///         )
///     };
///     assert!(fd.is_ok());
///     let fd = fd.unwrap();
///     let ret = unsafe { nc::dup3(fd, STDOUT_FD, 0) };
///     assert!(ret.is_ok());
///     println!("[child] stdout redirected to file!");
///
///     let b = [b'x'];
///     let ret = unsafe { nc::write(ready[1], &b) };
///     assert_eq!(ret, Ok(1));
///
///     // Stay alive until the parent kills this process.
///     let t = nc::timespec_t {
///         tv_sec: 10,
///         tv_nsec: 0,
///     };
///     unsafe {
///         let _ = nc::nanosleep(&t, None);
///         let _ = nc::close(fd);
///         let _ = nc::unlinkat(nc::AT_FDCWD, path, 0);
///         nc::exit(0);
///     }
/// }
///
/// let ret = unsafe { nc::close(ready[1]) };
/// assert!(ret.is_ok());
/// let mut buf = [0_u8; 1];
/// let ret = unsafe { nc::read(ready[0], &mut buf) };
/// assert_eq!(ret, Ok(1));
/// let ret = unsafe { nc::close(ready[0]) };
/// assert!(ret.is_ok());
///
/// println!("[parent] child pid: {}", pid);
///
/// let pidfd = unsafe { nc::pidfd_open(pid, 0) };
/// if pidfd == Err(nc::errno::ENOSYS) {
///     eprintln!("PIDFD_OPEN syscall not supported in this system");
///     unsafe {
///         let _ = nc::kill(pid, nc::SIGKILL);
///         let _ = nc::wait4(pid, None, 0, None);
///         let _ = nc::unlinkat(nc::AT_FDCWD, path, 0);
///     }
///     return;
/// }
/// let pidfd = pidfd.unwrap();
///
/// let child_stdout_fd = unsafe { nc::pidfd_getfd(pidfd, STDOUT_FD, 0) };
/// if child_stdout_fd == Err(nc::errno::ENOSYS) {
///     eprintln!("PIDFD_GETFD syscall not supported in this system");
///     unsafe {
///         let _ = nc::pidfd_send_signal(pidfd, nc::SIGKILL, None, 0);
///         let _ = nc::close(pidfd);
///         let _ = nc::wait4(pid, None, 0, None);
///         let _ = nc::unlinkat(nc::AT_FDCWD, path, 0);
///     }
///     return;
/// }
/// let child_stdout_fd = child_stdout_fd.unwrap();
/// let msg = b"Hello, msg from parent process\n";
/// let ret = unsafe { nc::write(child_stdout_fd, msg) };
/// assert!(ret.is_ok());
/// let nwrite = ret.unwrap();
/// assert_eq!(nwrite as usize, msg.len());
///
/// let ret = unsafe { nc::pidfd_send_signal(pidfd, nc::SIGKILL, None, 0) };
/// assert!(ret.is_ok());
/// let ret = unsafe { nc::close(pidfd) };
/// assert!(ret.is_ok());
/// let ret = unsafe { nc::close(child_stdout_fd) };
/// assert!(ret.is_ok());
/// let ret = unsafe { nc::wait4(pid, None, 0, None) };
/// assert!(ret.is_ok());
/// let _ = unsafe { nc::unlinkat(nc::AT_FDCWD, path, 0) };
/// ```
pub unsafe fn pidfd_getfd(pidfd: i32, target_fd: i32, flags: u32) -> Result<i32, Errno> {
    let pidfd = pidfd as usize;
    let target_fd = target_fd as usize;
    let flags = flags as usize;
    unsafe { syscall3(SYS_PIDFD_GETFD, pidfd, target_fd, flags).map(|ret| ret as i32) }
}
