/// Signal a process through a pidfd.
///
/// @pidfd:  file descriptor of the process
/// @sig:    signal to send
/// @info:   signal info
/// @flags:  future flags
///
/// The syscall currently only signals via `PIDTYPE_PID` which covers
/// `kill(<positive-pid>, <signal>)`. It does not signal threads or process
/// groups.
/// In order to extend the syscall to threads and process groups the @flags
/// argument should be used. In essence, the @flags argument will determine
/// what is signaled and not the file descriptor itself. Put in other words,
/// grouping is a property of the flags argument not a property of the file
/// descriptor.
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
///     }
///     return;
/// }
/// let pidfd = pidfd.unwrap();
///
/// let child_stdout_fd = unsafe { nc::pidfd_getfd(pidfd, STDOUT_FD, 0) };
/// if child_stdout_fd == Err(nc::errno::ENOSYS) {
///     eprintln!("PIDFD_GETFD syscall not supported in this system");
///     unsafe {
///         let _ = nc::close(pidfd);
///         let _ = nc::kill(pid, nc::SIGKILL);
///         let _ = nc::wait4(pid, None, 0, None);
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
/// ```
pub unsafe fn pidfd_send_signal(
    pidfd: i32,
    sig: i32,
    info: Option<&mut siginfo_t>,
    flags: u32,
) -> Result<(), Errno> {
    let pidfd = pidfd as usize;
    let sig = sig as usize;
    let info_ptr = info.map_or(core::ptr::null_mut::<siginfo_t>() as usize, |info| {
        core::ptr::from_mut(info) as usize
    });
    let flags = flags as usize;
    unsafe { syscall4(SYS_PIDFD_SEND_SIGNAL, pidfd, sig, info_ptr, flags).map(drop) }
}
