fn main() {
    let Ok(tmpdir) = tempfile::tempdir() else {
        return;
    };
    let path = tmpdir.path().join("nc-ioctl");
    let Some(path) = path.to_str() else {
        return;
    };
    let ret = unsafe { nc::openat(nc::AT_FDCWD, path, nc::O_WRONLY | nc::O_CREAT, 0o644) };
    let Ok(fd) = ret else {
        return;
    };
    let mut attr: i32 = 0;
    let cmd = nc::FS_IOC_GETFLAGS;
    let attr_ptr = std::ptr::from_mut(&mut attr).cast::<std::ffi::c_void>();
    let ret = unsafe { nc::ioctl(fd, cmd, attr_ptr) };
    assert!(ret.is_ok());
    println!("attr: {attr}");

    let ret = unsafe { nc::close(fd) };
    assert!(ret.is_ok());
    let ret = unsafe { nc::unlinkat(nc::AT_FDCWD, path, 0) };
    assert!(ret.is_ok());
}
