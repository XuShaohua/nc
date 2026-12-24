// Copyright (c) 2020 Xu Shaohua <shaohua@biofan.org>. All rights reserved.
// Use of this source is governed by Apache-2.0 License that can be found
// in the LICENSE file.

use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct File {
    fd: i32,
    path: PathBuf,
}

impl File {
    #[must_use]
    pub fn new(path: &Path) -> Self {
        Self {
            fd: -1,
            path: path.to_path_buf(),
        }
    }

    pub fn open(&mut self) -> Result<(), nc::Errno> {
        let Some(path) = self.path.to_str() else {
            return Err(nc::EINVAL);
        };
        let ret = unsafe { nc::openat(nc::AT_FDCWD, path, nc::O_RDONLY, 0) };
        match ret {
            Ok(fd) => {
                self.fd = fd;
                Ok(())
            }
            Err(errno) => Err(errno),
        }
    }
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n_read = unsafe { nc::read(self.fd, buf) };
        match n_read {
            Ok(n_read) => usize::try_from(n_read).map_err(|_| io::Error::other("invalid size")),
            Err(errno) => Err(io::Error::other(format!("errno: {errno}"))),
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if self.fd > -1 {
            println!("closing fd: {}", self.fd);
            let _ = unsafe { nc::close(self.fd) };
            self.fd = -1;
        }
    }
}

fn test_fd() {
    let path = Path::new("/etc/issue");
    let mut fd = File::new(path);
    if let Err(errno) = fd.open() {
        eprintln!("Failed to open file: {}", nc::strerror(errno));
        return;
    }
    println!("fd: {fd:?}");
    let buf = BufReader::new(fd);
    let Ok(lines) = buf.lines().collect::<io::Result<Vec<String>>>() else {
        return;
    };
    print!("lines: {lines:?}");
}

fn main() {
    test_fd();
}
