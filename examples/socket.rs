// Copyright (c) 2020 Xu Shaohua <shaohua@biofan.org>. All rights reserved.
// Use of this source is governed by Apache-2.0 License that can be found
// in the LICENSE file.

use nc::Errno;
use std::mem::size_of;
use std::thread;

const SERVER_PORT: u16 = 18080;

#[must_use]
#[inline]
const fn htons(host: u16) -> u16 {
    host.to_be()
}

fn main() -> Result<(), Errno> {
    let listen_fd = unsafe { nc::socket(nc::AF_INET, nc::SOCK_STREAM, 0)? };
    println!("listen fd: {listen_fd}");

    let addr = nc::sockaddr_in_t {
        sin_family: nc::sa_family_t::try_from(nc::AF_INET).unwrap_or_default(),
        sin_port: htons(SERVER_PORT),
        sin_addr: nc::in_addr_t {
            s_addr: nc::INADDR_ANY as u32,
        },
        ..Default::default()
    };
    println!("addr: {addr:?}");

    let ret = unsafe {
        let addr_alias: &nc::sockaddr_t =
            &*std::ptr::from_ref(&addr).cast::<nc::sockaddr_t>();
        nc::bind(
            listen_fd,
            addr_alias,
            u32::try_from(size_of::<nc::sockaddr_in_t>()).unwrap_or_default(),
        )
    };
    ret?;

    // Start worker thread
    thread::spawn(|| {
        println!("worker thread started");
        let socket_fd = unsafe { nc::socket(nc::AF_INET, nc::SOCK_STREAM, 0) };
        let Ok(socket_fd) = socket_fd else {
            eprintln!("Failed to create socket");
            return;
        };
        let addr = nc::sockaddr_in_t {
            sin_family: nc::sa_family_t::try_from(nc::AF_INET).unwrap_or_default(),
            sin_port: htons(SERVER_PORT),
            sin_addr: nc::in_addr_t {
                s_addr: nc::INADDR_ANY as u32,
            },
            ..Default::default()
        };
        unsafe {
            let addr_alias = std::ptr::from_ref(&addr).cast::<nc::sockaddr_t>();
            let ret = nc::connect(
                socket_fd,
                addr_alias,
                u32::try_from(size_of::<nc::sockaddr_in_t>()).unwrap_or_default(),
            );
            if let Err(errno) = ret {
                eprintln!("Failed to connect: {}", nc::strerror(errno));
            }
        }
    });

    unsafe {
        nc::listen(listen_fd, nc::SOCK_STREAM)?;
    }

    let conn_fd = unsafe { nc::accept4(listen_fd, None, None, nc::SOCK_CLOEXEC)? };
    println!("conn_fd: {conn_fd}");

    unsafe {
        nc::close(listen_fd)?;
    }

    Ok(())
}
