// Favonius — high-performance file transfer over UDP
// Copyright (c) 2025-2026 Vantino SàRL
// SPDX-License-Identifier: Apache-2.0

//! macOS send backend: one `sendto` per packet, on the calling thread.
//!
//! macOS has neither GSO/USO nor a public `sendmmsg`, so a flush is a loop of
//! single-datagram sends.
//!
//! This used to hand each flush to four worker threads sharing the socket.
//! The kernel serialises sends on one socket, so that bought no parallelism,
//! and every flush, often of a single paced packet, waited for a thread to be
//! scheduled. Measured on GitHub's macOS runners (2026-12-23), sending inline
//! took 200 MB from 1.7 s to 0.9 s on arm64 and from 3.4 s to 2.3 s on Intel;
//! with the CPU overloaded, 2 MB went from 4.1 s to 0.13 s on arm64, and from
//! over 45 s to 0.7 s on Intel (medians).

use std::net::SocketAddr;
use std::os::unix::io::RawFd;

use crate::common::{Capabilities, PacketBatchSender, SendError};

/// Whether `fd` is a connected socket.
///
/// The sender hands this backend a socket it has already `connect`ed to the
/// data port. On Linux, `sendto` with an address on a connected UDP socket
/// is accepted and the address ignored; on macOS (XNU's `udp_output`, as on
/// the BSDs) it fails with `EISCONN`. Every data packet was refused that
/// way: the handshake, which goes through tokio's `send`, completed, and
/// the peer then saw no data at all. A connected socket must be written
/// with no address.
fn is_connected(fd: RawFd) -> bool {
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let ret = unsafe { libc::getpeername(fd, &mut peer as *mut _ as *mut libc::sockaddr, &mut len) };
    ret == 0
}

pub struct SendtoBatchSender {
    fd: RawFd,
    /// Whether `fd` was already connected; see [`is_connected`].
    connected: bool,
    dest: libc::sockaddr_in,
    /// Packets staged for the next flush.
    packets: Vec<Vec<u8>>,
    batch_capacity: usize,
}

impl SendtoBatchSender {
    pub fn new(socket_fd: RawFd, remote: SocketAddr, batch_capacity: usize) -> Self {
        let connected = is_connected(socket_fd);
        tracing::debug!(connected, "macos/sendto: socket state");
        Self {
            fd: socket_fd,
            connected,
            dest: sockaddr_from(remote),
            packets: Vec::with_capacity(batch_capacity),
            batch_capacity,
        }
    }

    fn send_one(&self, data: &[u8]) -> std::io::Result<()> {
        // SAFETY: `data` is valid for `data.len()` bytes and `dest` is a
        // fully initialised sockaddr_in of the length passed.
        let ret = unsafe {
            if self.connected {
                libc::send(self.fd, data.as_ptr() as *const libc::c_void, data.len(), 0)
            } else {
                libc::sendto(
                    self.fd,
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                    0,
                    &self.dest as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl PacketBatchSender for SendtoBatchSender {
    fn stage(&mut self, packet: &[u8]) -> Result<usize, SendError> {
        if self.packets.len() >= self.batch_capacity {
            return Err(SendError::BatchFull);
        }
        self.packets.push(packet.to_vec());
        Ok(packet.len())
    }

    fn flush(&mut self) -> Result<usize, SendError> {
        let mut sent = 0usize;
        for data in &self.packets {
            match self.send_one(data) {
                Ok(()) => sent += 1,
                // Count honestly so the congestion controller treats the
                // packet as lost. A full buffer is routine and stays at
                // debug; anything else is a fault in the path and must be
                // visible, or a backend that sends nothing looks like a
                // peer that never answers.
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    tracing::debug!(error = %err, "send failed; packet dropped");
                }
                Err(err) => tracing::warn!(error = %err, "send failed; packet dropped"),
            }
        }
        self.packets.clear();
        Ok(sent)
    }

    fn is_full(&self) -> bool {
        self.packets.len() >= self.batch_capacity
    }

    fn pending(&self) -> usize {
        self.packets.len()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            max_batch_size: self.batch_capacity,
            supports_segmentation_offload: false,
            supports_zero_copy: false,
            typical_throughput_mbps: 550,
        }
    }

    fn name(&self) -> &'static str {
        "macos/sendto"
    }
}

fn sockaddr_from(addr: SocketAddr) -> libc::sockaddr_in {
    match addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as u8;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from(*v4.ip()).to_be(),
            };
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            sa
        }
        _ => panic!("IPv6 not yet supported"),
    }
}
