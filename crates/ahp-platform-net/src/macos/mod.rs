// Favonius — high-performance file transfer over UDP
// Copyright (c) 2025-2026 Vantino SàRL
// SPDX-License-Identifier: Apache-2.0

//! macOS backend: single-datagram sends and receives.
//!
//! macOS has no UDP segmentation offload (no GSO/USO equivalent at the BSD
//! socket layer) and no public batched send or receive syscall.

mod recvmsg;
mod sendto;

pub use recvmsg::RecvmsgReceiver;
pub use sendto::SendtoBatchSender;
