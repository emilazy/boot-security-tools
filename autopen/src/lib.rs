// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! A cryptographic signing service with an object‐capability interface.

#![expect(
    clippy::future_not_send,
    reason = "`capnp-rpc` uses non‐`Send` futures pervasively"
)]

mod autopen_capnp;
mod cli;
mod local;
mod signing_key;
mod socket_activation;
mod tlog;
mod unix_socket_server;
mod verification_key;
mod x509;

#[doc(hidden)]
pub use cli::main;
