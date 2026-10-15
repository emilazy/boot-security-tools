// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! Signing keys.

pub(crate) mod remote;
pub(crate) mod software;
pub(crate) mod tlog;
pub(crate) mod yubikey;

use std::rc::Rc;

use crate::{
    autopen_capnp::{local::file, signer, signing_key},
    local::{Serialize, SerializeFile, restorer},
    verification_key::VerificationKey,
};

/// A signing key.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum SigningKey {
    /// A software signing key.
    Software(software::SigningKey),
    /// A remote signing key.
    Remote(Rc<remote::SigningKey>),
    /// A YubiKey signing key.
    Yubikey(Rc<yubikey::SigningKey>),
    /// A transparency log signing key.
    Tlog(Rc<tlog::SigningKey>),
}

impl SigningKey {
    /// Returns a [`signer::Client`] to use the Cap’n Proto `Signer`
    /// interface with.
    pub(crate) fn signer(&self) -> signer::Client {
        match self {
            Self::Software(key) => key.signer(),
            Self::Remote(key) => capnp_rpc::new_client_from_rc(Rc::clone(key)),
            Self::Yubikey(key) => capnp_rpc::new_client_from_rc(Rc::clone(key)),
            Self::Tlog(key) => capnp_rpc::new_client_from_rc(Rc::clone(key)),
        }
    }

    /// Returns the corresponding verification key.
    pub(crate) fn verification_key(&self) -> VerificationKey {
        match self {
            Self::Software(key) => key.verification_key(),
            Self::Remote(key) => key.verification_key(),
            Self::Yubikey(key) => key.verification_key(),
            Self::Tlog(key) => key.verification_key(),
        }
    }
}

impl Serialize for SigningKey {
    type Owned = signing_key::Owned;

    fn read_capnp(
        restorer: &restorer::Client,
        reader: signing_key::Reader<'_>,
    ) -> capnp::Result<Self> {
        match reader.which()? {
            signing_key::Software(reader) => {
                Ok(software::SigningKey::read_capnp(restorer, reader?)?.into())
            }
            signing_key::Remote(reader) => {
                Ok(remote::SigningKey::read_capnp(restorer, reader?)?.into())
            }
            signing_key::Yubikey(reader) => {
                Ok(yubikey::SigningKey::read_capnp(restorer, reader?)?.into())
            }
            signing_key::Tlog(reader) => {
                Ok(tlog::SigningKey::read_capnp(restorer, reader?)?.into())
            }
        }
    }

    fn build_capnp(&self, builder: signing_key::Builder<'_>) -> capnp::Result<()> {
        match self {
            Self::Software(key) => key.build_capnp(builder.init_software()),
            Self::Remote(key) => key.build_capnp(builder.init_remote()),
            Self::Yubikey(key) => key.build_capnp(builder.init_yubikey()),
            Self::Tlog(key) => key.build_capnp(builder.init_tlog()),
        }
    }
}

impl SerializeFile for SigningKey {
    const NAME: &'static str = "signing key";

    fn get_from_file(reader: file::Reader<'_>) -> Option<capnp::Result<signing_key::Reader<'_>>> {
        match reader.which() {
            Ok(file::SigningKey(reader)) => Some(reader),
            _ => None,
        }
    }

    fn init_in_file(builder: file::Builder<'_>) -> signing_key::Builder<'_> {
        builder.init_signing_key()
    }
}

impl From<software::SigningKey> for SigningKey {
    fn from(key: software::SigningKey) -> Self {
        Self::Software(key)
    }
}

impl From<remote::SigningKey> for SigningKey {
    fn from(key: remote::SigningKey) -> Self {
        Self::Remote(Rc::new(key))
    }
}

impl From<yubikey::SigningKey> for SigningKey {
    fn from(key: yubikey::SigningKey) -> Self {
        Self::Yubikey(Rc::new(key))
    }
}

impl From<tlog::SigningKey> for SigningKey {
    fn from(key: tlog::SigningKey) -> Self {
        Self::Tlog(Rc::new(key))
    }
}
