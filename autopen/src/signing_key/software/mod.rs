// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! Software signing keys.

pub(crate) mod mldsa44;
pub(crate) mod rsa3072_pkcs1_sha256;

use std::rc::Rc;

use crate::{
    autopen_capnp::{signer, signing_key::software},
    local::{Serialize, restorer},
    verification_key::VerificationKey,
};

/// A software signing key.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum SigningKey {
    /// A software `rsa3072-pkcs1-sha256` signing key.
    Rsa3072Pkcs1Sha256(Rc<rsa3072_pkcs1_sha256::SigningKey>),
    /// A software `mldsa44` signing key.
    Mldsa44(Rc<mldsa44::SigningKey>),
}

impl SigningKey {
    /// Returns a [`signer::Client`] to use the Cap’n Proto `Signer`
    /// interface with.
    pub(crate) fn signer(&self) -> signer::Client {
        match self {
            Self::Rsa3072Pkcs1Sha256(key) => capnp_rpc::new_client_from_rc(Rc::clone(key)),
            Self::Mldsa44(key) => capnp_rpc::new_client_from_rc(Rc::clone(key)),
        }
    }

    /// Returns the corresponding verification key.
    pub(crate) fn verification_key(&self) -> VerificationKey {
        match self {
            Self::Rsa3072Pkcs1Sha256(key) => key.verification_key().into(),
            Self::Mldsa44(key) => key.verification_key().into(),
        }
    }
}

impl Serialize for SigningKey {
    type Owned = software::Owned;

    fn read_capnp(
        restorer: &restorer::Client,
        reader: software::Reader<'_>,
    ) -> capnp::Result<Self> {
        match reader.which()? {
            software::Rsa3072Pkcs1Sha256(reader) => {
                Ok(rsa3072_pkcs1_sha256::SigningKey::read_capnp(restorer, reader?)?.into())
            }
            software::Mldsa44(reader) => {
                Ok(mldsa44::SigningKey::read_capnp(restorer, reader?)?.into())
            }
        }
    }

    fn build_capnp(&self, builder: software::Builder<'_>) -> capnp::Result<()> {
        match self {
            Self::Rsa3072Pkcs1Sha256(key) => key.build_capnp(builder.init_rsa3072_pkcs1_sha256()),
            Self::Mldsa44(key) => key.build_capnp(builder.init_mldsa44()),
        }
    }
}

impl From<rsa3072_pkcs1_sha256::SigningKey> for SigningKey {
    fn from(key: rsa3072_pkcs1_sha256::SigningKey) -> Self {
        Self::Rsa3072Pkcs1Sha256(Rc::new(key))
    }
}

impl From<mldsa44::SigningKey> for SigningKey {
    fn from(key: mldsa44::SigningKey) -> Self {
        Self::Mldsa44(Rc::new(key))
    }
}
