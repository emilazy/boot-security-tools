// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! `mldsa44` verification keys.
//!
//! This is ML‐DSA as defined in [FIPS 204], with the ML‐DSA‐44
//! parameter set defined in [Section 4].
//!
//! [FIPS 204]: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
//!
//! [Section 4]:
//! <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=25&nameddest=section.4&:~:text=4.,Sets,-Table>

use std::fmt::{self, Debug};

use libcrux_ml_dsa::ml_dsa_44;

use crate::{
    autopen_capnp::verification_key::mldsa44,
    local::{Serialize, restorer},
    verification_key::{Verifier, VerifyError},
    x509,
};

/// An ML‐DSA‐44 verification key.
#[derive(Clone)]
pub(crate) struct VerificationKey(Box<ml_dsa_44::MLDSA44VerificationKey>);

impl VerificationKey {
    /// Creates a verification key from an [`ml_dsa_44::MLDSA44VerificationKey`].
    pub(crate) fn from_libcrux(inner: ml_dsa_44::MLDSA44VerificationKey) -> Self {
        Self(Box::new(inner))
    }

    /// Decodes a verification key from a public key *pk*, as defined
    /// in [Section 6.1 of FIPS 204].
    ///
    /// [Section 6.1 of FIPS 204]:
    /// <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=32&nameddest=subsection.6.1&:~:text=6.1,(Internal),-The>
    pub(crate) fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Self {
        Self::from_libcrux(ml_dsa_44::MLDSA44VerificationKey::new(*bytes))
    }

    /// Encodes the verification key into the public key *pk*, as
    /// defined in [Section 6.1 of FIPS 204].
    ///
    /// [Section 6.1 of FIPS 204]:
    /// <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=32&nameddest=subsection.6.1&:~:text=6.1,(Internal),-The>
    pub(crate) fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        (*self.0).as_ref()
    }
}

/// The size of a public key *pk* in bytes, per [Section 4 of
/// FIPS 204].
///
/// [Section 4 of FIPS 204]:
/// <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=25&nameddest=section.4&:~:text=4.,Sets,-Table>
pub(crate) const PUBLIC_KEY_LEN: usize = 1312;

impl Verifier for VerificationKey {
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(message),
        fields(msg = message),
        ret,
        err(level = tracing::Level::DEBUG),
    )]
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
        signature
            .as_array()
            .and_then(|&signature| {
                ml_dsa_44::verify(
                    &self.0,
                    message,
                    &[],
                    &ml_dsa_44::MLDSA44Signature::new(signature),
                )
                .ok()
            })
            .ok_or(VerifyError)
    }
}

impl x509::SubjectPublicKey for VerificationKey {
    fn algorithm(&self) -> &'static rcgen::KeyPairAlgorithm {
        &rcgen::ML_DSA_44
    }

    fn to_subject_public_key(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl Debug for VerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // TODO: This is awfully noisy for this key size.
        f.debug_tuple("VerificationKey::from_bytes")
            .field(self.as_bytes())
            .finish()
    }
}

impl Serialize for VerificationKey {
    type Owned = mldsa44::Owned;

    fn read_capnp(
        _restorer: &restorer::Client,
        reader: mldsa44::Reader<'_>,
    ) -> capnp::Result<Self> {
        Ok(Self::from_bytes(
            reader
                .get_bytes()?
                .as_array()
                .ok_or_else(|| capnp::Error::failed("Invalid verification key".to_owned()))?,
        ))
    }

    fn build_capnp(&self, mut builder: mldsa44::Builder<'_>) -> capnp::Result<()> {
        builder.set_bytes(self.as_bytes());
        Ok(())
    }
}
