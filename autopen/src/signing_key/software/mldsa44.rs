// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! `mldsa44` software signing keys.
//!
//! See [`crate::verification_key::mldsa44`] for more information.

use std::{
    fmt::{self, Debug},
    rc::Rc,
};

use libcrux_ml_dsa::ml_dsa_44;
use tracing::{debug, error, record_all};

use crate::{
    autopen_capnp::{signer, signing_key::software::mldsa44},
    local::{Serialize, restorer},
    verification_key::mldsa44::VerificationKey,
};

/// An ML‐DSA‐44 signing key.
pub(crate) struct SigningKey {
    /// The seed *𝜉*, as defined in [Section 6.1 of FIPS 204].
    ///
    /// [Section 6.1 of FIPS 204]:
    /// <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=32&nameddest=subsection.6.1&:~:text=6.1,(Internal),-The>
    seed: [u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE],
    /// The key pair generated from the seed.
    key_pair: ml_dsa_44::MLDSA44KeyPair,
}

impl SigningKey {
    /// Generates a new signing key.
    ///
    /// # Errors
    ///
    /// Forwards errors on from [`getrandom::fill()`].
    pub(crate) fn generate() -> Result<Self, getrandom::Error> {
        let mut seed = [0; _];
        getrandom::fill(&mut seed)?;
        Ok(Self::from_seed(seed))
    }

    /// Decodes a signing key from a seed *𝜉*, as defined in [Section
    /// 6.1 of FIPS 204].
    ///
    /// [Section 6.1 of FIPS 204]:
    /// <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=32&nameddest=subsection.6.1&:~:text=6.1,(Internal),-The>
    fn from_seed(seed: [u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE]) -> Self {
        Self {
            seed,
            key_pair: ml_dsa_44::generate_key_pair(seed),
        }
    }

    /// Encodes the signing key into the seed *𝜉*, as defined in
    /// [Section 6.1 of FIPS 204].
    ///
    /// [Section 6.1 of FIPS 204]:
    /// <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=32&nameddest=subsection.6.1&:~:text=6.1,(Internal),-The>
    const fn seed(&self) -> &[u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE] {
        &self.seed
    }

    /// Returns the corresponding verification key.
    pub(crate) fn verification_key(&self) -> VerificationKey {
        VerificationKey::from_libcrux(self.key_pair.verification_key.clone())
    }
}

impl signer::Server for SigningKey {
    #[tracing::instrument(
        level = tracing::Level::INFO,
        skip(params, results),
        fields(params.message),
        err,
    )]
    async fn sign(
        self: Rc<Self>,
        params: signer::SignParams,
        mut results: signer::SignResults,
    ) -> capnp::Result<()> {
        let message = params.get()?.get_message()?;
        record_all!(tracing::Span::current(), params.message = message);

        // We use the recommended hedged variant of ML‐DSA, not the
        // deterministic one, to protect against attacks. In the
        // context of a tlog signing key, this is not an issue; use
        // for reproducible builds is still possible as long as the key
        // is wrapped in a tlog signing key.
        //
        // TODO: Document this better.
        let mut entropy = [0; _];
        getrandom::fill(&mut entropy).map_err(|err| {
            error!(error = ?err);
            capnp::Error::failed("Failed to sign message".to_owned())
        })?;
        let signature = ml_dsa_44::sign(&self.key_pair.signing_key, message, &[], entropy)
            .map_err(|err| {
                error!(error = ?err);
                capnp::Error::failed("Failed to sign message".to_owned())
            })?;

        let mut results = results.get();
        results.reborrow().set_signature(signature.as_ref());
        debug!(results = ?results.into_reader());
        Ok(())
    }
}

impl Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SigningKey").finish_non_exhaustive()
    }
}

impl Serialize for SigningKey {
    type Owned = mldsa44::Owned;

    fn read_capnp(
        _restorer: &restorer::Client,
        reader: mldsa44::Reader<'_>,
    ) -> capnp::Result<Self> {
        Ok(Self::from_seed(*reader.get_seed()?.as_array().ok_or_else(
            || capnp::Error::failed("Invalid ML‐DSA seed".to_owned()),
        )?))
    }

    fn build_capnp(&self, mut builder: mldsa44::Builder<'_>) -> capnp::Result<()> {
        builder.set_seed(self.seed());
        Ok(())
    }
}
