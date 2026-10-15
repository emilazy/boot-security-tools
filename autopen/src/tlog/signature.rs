// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! An implementation of verification and out‐of‐band detached signing
//! for ML‐DSA‐44 checkpoint cosignatures, as defined in the
//! [“ML‐DSA‐44” section of C2SP tlog-cosignature@v1.1.0].
//!
//! [“ML‐DSA‐44” section of C2SP tlog-cosignature@v1.1.0]:
//! <https://c2sp.org/tlog-cosignature@v1.1.0#ml-dsa-44>

use std::{
    error::Error,
    fmt::{self, Debug, Display},
    iter,
    str::FromStr,
};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use libcrux_ml_dsa::ml_dsa_44;
use signed_note::NoteVerifier as _;

use crate::verification_key::{Verifier as _, mldsa44};

/// A signed-note verifier key for ML‐DSA‐44 cosignatures.
///
/// This is like [`tlog_cosignature::SubtreeV1NoteVerifier`] but backed
/// by our [`mldsa44::VerificationKey`] rather than `ml-dsa`.
#[derive(Debug, Clone)]
pub(crate) struct SubtreeV1NoteVerifier {
    /// The key name.
    name: signed_note::KeyName,
    /// The key ID.
    key_id: u32,
    /// The underlying verification key.
    verification_key: mldsa44::VerificationKey,
}

/// The signature type identifier byte for timestamped ML‐DSA‐44
/// checkpoint cosignatures, as defined in the [“Signature types”
/// section of C2SP signed-note@v1.1.0].
///
/// [“Signature types” section of C2SP signed-note@v1.1.0]:
/// <https://c2sp.org/signed-note@v1.1.0#signature-types>
#[expect(
    clippy::as_conversions,
    reason = "no other way to get an enum discriminant"
)]
const ML_DSA_44_SIGNATURE_TYPE_IDENTIFIER: u8 = signed_note::SignatureType::MlDsa44 as u8;

impl SubtreeV1NoteVerifier {
    /// Creates a new `SubtreeV1NoteVerifier` with the given key name
    /// and ML‐DSA‐44 verification key.
    pub(crate) fn new(
        name: signed_note::KeyName,
        verification_key: mldsa44::VerificationKey,
    ) -> Self {
        Self {
            key_id: signed_note::compute_key_id(
                &name,
                &[ML_DSA_44_SIGNATURE_TYPE_IDENTIFIER],
                verification_key.as_bytes(),
            ),
            name,
            verification_key,
        }
    }
}

impl signed_note::NoteVerifier for SubtreeV1NoteVerifier {
    fn name(&self) -> &signed_note::KeyName {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.key_id
    }

    #[tracing::instrument(level = tracing::Level::DEBUG, ret)]
    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(checkpoint) = tlog_checkpoint::CheckpointText::from_bytes(msg) else {
            return false;
        };
        if checkpoint.size() == 0 && checkpoint.hash() != &tlog_core::EMPTY_HASH {
            return false;
        }
        let Some(cosignature) = CheckpointCosignature::parse(sig) else {
            return false;
        };
        self.verification_key
            .verify(
                &checkpoint_cosigned_message(&self.name, cosignature.timestamp_secs, &checkpoint),
                cosignature.signature.as_ref(),
            )
            .is_ok()
    }

    fn extract_timestamp_millis(&self, sig: &[u8]) -> Result<Option<u64>, signed_note::NoteError> {
        CheckpointCosignature::parse(sig)
            .and_then(|cosignature| cosignature.timestamp_secs.checked_mul(1000))
            .ok_or(signed_note::NoteError::Timestamp)
            .map(Some)
    }
}

impl Display for SubtreeV1NoteVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            key_id,
            verification_key,
        } = self;
        let key_bytes: Vec<_> = iter::once(ML_DSA_44_SIGNATURE_TYPE_IDENTIFIER)
            .chain(*verification_key.as_bytes())
            .collect();
        write!(
            f,
            "{name}+{key_id:08x}+{}",
            BASE64_STANDARD.encode(key_bytes),
        )
    }
}

impl FromStr for SubtreeV1NoteVerifier {
    type Err = signed_note::NoteError;

    fn from_str(vkey: &str) -> Result<Self, Self::Err> {
        let (name, vkey) = vkey.split_once('+').ok_or(signed_note::NoteError::Format)?;
        let name = signed_note::KeyName::new(name.to_owned())?;
        let (key_id_hex, vkey) = vkey.split_once('+').ok_or(signed_note::NoteError::Format)?;
        if key_id_hex.len() != 8 {
            return Err(signed_note::NoteError::Format);
        }
        let mut key_id_buf = [0; _];
        base16ct::mixed::decode(key_id_hex, &mut key_id_buf)
            .map_err(|_err| signed_note::NoteError::Format)?;
        let key_id = u32::from_be_bytes(key_id_buf);
        let key_bytes = BASE64_STANDARD
            .decode(vkey)
            .map_err(|_err| signed_note::NoteError::Format)?;
        let (&key_type_byte, verification_key_bytes) = key_bytes
            .split_first()
            .ok_or(signed_note::NoteError::Format)?;
        let Ok(signed_note::SignatureType::MlDsa44) =
            signed_note::SignatureType::try_from(key_type_byte)
        else {
            return Err(signed_note::NoteError::Alg);
        };
        let verification_key = mldsa44::VerificationKey::from_bytes(
            verification_key_bytes
                .as_array()
                .ok_or(signed_note::NoteError::Format)?,
        );
        let result = Self::new(name, verification_key);
        if result.key_id() != key_id {
            return Err(signed_note::NoteError::Id);
        }
        Ok(result)
    }
}

/// Returns the raw bytes signed by an ML‐DSA‐44 cosigner for the
/// checkpoint, per the [“ML‐DSA‐44” section of C2SP
/// tlog-cosignature@v1.1.0].
///
/// [“ML‐DSA‐44” section of C2SP tlog-cosignature@v1.1.0]:
/// <https://c2sp.org/tlog-cosignature@v1.1.0#ml-dsa-44>
fn checkpoint_cosigned_message(
    cosigner_name: &signed_note::KeyName,
    timestamp_secs: u64,
    checkpoint: &tlog_checkpoint::CheckpointText,
) -> Vec<u8> {
    tlog_cosignature::subtree_v1::build_cosigned_message(
        cosigner_name,
        timestamp_secs,
        checkpoint.origin(),
        0,
        checkpoint.size(),
        checkpoint.hash(),
    )
}

/// A decoded ML‐DSA‐44 checkpoint cosignature.
struct CheckpointCosignature {
    /// The cosignature timestamp.
    timestamp_secs: u64,
    /// The raw ML‐DSA‐44 signature.
    signature: ml_dsa_44::MLDSA44Signature,
}

impl CheckpointCosignature {
    /// Decodes an ML‐DSA‐44 checkpoint cosignature.
    fn parse(cosignature_bytes: &[u8]) -> Option<Self> {
        let (&timestamp_bytes, cosignature_bytes) = cosignature_bytes.split_first_chunk()?;
        let timestamp_secs = u64::from_be_bytes(timestamp_bytes);
        let (&signature, []) = cosignature_bytes.split_first_chunk()? else {
            return None;
        };
        Some(Self {
            timestamp_secs,
            signature: ml_dsa_44::MLDSA44Signature::new(signature),
        })
    }

    /// Encodes the ML‐DSA‐44 checkpoint cosignature.
    fn to_bytes(&self) -> Vec<u8> {
        iter::chain(self.timestamp_secs.to_be_bytes(), *self.signature.as_ref()).collect()
    }
}

/// A [`tlog_checkpoint::CheckpointSigner`] that extracts ML‐DSA‐44
/// checkpoint messages for signing out of band.
pub(crate) struct MessageDetacher {
    /// The verifier key to sign for.
    verifier: SubtreeV1NoteVerifier,
}

impl MessageDetacher {
    /// Creates a new `MessageDetacher` with the given verifier key.
    pub(crate) const fn new(verifier: SubtreeV1NoteVerifier) -> Self {
        Self { verifier }
    }
}

impl tlog_checkpoint::CheckpointSigner for MessageDetacher {
    fn name(&self) -> &signed_note::KeyName {
        self.verifier.name()
    }

    fn key_id(&self) -> u32 {
        self.verifier.key_id()
    }

    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(self),
        ret(level = tracing::Level::TRACE),
        err(level = tracing::Level::TRACE),
    )]
    fn sign(
        &self,
        timestamp: tlog_checkpoint::UnixTimestampMillis,
        checkpoint: &tlog_checkpoint::CheckpointText,
    ) -> Result<signed_note::NoteSignature, signed_note::NoteError> {
        let message = checkpoint_cosigned_message(self.name(), timestamp / 1000, checkpoint);
        let err: Box<dyn Error + Send + Sync> = Box::new(DetachedMessage(message));
        Err(signed_note::NoteError::SignatureError(err.into()))
    }

    fn verifier(&self) -> Box<dyn signed_note::NoteVerifier> {
        Box::new(self.verifier.clone())
    }
}

/// A container for messages detached by [`MessageDetacher`].
///
/// This is returned from signing operations as the underlying source
/// of the [`signed_note::NoteError::SignatureError`].
#[derive(Debug)]
pub(crate) struct DetachedMessage(pub Vec<u8>);

impl Error for DetachedMessage {}

impl Display for DetachedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Unhandled detached message: \"{}\"",
            self.0.escape_ascii()
        )
    }
}

/// A [`tlog_checkpoint::CheckpointSigner`] that returns an ML‐DSA‐44
/// cosignature for a checkpoint that was generated out of band.
pub(crate) struct SignatureAttacher {
    /// The verifier key to sign for.
    verifier: SubtreeV1NoteVerifier,
    /// The out‐of‐band signature.
    signature: ml_dsa_44::MLDSA44Signature,
}

impl SignatureAttacher {
    /// Creates a new `SignatureAttacher` with the given verifier key
    /// and signature.
    pub(crate) const fn new(
        verifier: SubtreeV1NoteVerifier,
        signature: ml_dsa_44::MLDSA44Signature,
    ) -> Self {
        Self {
            verifier,
            signature,
        }
    }
}

impl tlog_checkpoint::CheckpointSigner for SignatureAttacher {
    fn name(&self) -> &signed_note::KeyName {
        self.verifier.name()
    }

    fn key_id(&self) -> u32 {
        self.verifier.key_id()
    }

    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(self),
        ret(level = tracing::Level::TRACE),
        err,
    )]
    fn sign(
        &self,
        timestamp: tlog_checkpoint::UnixTimestampMillis,
        checkpoint: &tlog_checkpoint::CheckpointText,
    ) -> Result<signed_note::NoteSignature, signed_note::NoteError> {
        let cosignature_bytes = CheckpointCosignature {
            timestamp_secs: timestamp / 1000,
            signature: self.signature.clone(),
        }
        .to_bytes();
        if self
            .verifier
            .verify(&checkpoint.to_bytes(), &cosignature_bytes)
        {
            Ok(signed_note::NoteSignature::new(
                self.name().clone(),
                self.key_id(),
                cosignature_bytes,
            ))
        } else {
            Err(signed_note::NoteError::InvalidSignature {
                name: self.name().clone(),
                id: self.key_id(),
            })
        }
    }

    fn verifier(&self) -> Box<dyn signed_note::NoteVerifier> {
        Box::new(self.verifier.clone())
    }
}
