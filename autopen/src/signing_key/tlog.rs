// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! Transparency log signing keys.

use std::rc::Rc;

use capnp::{message, serialize};
use color_eyre::eyre::{self, eyre};
use graviola::hashing::{Hash as _, Sha256};
use signed_note::NoteVerifier as _;
use tokio::sync::OnceCell;
use tracing::record_all;

use crate::{
    autopen_capnp::{signer, signing_key::tlog},
    local::{Serialize, restorer},
    signing_key,
    tlog::{SubtreeV1NoteVerifier, TlogClient, TransactionError},
    verification_key::{VerificationKey, Verifier as _, VerifyError},
};

/// A signing key backed by a transparency log.
#[derive(Debug)]
pub(crate) struct SigningKey {
    /// The client for log operations.
    client: TlogClient,
    /// The log and underlying keys.
    keys: Keys,
}

/// Matched log and signature keys.
#[derive(Debug)]
pub(crate) enum Keys {
    /// Verification keys for read‐only signing.
    VerificationKeys {
        /// The log checkpoint verification key.
        log_verification_key: VerificationKey,
        /// The underlying verification key.
        verification_key: VerificationKey,
    },
    /// Signing keys for read–write signing.
    SigningKeys {
        /// The log checkpoint signing key.
        log_signing_key: signing_key::SigningKey,
        /// The underlying signing key.
        signing_key: signing_key::SigningKey,
    },
}

impl SigningKey {
    /// Creates a transparency log signing key.
    ///
    /// The transparency log must already be initialized for signing
    /// to succeed.
    ///
    /// # Errors
    ///
    /// Forwards errors on from [`TlogClient::new()`].
    pub(crate) fn new(origin: String, url: reqwest::Url, keys: Keys) -> eyre::Result<Self> {
        Ok(Self {
            client: TlogClient::new(
                origin,
                url,
                match keys {
                    Keys::VerificationKeys {
                        ref log_verification_key,
                        ..
                    } => log_verification_key.clone(),
                    Keys::SigningKeys {
                        ref log_signing_key,
                        ..
                    } => log_signing_key.verification_key(),
                },
            )?,
            keys,
        })
    }

    /// Returns the corresponding verification key.
    pub(crate) fn verification_key(&self) -> VerificationKey {
        match self.keys {
            Keys::VerificationKeys {
                ref verification_key,
                ..
            } => verification_key.clone(),
            Keys::SigningKeys {
                ref signing_key, ..
            } => signing_key.verification_key(),
        }
    }

    /// Returns the log checkpoint verifier key.
    pub(crate) const fn log_verifier(&self) -> &SubtreeV1NoteVerifier {
        self.client.verifier()
    }

    /// Initializes an empty log.
    ///
    /// # Errors
    ///
    /// Returns an error if the key does not have a log signing key, or
    /// if the log initialization fails.
    #[tracing::instrument(level = tracing::Level::INFO)]
    pub(crate) async fn initialize_log(&self) -> eyre::Result<()> {
        let Keys::SigningKeys {
            ref log_signing_key,
            ..
        } = self.keys
        else {
            return Err(eyre!("Cannot initialize log using read‐only signing key"));
        };
        loop {
            match self.client.initialize(&log_signing_key.signer()).await {
                Ok(()) => break Ok(()),
                Err(TransactionError::CheckpointMoved) => {}
                Err(TransactionError::Other(err)) => break Err(err),
            }
        }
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
        let params = params.get()?;
        let message = params.get_message()?;
        record_all!(tracing::Span::current(), params.message = message);

        let mut builder: message::TypedBuilder<tlog::entry::Owned> =
            message::TypedBuilder::new_default();
        let mut ascribed_message = builder.init_root().init_ascribed_message();
        self.verification_key()
            .build_capnp(ascribed_message.reborrow().init_verification_key())?;
        ascribed_message.set_message(message);
        let identifier = ascribed_message_identifier(ascribed_message.reborrow_as_reader())?;

        let new_entry_bytes = OnceCell::new();

        let mut try_sign = async || -> Result<Vec<u8>, TransactionError> {
            let checkpoint = self.client.fetch_checkpoint().await?;

            if let Some(log_entry_bytes) = self
                .client
                .get_by_identifier(&checkpoint, &identifier)
                .await?
            {
                let reader =
                    serialize::read_message(&log_entry_bytes[..], message::ReaderOptions::new())?;
                let log_entry: tlog::entry::Reader<'_> = reader.get_root()?;
                let log_ascribed_message = log_entry.get_ascribed_message()?;
                if ascribed_message_identifier(log_ascribed_message)? != identifier {
                    return Err(
                        eyre!("Transparency log entry does not match ascribed message").into(),
                    );
                }
                let signature = log_entry.get_signature()?;
                self.verification_key()
                    .verify(message, signature)
                    .map_err(|VerifyError| eyre!("Transparency log returned invalid signature"))?;
                return Ok(signature.to_owned());
            }

            let Keys::SigningKeys {
                ref log_signing_key,
                ref signing_key,
            } = self.keys
            else {
                return Err(eyre!("Signature was not found in transparency log").into());
            };

            let entry_bytes = new_entry_bytes
                .get_or_try_init(async || -> capnp::Result<_> {
                    let mut request = signing_key.signer().sign_request();
                    request.get().set_message(message);
                    let response = request.send().promise.await?;
                    let signature = response.get()?.get_signature()?;
                    builder.get_root()?.set_signature(signature);
                    Ok(serialize::write_message_to_words(builder.borrow_inner()))
                })
                .await?;

            self.client
                .append(
                    &checkpoint,
                    &log_signing_key.signer(),
                    &[(&identifier, entry_bytes)],
                )
                .await?;

            Ok(builder.get_root()?.get_signature()?.to_owned())
        };

        let mut results = results.get();
        loop {
            match try_sign().await {
                Ok(signature) => {
                    results.set_signature(&signature);
                    break;
                }
                Err(TransactionError::CheckpointMoved) => {}
                Err(TransactionError::Other(err)) => {
                    return Err(capnp::Error::failed(err.to_string()));
                }
            }
        }
        Ok(())
    }
}

/// Hashes the canonical form of an ascribed message with SHA‐256 and
/// returns the hex‐encoded digest.
///
/// # Errors
///
/// Returns an error if canonicalization fails.
fn ascribed_message_identifier(
    ascribed_message: tlog::entry::ascribed_message::Reader<'_>,
) -> capnp::Result<String> {
    let mut builder = message::Builder::new_default();
    builder.set_root(ascribed_message)?;
    Ok(base16ct::lower::encode_string(
        Sha256::hash(capnp::Word::words_to_bytes(
            &builder.into_reader().canonicalize()?,
        ))
        .as_ref(),
    ))
}

impl Serialize for SigningKey {
    type Owned = tlog::Owned;

    fn read_capnp(restorer: &restorer::Client, reader: tlog::Reader<'_>) -> capnp::Result<Self> {
        let keys = match reader.which()? {
            tlog::Which::VerificationKeys(reader) => Keys::VerificationKeys {
                verification_key: VerificationKey::read_capnp(
                    restorer,
                    reader.get_verification_key()?,
                )?,
                log_verification_key: VerificationKey::read_capnp(
                    restorer,
                    reader.get_log_verification_key()?,
                )?,
            },
            tlog::Which::SigningKeys(reader) => Keys::SigningKeys {
                signing_key: signing_key::SigningKey::read_capnp(
                    restorer,
                    reader.get_signing_key()?,
                )?,
                log_signing_key: signing_key::SigningKey::read_capnp(
                    restorer,
                    reader.get_log_signing_key()?,
                )?,
            },
        };
        Self::new(
            reader.get_origin()?.to_string()?,
            reqwest::Url::parse(reader.get_url()?.to_str()?)
                .map_err(|err| capnp::Error::failed(format!("Invalid URL: {err}")))?,
            keys,
        )
        .map_err(|err| capnp::Error::failed(err.to_string()))
    }

    fn build_capnp(&self, mut builder: tlog::Builder<'_>) -> capnp::Result<()> {
        builder.set_origin(self.log_verifier().name().as_str());
        builder.set_url(self.client.url());
        match self.keys {
            Keys::VerificationKeys {
                ref log_verification_key,
                ref verification_key,
            } => {
                let mut builder = builder.init_verification_keys();
                log_verification_key.build_capnp(builder.reborrow().init_log_verification_key())?;
                verification_key.build_capnp(builder.reborrow().init_verification_key())?;
            }
            Keys::SigningKeys {
                ref log_signing_key,
                ref signing_key,
                ..
            } => {
                let mut builder = builder.init_signing_keys();
                log_signing_key.build_capnp(builder.reborrow().init_log_signing_key())?;
                signing_key.build_capnp(builder.init_signing_key())?;
            }
        }
        Ok(())
    }
}
