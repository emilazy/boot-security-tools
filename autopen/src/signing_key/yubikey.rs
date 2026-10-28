// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! YubiKey signing keys.

use std::{
    fmt::{self, Debug},
    panic,
    rc::Rc,
    sync::Mutex,
};

use ::yubikey::{MgmKey, PinPolicy, Serial, TouchPolicy, YubiKey, piv};
use color_eyre::eyre::{self, OptionExt as _, WrapErr as _};
use graviola::hashing::sha2::Sha256Context;
use tokio::task;
use tracing::{debug, error, record_all};

use crate::{
    autopen_capnp::{signer, signing_key::yubikey},
    local::{Serialize, restorer},
    verification_key::{VerificationKey, Verifier as _, VerifyError, rsa3072_pkcs1_sha256},
};

/// A signing key accessed through a YubiKey‐compatible
/// PIV application.
pub(crate) struct SigningKey {
    /// The serial number of the YubiKey.
    serial: Serial,
    /// The PIN used to authenticate to the PIV application.
    pin: Pin,
    /// The slot the signing key is stored in.
    slot: piv::SlotId,
    /// The verification key corresponding to the slot’s signing key.
    verification_key: VerificationKey,
}

impl SigningKey {
    /// Creates a YubiKey signing key reference.
    ///
    /// The matching signing key must already exist in the specified
    /// slot for signing to succeed.
    pub(crate) const fn new(
        serial: Serial,
        pin: Pin,
        slot: piv::SlotId,
        verification_key: VerificationKey,
    ) -> Self {
        Self {
            serial,
            pin,
            slot,
            verification_key,
        }
    }

    /// Generates a new [`rsa3072_pkcs1_sha256`] signing key on
    /// a YubiKey.
    ///
    /// # Errors
    ///
    /// Returns an error on failures to connect, authenticate, generate
    /// a key, or parse the returned verification key.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(pin, management_key),
    )]
    pub(crate) async fn generate_rsa3072_pkcs1_sha256(
        serial: Serial,
        pin: Pin,
        slot: piv::SlotId,
        management_key: MgmKey,
    ) -> eyre::Result<Self> {
        Self::generate_inner(
            serial,
            pin,
            slot,
            management_key,
            piv::AlgorithmId::Rsa3072,
            |bytes| Ok(rsa3072_pkcs1_sha256::VerificationKey::from_pkcs1_der(bytes)?.into()),
        )
        .await
    }

    /// Generates a new signing key on a YubiKey.
    ///
    /// # Errors
    ///
    /// Returns an error on failures to connect, authenticate, generate
    /// a key, or parse the returned verification key.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(pin, management_key, parse),
    )]
    async fn generate_inner(
        serial: Serial,
        pin: Pin,
        slot: piv::SlotId,
        management_key: MgmKey,
        algorithm: piv::AlgorithmId,
        parse: impl FnOnce(&[u8]) -> eyre::Result<VerificationKey>,
    ) -> eyre::Result<Self> {
        let pin_bytes = *pin.as_ref();
        let spki = Self::with_yubikey(serial, move |mut yubikey| {
            yubikey
                .verify_pin(&pin_bytes)
                .wrap_err("Failed to authenticate with PIN")?;
            yubikey
                .authenticate(&management_key)
                .wrap_err("Failed to authenticate with management key")?;
            Ok(piv::generate(
                &mut yubikey,
                slot,
                algorithm,
                PinPolicy::Always,
                // TODO: Consider supporting different touch policies
                // for interactive use.
                TouchPolicy::Never,
            )?)
        })
        .await?;
        let verification_key = spki
            .subject_public_key
            .as_bytes()
            .ok_or_eyre("Failed to convert `BIT STRING` to bytes")
            .and_then(parse)
            .wrap_err("Failed to parse returned verification key")?;
        Ok(Self::new(serial, pin, slot, verification_key))
    }

    /// Opens a [`YubiKey`] handle and passes it to a
    /// blocking callback.
    ///
    /// # Errors
    ///
    /// Returns an error on failure to connect and forwards on other
    /// errors from the provided callback.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(f),
    )]
    async fn with_yubikey<R: Send + 'static>(
        serial: Serial,
        f: impl FnOnce(YubiKey) -> eyre::Result<R> + Send + 'static,
    ) -> eyre::Result<R> {
        // The `yubikey` crate does not handle concurrent operations
        // very well, so we globally serialize all access.
        static MUTEX: Mutex<()> = Mutex::new(());
        task::spawn_blocking(move || {
            let _lock = MUTEX.lock().unwrap_or_else(|err| {
                // Pretty sure clearing poison here is actually
                // correct for once…
                MUTEX.clear_poison();
                err.into_inner()
            });
            f(YubiKey::open_by_serial(serial).wrap_err("Failed to connect to YubiKey")?)
        })
        .await
        .unwrap_or_else(|err| panic::resume_unwind(err.into_panic()))
    }

    /// Returns the corresponding verification key.
    pub(crate) fn verification_key(&self) -> VerificationKey {
        self.verification_key.clone()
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

        let pin_bytes = *self.pin.as_ref();
        let slot = self.slot;
        let (algorithm, payload) = match self.verification_key {
            VerificationKey::Rsa3072Pkcs1Sha256(_) => (
                piv::AlgorithmId::Rsa3072,
                rsa3072_pkcs1_sha256_encode(message),
            ),
            VerificationKey::Mldsa44(_) => {
                return Err(capnp::Error::failed(
                    "No YubiKey support for `mldsa44` keys".to_owned(),
                ));
            }
        };
        let signature = Self::with_yubikey(self.serial, move |mut yubikey| {
            yubikey
                .verify_pin(&pin_bytes)
                .wrap_err("Failed to authenticate with PIN")?;
            Ok(piv::sign_data(&mut yubikey, &payload, algorithm, slot)?)
        })
        .await
        .map_err(|err| {
            error!(error = %err);
            capnp::Error::failed("Failed to sign with YubiKey".to_owned())
        })?;

        // Verify the returned signature to catch misconfigured keys.
        self.verification_key
            .verify(message, &signature)
            .map_err(|VerifyError| {
                capnp::Error::failed("YubiKey returned invalid signature".to_owned())
            })?;
        let mut results = results.get();
        results.set_signature(&signature);
        debug!(results = ?results.into_reader());
        Ok(())
    }
}

/// Encode a message with `EMSA-PKCS1-v1_5-ENCODE` as defined in
/// [Section 9.2 of RFC 8017], with parameters for
/// [`rsa3072_pkcs1_sha256`].
///
/// [Section 9.2 of RFC 8017]:
/// <https://www.rfc-editor.org/info/rfc8017/#section-9.2>
fn rsa3072_pkcs1_sha256_encode(message: &[u8]) -> Vec<u8> {
    /// The ASN.1 DER encoding of the `DigestInfo` prefix for SHA‐256,
    /// as specified in the RFC.
    const DIGEST_INFO_PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    const PADDING: [u8; rsa3072_pkcs1_sha256::MODULUS_LEN_BYTES
        - DIGEST_INFO_PREFIX.len()
        - Sha256Context::OUTPUT_SZ
        - 3] = [0xFF; _];

    let mut ctx = Sha256Context::new();
    ctx.update(message);

    [0x00, 0x01]
        .into_iter()
        .chain(PADDING)
        .chain([0x00])
        .chain(DIGEST_INFO_PREFIX)
        .chain(ctx.finish())
        .collect()
}

impl Serialize for SigningKey {
    type Owned = yubikey::Owned;

    fn read_capnp(restorer: &restorer::Client, reader: yubikey::Reader<'_>) -> capnp::Result<Self> {
        Ok(Self::new(
            reader.get_serial().into(),
            Pin(*reader
                .get_pin()?
                .as_array()
                .ok_or_else(|| capnp::Error::failed("PIN must be 8 bytes long".to_owned()))?),
            reader.get_slot().try_into().map_err(|err| {
                capnp::Error::failed(format!(
                    "Failed to decode slot ID {}: {err}",
                    reader.get_slot()
                ))
            })?,
            VerificationKey::read_capnp(restorer, reader.get_verification_key()?)?,
        ))
    }

    fn build_capnp(&self, mut builder: yubikey::Builder<'_>) -> capnp::Result<()> {
        builder.reborrow().set_serial(self.serial.into());
        builder.reborrow().set_pin(self.pin.as_ref());
        builder.reborrow().set_slot(self.slot.into());
        self.verification_key
            .build_capnp(builder.init_verification_key())?;
        Ok(())
    }
}

impl Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("serial", &self.serial)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

/// A YubiKey PIN.
#[derive(Clone)]
pub(crate) struct Pin(pub [u8; 8]);

impl AsRef<[u8; 8]> for Pin {
    fn as_ref(&self) -> &[u8; 8] {
        &self.0
    }
}

impl Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Pin").finish_non_exhaustive()
    }
}
