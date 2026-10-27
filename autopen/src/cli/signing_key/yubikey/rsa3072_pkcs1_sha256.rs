// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! The `autopen signing-key yubikey rsa3072-pkcs1-sha256` subcommand.

use std::fmt::{self, Debug};

use ::yubikey::{MgmAlgorithmId, MgmKey, Serial, piv};
use camino::Utf8PathBuf;
use clap::builder::TypedValueParser;
use color_eyre::eyre::{self, OptionExt as _, WrapErr as _, eyre};

use crate::{
    cli::Subcommand,
    local::{self, Bootstrap, Secrecy},
    signing_key::{SigningKey, yubikey},
};

/// Commands for YubiKey `rsa3072-pkcs1-sha256` signing keys.
#[cfg_attr(
    // Work around <https://github.com/rust-lang/rust-clippy/issues/16934>.
    not(test),
    expect(
        clippy::missing_docs_in_private_items,
        reason = "subcommands are documented by their respective types"
    )
)]
#[derive(Debug, clap::Subcommand)]
pub(crate) enum Command {
    Generate(Generate),
}

impl Subcommand for Command {
    async fn run(self, local: Bootstrap) -> eyre::Result<()> {
        match self {
            Self::Generate(cmd) => cmd.run(local).await,
        }
    }
}

/// Generate a new `rsa3072-pkcs1-sha256` signing key on a YubiKey.
#[derive(clap::Args)]
pub(crate) struct Generate {
    /// The serial number of the YubiKey.
    #[arg(long)]
    serial: Serial,
    /// The PIN used to authenticate to the PIV application.
    // TODO: Consider obtaining this from systemd credentials or a TTY
    // password prompt where possible.
    #[arg(long, value_parser = pin_parser())]
    pin: yubikey::Pin,
    /// The slot to store the signing key in.
    #[arg(long)]
    slot: piv::SlotId,
    /// The hex AES‐192 management key for the PIV application.
    // TODO: As with the PIN.
    #[arg(long, value_parser = management_key_parser())]
    management_key: MgmKey,
    /// The file to write the generated signing key to.
    #[arg(long, value_name = "PATH")]
    output: Utf8PathBuf,
}

/// Returns a parser for 8‐byte PIV PINs.
fn pin_parser() -> impl TypedValueParser<Value = yubikey::Pin> {
    |arg: &str| {
        arg.as_bytes()
            .as_array()
            .ok_or_eyre("PIN must be 8 bytes long")
            .copied()
            .map(yubikey::Pin)
    }
}

/// Returns a parser for hex AES‐192 PIV management keys.
fn management_key_parser() -> impl TypedValueParser<Value = MgmKey> {
    const AES_192_KEY_LEN_BYTES: usize = 192 / 8;
    |arg: &str| match base16ct::mixed::decode(arg, &mut [0; AES_192_KEY_LEN_BYTES]) {
        Ok(bytes) if bytes.len() == AES_192_KEY_LEN_BYTES => Ok(
            #[expect(clippy::missing_panics_doc, reason = "invariant")]
            MgmKey::from_bytes(bytes, Some(MgmAlgorithmId::Aes192))
                .expect("AES‐192 key should be `AES_192_KEY_LEN_BYTES` bytes long"),
        ),
        _ => Err(eyre!("Management key must be an AES‐192 key as hex")),
    }
}

impl Subcommand for Generate {
    #[tracing::instrument(level = tracing::Level::DEBUG)]
    async fn run(self, local: Bootstrap) -> eyre::Result<()> {
        let signing_key: SigningKey = yubikey::SigningKey::generate_rsa3072_pkcs1_sha256(
            self.serial,
            self.pin,
            self.slot,
            self.management_key,
        )
        .await
        .wrap_err("Failed to generate signing key")?
        .into();
        local::save(&self.output, &signing_key, Secrecy::Secret).await?;
        Ok(())
    }
}

impl Debug for Generate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generate")
            .field("serial", &self.serial)
            .field("slot", &self.slot)
            .field("output", &self.output)
            .finish_non_exhaustive()
    }
}
