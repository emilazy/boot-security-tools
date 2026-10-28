// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! The `autopen signing-key software mldsa44` subcommand.

use camino::Utf8PathBuf;
use color_eyre::eyre::{self, WrapErr as _};

use crate::{
    cli::Subcommand,
    local::{self, Bootstrap, Secrecy},
    signing_key::{SigningKey, software::mldsa44},
};

/// Commands for software `mldsa44` signing keys.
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

/// Generate a new `mldsa44` software signing key.
#[derive(Debug, clap::Args)]
pub(crate) struct Generate {
    /// The file to write the generated signing key to.
    #[arg(long, value_name = "PATH")]
    output: Utf8PathBuf,
}

impl Subcommand for Generate {
    #[tracing::instrument(level = tracing::Level::DEBUG)]
    async fn run(self, local: Bootstrap) -> eyre::Result<()> {
        let signing_key = SigningKey::Software(
            mldsa44::SigningKey::generate()
                .wrap_err("Failed to generate signing key")?
                .into(),
        );
        local::save(&self.output, &signing_key, Secrecy::Secret).await?;
        Ok(())
    }
}
