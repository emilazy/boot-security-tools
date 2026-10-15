// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! The `autopen signing-key tlog` subcommand.

use camino::Utf8PathBuf;
use color_eyre::eyre::{self, WrapErr as _, eyre};
use tokio::fs;

use crate::{
    cli::Subcommand,
    local::{self, Bootstrap, Secrecy},
    signing_key::{SigningKey, tlog},
};

/// Commands for transparency log signing keys.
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
    Create(Create),
    InitializeLog(InitializeLog),
    GetLogVkey(GetLogVkey),
}

impl Subcommand for Command {
    async fn run(self, local: Bootstrap) -> eyre::Result<()> {
        match self {
            Self::Create(cmd) => cmd.run(local).await,
            Self::InitializeLog(cmd) => cmd.run(local).await,
            Self::GetLogVkey(cmd) => cmd.run(local).await,
        }
    }
}

/// Create a transparency log signing key.
#[derive(Debug, clap::Args)]
#[command(group(
    clap::ArgGroup::new("keys")
        .required(true)
        .multiple(true)
        .args([
            "log_verification_key",
            "verification_key",
            "log_signing_key",
            "signing_key",
        ])
))]
pub(crate) struct Create {
    /// The log’s origin.
    #[arg(long)]
    origin: String,
    /// The log’s URL prefix.
    #[arg(long)]
    url: reqwest::Url,
    /// The log checkpoint verification key.
    #[arg(
        long,
        value_name = "PATH",
        requires = "verification_key",
        conflicts_with_all = ["log_signing_key", "signing_key"],
    )]
    log_verification_key: Option<Utf8PathBuf>,
    /// The underlying verification key.
    #[arg(
        long,
        value_name = "PATH",
        requires = "log_verification_key",
        conflicts_with_all = ["log_signing_key", "signing_key"],
    )]
    verification_key: Option<Utf8PathBuf>,
    /// The log checkpoint signing key.
    #[arg(long, value_name = "PATH", requires = "signing_key")]
    log_signing_key: Option<Utf8PathBuf>,
    /// The underlying signing key.
    #[arg(long, value_name = "PATH", requires = "log_signing_key")]
    signing_key: Option<Utf8PathBuf>,
    /// The file to write the generated signing key to.
    #[arg(long, value_name = "PATH")]
    output: Utf8PathBuf,
}

impl Subcommand for Create {
    #[tracing::instrument(level = tracing::Level::DEBUG)]
    async fn run(self, local: Bootstrap) -> eyre::Result<()> {
        let keys = if let Some(log_verification_key) = self.log_verification_key
            && let Some(verification_key) = self.verification_key
        {
            tlog::Keys::VerificationKeys {
                log_verification_key: local.load(&log_verification_key).await?,
                verification_key: local.load(&verification_key).await?,
            }
        } else if let Some(log_signing_key) = self.log_signing_key
            && let Some(signing_key) = self.signing_key
        {
            tlog::Keys::SigningKeys {
                log_signing_key: local.load(&log_signing_key).await?,
                signing_key: local.load(&signing_key).await?,
            }
        } else {
            unreachable!("clap should validate key options");
        };
        let signing_key: SigningKey = tlog::SigningKey::new(self.origin, self.url, keys)
            .wrap_err("Failed to create signing key")?
            .into();
        local::save(&self.output, &signing_key, Secrecy::Secret).await?;
        Ok(())
    }
}

/// Initialize a log with a signed checkpoint for the empty tree.
#[derive(Debug, clap::Args)]
pub(crate) struct InitializeLog {
    /// The signing key.
    #[arg(long, value_name = "PATH")]
    signing_key: Utf8PathBuf,
}

impl Subcommand for InitializeLog {
    #[tracing::instrument(level = tracing::Level::DEBUG)]
    async fn run(self, local: Bootstrap) -> eyre::Result<()> {
        let SigningKey::Tlog(signing_key) = local.load(&self.signing_key).await? else {
            return Err(eyre!("Signing key is not a transparency log key"));
        };
        signing_key
            .initialize_log()
            .await
            .wrap_err("Failed to initialize log")?;
        Ok(())
    }
}

/// Write the signed-note [verifier key] corresponding to a signing
/// key’s log checkpoint verification key.
///
/// [verifier key]: <https://c2sp.org/signed-note@v1.1.0#verifier-keys>
#[derive(Debug, clap::Args)]
pub(crate) struct GetLogVkey {
    /// The signing key.
    #[arg(long, value_name = "PATH")]
    signing_key: Utf8PathBuf,
    /// The file to write the verifier key to.
    #[arg(long, value_name = "PATH")]
    output: Utf8PathBuf,
}

impl Subcommand for GetLogVkey {
    #[tracing::instrument(level = tracing::Level::DEBUG)]
    async fn run(self, local: Bootstrap) -> eyre::Result<()> {
        let SigningKey::Tlog(signing_key) = local.load(&self.signing_key).await? else {
            return Err(eyre!("Signing key is not a transparency log key"));
        };
        fs::write(&self.output, signing_key.log_verifier().to_string())
            .await
            .wrap_err("Failed to write verifier key")?;
        Ok(())
    }
}
