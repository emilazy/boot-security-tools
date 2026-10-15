// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! A read–write tiled transparency log client implementation.

// TODO: Better error reporting, retries, back‐off, and so on.

// TODO: Return inclusion proofs to log in the CLI.

// TODO: Support witnesses.

// TODO: Consider compressing data tiles before upload.

use std::{
    cmp::Ordering,
    error::Error as _,
    fmt::Display,
    ops::Deref,
    panic,
    range::RangeFrom,
    time::{SystemTime, UNIX_EPOCH},
};

use camino::Utf8PathBuf;
use capnp::{message, serialize};
use color_eyre::eyre::{self, OptionExt as _, WrapErr as _, eyre};
use futures_util::{
    StreamExt as _, TryStreamExt as _,
    future::try_join_all,
    stream::{self, FuturesUnordered},
};
use libcrux_ml_dsa::ml_dsa_44;
use object_store::ObjectStoreExt as _;
use signed_note::NoteVerifier as _;
use tokio::task;
use tracing::{error, info, trace};

use crate::{
    autopen_capnp::{signer, signing_key::tlog},
    tlog::{
        signature::{DetachedMessage, MessageDetacher, SignatureAttacher, SubtreeV1NoteVerifier},
        tree::{PendingBatch, TreeReader},
    },
    verification_key::VerificationKey,
};

/// A transparency log client.
#[derive(Debug)]
pub(crate) struct TlogClient {
    /// The URL prefix of the log.
    url: reqwest::Url,
    /// The backing object storage.
    store: Box<dyn object_store::ObjectStore>,
    /// The path to the URL prefix in the backing storage.
    base_path: object_store::path::Path,
    /// The log checkpoint verifier key.
    verifier: SubtreeV1NoteVerifier,
}

/// An error from a log transaction.
#[derive(Debug)]
pub(crate) enum TransactionError {
    /// The checkpoint has moved from its previous state.
    ///
    /// The transaction must be restarted from the new checkpoint.
    CheckpointMoved,
    /// A generic error.
    Other(eyre::Report),
}

impl Display for TransactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CheckpointMoved => write!(f, "Checkpoint moved"),
            Self::Other(err) => err.fmt(f),
        }
    }
}

impl<T> From<T> for TransactionError
where
    eyre::Report: From<T>,
{
    fn from(value: T) -> Self {
        Self::Other(value.into())
    }
}

impl TlogClient {
    /// Creates a new transparency log client.
    ///
    /// # Errors
    ///
    /// Returns an error if the log origin is invalid, the URL prefix
    /// cannot be parsed, or the verification key is not `mldsa44`.
    pub(crate) fn new(
        origin: String,
        url: reqwest::Url,
        verification_key: VerificationKey,
    ) -> eyre::Result<Self> {
        let VerificationKey::Mldsa44(verification_key) = verification_key else {
            return Err(eyre!("Log verification key must be `mldsa44`"));
        };
        let verifier = SubtreeV1NoteVerifier::new(
            signed_note::KeyName::new(origin).wrap_err("Log origin is not a valid key name")?,
            verification_key,
        );
        // TODO: Support getting store options from the key.
        let (store, base_path): (Box<dyn object_store::ObjectStore>, _) =
            if let Ok((object_store::ObjectStoreScheme::Local, base_path)) =
                object_store::ObjectStoreScheme::parse(&url)
            {
                let store = Box::new(
                    object_store::local::LocalFileSystem::new()
                        .with_automatic_cleanup(true)
                        .with_fsync(true),
                );
                (store, base_path)
            } else {
                object_store::parse_url_opts(
                    &url,
                    [
                        // The `object_store` address randomization
                        // doesn’t handle mixed A and AAAA records ideally.
                        ("randomize_addresses", "false"),
                        (
                            "user_agent",
                            concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION")),
                        ),
                    ],
                )
                .wrap_err("Failed to parse log URL")?
            };
        Ok(Self {
            url,
            store,
            base_path,
            verifier,
        })
    }

    /// Returns the log URL prefix.
    pub(crate) const fn url(&self) -> &reqwest::Url {
        &self.url
    }

    /// Returns the log checkpoint verifier key.
    pub(crate) const fn verifier(&self) -> &SubtreeV1NoteVerifier {
        &self.verifier
    }

    /// Initializes an empty log.
    ///
    /// # Errors
    ///
    /// Returns an error if a storage operation fails, signing fails,
    /// or a restart is required to handle a partially‐initialized log.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(signer),
        err(level = tracing::Level::DEBUG),
    )]
    pub(crate) async fn initialize(&self, signer: &signer::Client) -> Result<(), TransactionError> {
        match self.fetch_with_version("checkpoint").await {
            Ok(_) => {
                info!("Log was already initialized");
                return Ok(());
            }
            Err(object_store::Error::NotFound { .. }) => {}
            Err(err) => return Err(err.into()),
        }
        let checkpoint = VersionedCheckpoint {
            version: ObjectVersion::NonExistent,
            #[expect(clippy::missing_panics_doc, reason = "invariant")]
            checkpoint: tlog_checkpoint::CheckpointText::new(
                self.verifier.name().as_str(),
                0,
                tlog_core::EMPTY_HASH,
                &[],
            )
            .expect("initial checkpoint should be valid"),
        };
        self.append(&checkpoint, signer, &[]).await
    }

    /// Fetches and verifies the current log checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the fetch fails, or if the checkpoint
    /// cannot be validated.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret,
        err(level = tracing::Level::DEBUG),
    )]
    pub(crate) async fn fetch_checkpoint(&self) -> eyre::Result<VersionedCheckpoint> {
        let (version, checkpoint_bytes) = self.fetch_with_version("checkpoint").await?;
        Ok(VersionedCheckpoint {
            version,
            checkpoint: self.open_checkpoint(&checkpoint_bytes)?,
        })
    }

    /// Parses and verifies a log checkpoint.
    ///
    /// # Errors
    ///
    /// Forwards errors on from [`tlog_checkpoint::open_checkpoint()`].
    fn open_checkpoint(
        &self,
        checkpoint_bytes: &[u8],
    ) -> Result<tlog_checkpoint::CheckpointText, tlog_checkpoint::CheckpointError> {
        let (checkpoint, _checkpoint_time) = tlog_checkpoint::open_checkpoint(
            self.verifier.name().as_str(),
            &signed_note::VerifierList::new(vec![Box::new(self.verifier.clone())]),
            current_time_millis(),
            checkpoint_bytes,
        )?;
        Ok(checkpoint)
    }

    /// Gets a log entry by identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if any storage operations fail, or if the tree
    /// fails to validate.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        err(level = tracing::Level::DEBUG),
    )]
    pub(crate) async fn get_by_identifier(
        &self,
        checkpoint: &VersionedCheckpoint,
        identifier: &str,
    ) -> Result<Option<Vec<u8>>, TransactionError> {
        let lookup_path = &self
            .base_path
            .parts()
            .chain(["autopen-lookup".into(), identifier.into()])
            .collect();

        let leaf_index = match self.store.get(lookup_path).await {
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            result => {
                serialize::read_message(&result?.bytes().await?[..], message::ReaderOptions::new())?
                    .get_root::<tlog::lookup_result::Reader<'_>>()?
                    .get_index()
            }
        };

        self.with_tree_reader(checkpoint, |tree| {
            match tree.read_entry(leaf_index) {
                // TODO: There is a race condition with a new checkpoint here,
                // though it should be fairly harmless in practice.
                Err(tlog_core::TlogError::IndexesNotInTree) => Ok(None),
                result => Ok(Some(result?.to_owned())),
            }
        })
        .await
    }

    /// Calls a function with a [`TreeReader`], retrying after fetching
    /// missing tiles as needed.
    ///
    /// # Errors
    ///
    /// Forwards errors on from the callback and from
    /// [`Self::fetch_tile()`].
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(f),
        err(level = tracing::Level::DEBUG),
    )]
    async fn with_tree_reader<T>(
        &self,
        checkpoint: &VersionedCheckpoint,
        mut f: impl FnMut(&TreeReader) -> Result<T, tlog_core::TlogError>,
    ) -> Result<T, TransactionError> {
        let mut tree_reader = TreeReader::new(checkpoint);
        loop {
            match f(&tree_reader) {
                Err(tlog_core::TlogError::RecordedTilesOnly) => {
                    let mut fetches: FuturesUnordered<_> = tree_reader
                        .drain_needed()
                        .map(async |tile| {
                            Ok::<_, TransactionError>((tile, self.fetch_tile(tile).await?))
                        })
                        .collect();
                    while let Some((tile, data)) = fetches.try_next().await? {
                        tree_reader.insert(tile, data);
                    }
                }
                result => break Ok(result?),
            }
        }
    }

    /// Fetches a single tile from storage.
    ///
    /// # Errors
    ///
    /// Returns an error if the fetch fails, or if a missing partial
    /// tile requires restarting from a new checkpoint, or if that
    /// checkpoint fails to validate.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret(level = tracing::Level::TRACE),
        err(level = tracing::Level::DEBUG),
    )]
    async fn fetch_tile(&self, tile: tlog_tiles::TlogTile) -> Result<Vec<u8>, TransactionError> {
        let mut path = self.base_path.clone();
        path.extend(&object_store::path::Path::from(tile.path()));
        let result = self.store.get(&path).await;
        if matches!(result, Err(object_store::Error::NotFound { .. }))
            && tile.width() < tlog_tiles::TlogTile::FULL_WIDTH
        {
            let new_checkpoint = self.fetch_checkpoint().await?;
            if let Some(new_tile) = tile.parent(0, new_checkpoint.size())
                && new_tile.width() == tlog_tiles::TlogTile::FULL_WIDTH
            {
                return Err(TransactionError::CheckpointMoved);
            }
        }
        Ok(result?.bytes().await?.into())
    }

    /// Appends new entries to the log.
    ///
    /// # Errors
    ///
    /// Returns an error if any storage operations fail, if signing
    /// fails, if restarting from a new checkpoint is required, or if
    /// the log state fails to validate.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(signer),
        ret,
        err(level = tracing::Level::DEBUG),
    )]
    pub(crate) async fn append(
        &self,
        checkpoint: &VersionedCheckpoint,
        signer: &signer::Client,
        new_entries: &[(&str, &[u8])],
    ) -> Result<(), TransactionError> {
        let batch_version = self.apply_staged_batch(checkpoint).await?;

        let mut pending_batch = self
            .with_tree_reader(checkpoint, |tree| {
                PendingBatch::prepare(
                    tree,
                    new_entries.iter().map(|&(_, entry)| entry),
                    current_time_millis(),
                )
            })
            .await?;

        pending_batch.extend_writes(
            RangeFrom {
                start: checkpoint.size(),
            }
            .iter()
            .zip(new_entries)
            .map(|(leaf_index, (identifier, _))| {
                let mut builder = message::Builder::new_default();
                let mut lookup_result: tlog::lookup_result::Builder<'_> = builder.init_root();
                lookup_result.set_index(leaf_index);
                (
                    format!("autopen-lookup/{identifier}"),
                    serialize::write_message_to_words(&builder),
                )
            }),
        );

        let mut builder = message::Builder::new_default();
        let mut request = signer.sign_request();
        match pending_batch.sign(
            builder.init_root(),
            &MessageDetacher::new(self.verifier.clone()),
            &mut rand_core::UnwrapErr(getrandom::SysRng),
        ) {
            Err(ref err)
                if let Some(DetachedMessage(message)) =
                    err.source().and_then(|source| source.downcast_ref()) =>
            {
                request.get().set_message(message);
            }
            _ => unreachable!("signing a batch should try to sign a message"),
        }

        let response = request.send().promise.await?;
        let signature = ml_dsa_44::MLDSA44Signature::new(
            *response
                .get()?
                .get_signature()?
                .as_array()
                .ok_or_eyre("Signer did not return ML‐DSA‐44 signature")?,
        );
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        pending_batch
            .sign(
                builder.init_root(),
                &SignatureAttacher::new(self.verifier.clone(), signature),
                &mut rand_core::UnwrapErr(getrandom::SysRng),
            )
            .expect("signature should attach successfully");

        self.commit(
            "staging.batch",
            batch_version,
            serialize::write_message_to_words(&builder),
        )
        .await?;

        self.apply_batch(checkpoint, builder.get_root_as_reader()?)
            .await
    }

    /// Fetches the latest batch and updates the checkpoint if
    /// it is behind.
    ///
    /// # Errors
    ///
    /// Returns an error if the checkpoint was behind and a restart is
    /// now required, if a storage operation fails, if the batch cannot
    /// be verified, or if the batch is behind the published checkpoint.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret,
        err(level = tracing::Level::DEBUG),
    )]
    async fn apply_staged_batch(
        &self,
        checkpoint: &VersionedCheckpoint,
    ) -> Result<ObjectVersion, TransactionError> {
        let (batch_version, batch_bytes) = match self.fetch_with_version("staging.batch").await {
            Err(object_store::Error::NotFound { .. })
                if matches!(checkpoint.version, ObjectVersion::NonExistent) =>
            {
                return Ok(ObjectVersion::NonExistent);
            }
            result => result?,
        };
        let reader = serialize::read_message(&batch_bytes[..], message::ReaderOptions::new())?;
        let batch: tlog::batch::Reader<'_> = reader.get_root()?;
        let batch_checkpoint = self.open_checkpoint(batch.get_checkpoint()?)?;
        // TODO: We may want to check for consistency here.
        match batch_checkpoint.size().cmp(&checkpoint.size()) {
            Ordering::Less => Err(eyre!("Batch is behind published checkpoint").into()),
            // TODO: Consider re‐applying batch deletions here to avoid
            // the edge case of a failure after publishing the
            // checkpoint but before deleting all the obsolete
            // partial tiles.
            Ordering::Equal => Ok(batch_version),
            Ordering::Greater => {
                self.apply_batch(checkpoint, batch).await?;
                Err(TransactionError::CheckpointMoved)
            }
        }
    }

    /// Applies a batch and updates the checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if a storage operation fails, if the batch
    /// is invalid, or if the checkpoint has moved and the transaction
    /// must be restarted.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret,
        err(level = tracing::Level::DEBUG),
    )]
    async fn apply_batch(
        &self,
        checkpoint: &VersionedCheckpoint,
        batch: tlog::batch::Reader<'_>,
    ) -> Result<(), TransactionError> {
        let store_path = |subpath| {
            let mut path = self.base_path.clone();
            path.extend(&object_store::path::Path::from(subpath));
            path
        };

        let writes = batch
            .get_writes()?
            .iter()
            .map(|write| -> capnp::Result<_> {
                Ok((
                    store_path(write.get_path()?.to_str()?),
                    write.get_contents()?.to_owned(),
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        try_join_all(writes.into_iter().map(async |(path, contents)| {
            self.store
                .put_opts(
                    &path,
                    contents.into(),
                    object_store::PutMode::Overwrite.into(),
                )
                .await
        }))
        .await?;

        self.commit(
            "checkpoint",
            checkpoint.version.clone(),
            batch.get_checkpoint()?.to_owned(),
        )
        .await?;

        let deletions = batch
            .get_deletions()?
            .iter()
            .map(|deletion| Ok(store_path(deletion?.to_str()?)))
            .collect::<Result<Vec<_>, capnp::Error>>()?;
        let mut delete = self
            .store
            .delete_stream(Box::pin(stream::iter(deletions.into_iter().map(Ok))));
        while let Some(result) = delete.next().await {
            match result {
                Ok(_) | Err(object_store::Error::NotFound { .. }) => {}
                // Not a big enough deal to fail over.
                Err(err) => error!(error = %err, "Failed to delete obsolete partial tile"),
            }
        }

        Ok(())
    }

    /// Fetches the version and contents of a storage object.
    ///
    /// # Errors
    ///
    /// Returns an error if the fetch fails.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret(level = tracing::Level::TRACE),
        err(level = tracing::Level::DEBUG),
    )]
    async fn fetch_with_version(
        &self,
        name: &str,
    ) -> object_store::Result<(ObjectVersion, Vec<u8>)> {
        let mut result = self.store.get(&self.base_path.clone().join(name)).await?;
        let version = ObjectVersion::Existent(object_store::UpdateVersion {
            e_tag: result.meta.e_tag.take(),
            version: result.meta.version.take(),
        });
        Ok((version, result.bytes().await?.into()))
    }

    /// Atomically commits a new version of a storage object.
    ///
    /// # Errors
    ///
    /// Returns an error if a storage operation fails, or if the state
    /// of the object changed and the transaction must be restarted.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(contents),
        ret,
        err(level = tracing::Level::DEBUG),
    )]
    async fn commit(
        &self,
        name: &str,
        old_version: ObjectVersion,
        contents: Vec<u8>,
    ) -> Result<ObjectVersion, TransactionError> {
        trace!(contents = &contents[..]);
        let (_lock, put_mode) = match old_version {
            ObjectVersion::NonExistent => (None, object_store::PutMode::Create),
            old_version if self.url.scheme() == "file" => {
                #[expect(clippy::missing_panics_doc, reason = "invariant")]
                let local_path = self
                    .url
                    .to_file_path()
                    .ok()
                    .and_then(|local_path| Utf8PathBuf::try_from(local_path).ok())
                    .expect("URL should already have been validated by `object_store`");

                let lock = task::spawn_blocking(move || {
                    let dir = std::fs::File::open(&local_path)
                        .wrap_err_with(|| format!("Failed to open log directory {local_path}"))?;
                    dir.lock()
                        .wrap_err_with(|| format!("Failed to lock log directory {local_path}"))?;
                    eyre::Ok(dir)
                })
                .await
                .unwrap_or_else(|err| panic::resume_unwind(err.into_panic()))?;

                let (current_version, _) = self.fetch_with_version(name).await?;
                if current_version != old_version {
                    return Err(TransactionError::CheckpointMoved);
                }

                (Some(lock), object_store::PutMode::Overwrite)
            }
            ObjectVersion::Existent(old_version) => {
                (None, object_store::PutMode::Update(old_version))
            }
        };

        match self
            .store
            .put_opts(
                &self.base_path.clone().join(name),
                contents.into(),
                put_mode.clone().into(),
            )
            .await
        {
            Err(object_store::Error::Precondition { .. })
                if matches!(put_mode, object_store::PutMode::Update(_)) =>
            {
                Err(TransactionError::CheckpointMoved)
            }
            Err(object_store::Error::AlreadyExists { .. })
                if matches!(put_mode, object_store::PutMode::Create) =>
            {
                Err(TransactionError::CheckpointMoved)
            }
            result => Ok(ObjectVersion::Existent(result?.into())),
        }
    }
}

/// A checkpoint fetched from a log.
#[derive(Debug)]
pub(crate) struct VersionedCheckpoint {
    /// The version of the underlying checkpoint storage object.
    version: ObjectVersion,
    /// The parsed log checkpoint.
    checkpoint: tlog_checkpoint::CheckpointText,
}

impl Deref for VersionedCheckpoint {
    type Target = tlog_checkpoint::CheckpointText;

    fn deref(&self) -> &Self::Target {
        &self.checkpoint
    }
}

/// An object version for idempotent storage operations.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ObjectVersion {
    /// The version of an object that does not yet exist.
    NonExistent,
    /// The version of an object fetched previously.
    Existent(object_store::UpdateVersion),
}

/// Returns the current time in milliseconds since the Unix epoch.
///
/// # Panics
///
/// Panics if the current time is before the Unix epoch, or
/// approximately 585 million years after it.
fn current_time_millis() -> tlog_checkpoint::UnixTimestampMillis {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("we should not live in the past")
        .as_millis()
        .try_into()
        .expect("we should not live in the future")
}
