// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! Utilities for reading and writing to tiled transparency log trees.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    range::Range,
};

use tracing::trace;

use crate::autopen_capnp::signing_key::tlog::batch;

/// A [`tlog_tiles::TileReader`] representing an incrementally‐fetched
/// tree with known size and hash.
#[derive(Debug)]
pub(crate) struct TreeReader {
    /// The size of the tree.
    size: u64,
    /// The root hash of the tree.
    hash: tlog_core::Hash,
    /// Tiles that have been fetched.
    known: HashMap<tlog_tiles::TlogTile, Vec<u8>>,
    /// Tiles that have been requested but not fetched.
    needed: RefCell<HashSet<tlog_tiles::TlogTile>>,
}

impl TreeReader {
    /// Creates a new tree reader from a checkpoint.
    pub(crate) fn new(checkpoint: &tlog_checkpoint::CheckpointText) -> Self {
        Self {
            size: checkpoint.size(),
            hash: *checkpoint.hash(),
            known: HashMap::new(),
            needed: RefCell::new(HashSet::new()),
        }
    }

    /// Inserts the fetched contents of a tile.
    pub(crate) fn insert(&mut self, tile: tlog_tiles::TlogTile, data: Vec<u8>) {
        self.known.insert(tile, data);
    }

    /// Clears and returns the set of tiles needing to be fetched.
    ///
    /// [`Self::insert()`] should be called with the contents of all of
    /// the tiles before retrying a failed operation.
    pub(crate) fn drain_needed(&mut self) -> impl Iterator<Item = tlog_tiles::TlogTile> {
        let needed = self.needed.get_mut();
        self.known.reserve(needed.len());
        needed.drain()
    }

    /// Gets the specified tile contents if already known, and records
    /// it for later fetching otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`tlog_core::TlogError::RecordedTilesOnly`] if the tile
    /// is not known.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret(level = tracing::Level::TRACE),
        err(level = tracing::Level::DEBUG),
    )]
    fn get_tile(&self, tile: tlog_tiles::TlogTile) -> Result<&[u8], tlog_core::TlogError> {
        self.known.get(&tile).map(|data| &data[..]).ok_or_else(|| {
            self.needed.borrow_mut().insert(tile);
            tlog_core::TlogError::RecordedTilesOnly
        })
    }

    /// Gets the validated contents of an entries bundle.
    ///
    /// # Errors
    ///
    /// Returns an error if the tile is not a data tile, if the tiles
    /// required to read and validate the bundle are not known, or if
    /// bundle validation fails.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret(level = tracing::Level::TRACE),
        err(level = tracing::Level::DEBUG),
    )]
    fn read_bundle(&self, tile: tlog_tiles::TlogTile) -> Result<Entries<'_>, tlog_core::TlogError> {
        if !tile.is_data() {
            return Err(tlog_core::TlogError::ConditionNotMet(
                "read_bundle requires a data file".to_owned(),
            ));
        }
        let expected_hashes = tile.read_data(&self.hash_reader());
        let entries = Entries {
            bundle_bytes: self.get_tile(tile)?,
        };
        let mut check_entries = entries.clone();
        if !check_entries
            .by_ref()
            .flat_map(|entry| tlog_core::record_hash(entry).0)
            .eq(expected_hashes?)
            || !check_entries.bundle_bytes.is_empty()
        {
            return Err(tlog_core::TlogError::InconsistentTile);
        }
        Ok(entries)
    }

    /// Gets the validated contents of a single leaf entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the leaf index is not contained within the
    /// tree, and forwards on other errors from
    /// [`Self::read_bundle()`].
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        ret(level = tracing::Level::TRACE),
        err(level = tracing::Level::DEBUG),
    )]
    pub(crate) fn read_entry(&self, leaf_index: u64) -> Result<&[u8], tlog_core::TlogError> {
        if leaf_index >= self.size {
            return Err(tlog_core::TlogError::IndexesNotInTree);
        }
        let tile = tlog_tiles::TlogTile::from_leaf_index(leaf_index);
        let mut entries = self.read_bundle(
            tile.parent(0, self.size)
                .ok_or(tlog_core::TlogError::IndexesNotInTree)?
                .with_data_path(tlog_tiles::PathElem::Entries),
        )?;
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        Ok(entries
            .nth(
                usize::try_from(
                    tile.width()
                        .checked_sub(1)
                        .expect("tile should have width > 0"),
                )
                .expect("`u32` should fit in `usize`"),
            )
            .expect("entry bundle should have been verified"))
    }

    /// Returns a [`tlog_tiles::TileHashReader`] for the tree.
    pub(crate) fn hash_reader(&self) -> tlog_tiles::TileHashReader<'_> {
        tlog_tiles::TileHashReader::new(self.size, self.hash, self)
    }
}

impl tlog_tiles::TileReader for TreeReader {
    fn height(&self) -> u8 {
        tlog_tiles::TlogTile::HEIGHT
    }

    fn read_tiles(&self, tiles: &[tlog_tiles::Tile]) -> Result<Vec<Vec<u8>>, tlog_core::TlogError> {
        let results: Vec<Result<_, _>> = tiles
            .iter()
            .map(|tile| {
                self.get_tile(tlog_tiles::TlogTile::new(
                    tile.level(),
                    tile.level_index(),
                    tile.width(),
                    None,
                ))
            })
            .collect();
        results
            .into_iter()
            .map(|result| result.map(Vec::from))
            .collect()
    }

    fn save_tiles(&self, _tiles: &[tlog_tiles::Tile], _data: &[Vec<u8>]) {}
}

/// An iterator over the entries in a bundle.
#[derive(Debug, Clone)]
struct Entries<'a> {
    /// The remaining raw bytes of the entries bundle.
    bundle_bytes: &'a [u8],
}

impl<'a> Iterator for Entries<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let (&entry_len_bytes, rest) = self.bundle_bytes.split_first_chunk()?;
        let (entry, rest) = rest.split_at_checked(u16::from_be_bytes(entry_len_bytes).into())?;
        self.bundle_bytes = rest;
        Some(entry)
    }
}

/// A batch of transparency log additions to be signed.
#[derive(Debug)]
pub(crate) struct PendingBatch {
    /// The tree for the pending checkpoint.
    new_tree: tlog_checkpoint::TreeWithTimestamp,
    /// The pending tile storage path writes.
    writes: Vec<(String, Vec<u8>)>,
    /// The pending deletions of obsolete partial tile storage paths.
    deletions: Vec<String>,
}

impl PendingBatch {
    /// Creates a pending batch to append a list of entries to a tree.
    ///
    /// # Errors
    ///
    /// Returns an error if fetching or validating tiles fails, if
    /// more than 2<sup>32</sup> − 1 entries are given, or if any entry
    /// is longer than 2<sup>16</sup> − 1 bytes.
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip(new_entries),
        ret(level = tracing::Level::TRACE),
        err(level = tracing::Level::DEBUG),
    )]
    pub(crate) fn prepare<'a>(
        old_tree: &TreeReader,
        new_entries: impl IntoIterator<Item = &'a [u8], IntoIter: ExactSizeIterator>,
        current_time_millis: tlog_checkpoint::UnixTimestampMillis,
    ) -> Result<Self, tlog_core::TlogError> {
        let old_size = old_tree.size;
        let new_entries = new_entries.into_iter();
        let new_size = u32::try_from(new_entries.len())
            .ok()
            .and_then(|n| old_size.checked_add(u64::from(n)))
            .ok_or_else(|| {
                tlog_core::TlogError::ConditionNotMet("Batch exceeds 2³² − 1 entries".to_owned())
            })?;
        let mut new_entries = Range {
            start: old_size,
            end: new_size,
        }
        .into_iter()
        .zip(new_entries)
        .peekable();

        let mut writes = Vec::new();
        let mut deletions = Vec::new();
        let mut write = |tile: tlog_tiles::TlogTile, data: Vec<u8>| {
            trace!(tile = tile.path(), data = &data[..], "Recording tile write");
            let path = tile.path();
            // Clean up obsolete partial tiles if we’re replacing them
            // with a full one. We just include every possible width,
            // as this avoids the complexity of listing on remote
            // object storage and is cheap enough locally.
            if tile.width() == tlog_tiles::TlogTile::FULL_WIDTH
                && tile.parent(0, old_size).is_some()
            {
                trace!(tile = tile.path(), "Deleting obsolete partial tiles");
                deletions.extend((1..tlog_tiles::TlogTile::FULL_WIDTH).map(|width| {
                    tlog_tiles::TlogTile::new(
                        tile.level(),
                        tile.level_index(),
                        width,
                        tile.is_data().then_some(tlog_tiles::PathElem::Entries),
                    )
                    .path()
                }));
            }
            writes.push((path, data));
        };

        let mut appending_tree = AppendingReader {
            old_tree,
            new_hashes: Vec::new(),
        };

        for tile in tlog_tiles::TlogTile::new_tiles(old_size, new_size) {
            if tile.level() == 0 {
                let mut bundle = match tile.parent(0, old_size) {
                    Some(old_tile) => appending_tree
                        .old_tree
                        .read_bundle(old_tile.with_data_path(tlog_tiles::PathElem::Entries))?
                        .bundle_bytes
                        .to_owned(),
                    None => Vec::new(),
                };
                while let Some((leaf_index, entry)) = new_entries.next_if(|&(leaf_index, _)| {
                    tlog_tiles::TlogTile::from_leaf_index(leaf_index).level_index()
                        == tile.level_index()
                }) {
                    trace!(leaf_index, entry);
                    appending_tree.new_hashes.extend(tlog_core::stored_hashes(
                        leaf_index,
                        entry,
                        &appending_tree,
                    )?);
                    bundle.extend(
                        u16::try_from(entry.len())
                            .map_err(|_err| {
                                tlog_core::TlogError::ConditionNotMet(
                                    "Entry length exceeds 2¹⁶ − 1 bytes".to_owned(),
                                )
                            })?
                            .to_be_bytes(),
                    );
                    bundle.extend(entry);
                }
                write(tile.with_data_path(tlog_tiles::PathElem::Entries), bundle);
            }
            write(tile, tile.read_data(&appending_tree)?);
        }

        let new_tree = tlog_checkpoint::TreeWithTimestamp::from_hash_reader(
            new_size,
            &appending_tree,
            current_time_millis,
        )?;

        Ok(Self {
            new_tree,
            writes,
            deletions,
        })
    }

    /// Appends to the list of pending storage writes.
    ///
    /// This should not be used to overwrite tile paths.
    pub(crate) fn extend_writes(&mut self, iter: impl IntoIterator<Item = (String, Vec<u8>)>) {
        self.writes.extend(iter);
    }

    /// Signs the new checkpoint and builds the batch to be persisted.
    ///
    /// # Errors
    ///
    /// Forwards errors on from
    /// [`tlog_checkpoint::CheckpointSigner::sign()`].
    #[tracing::instrument(
        level = tracing::Level::DEBUG,
        skip_all,
        ret,
        err(level = tracing::Level::DEBUG),
    )]
    pub(crate) fn sign(
        &self,
        mut builder: batch::Builder<'_>,
        checkpoint_signer: &dyn tlog_checkpoint::CheckpointSigner,
        rng: &mut impl rand_core::Rng,
    ) -> Result<(), tlog_checkpoint::CheckpointError> {
        builder.set_checkpoint(&self.new_tree.sign(
            checkpoint_signer.name().as_str(),
            &[],
            &[checkpoint_signer],
            rng,
        )?);
        let mut writes = builder.reborrow().init_writes(
            #[expect(clippy::missing_panics_doc, reason = "invariant")]
            self.writes
                .len()
                .try_into()
                .expect("number of writes should fit into a `u32`"),
        );
        for (i, (path, contents)) in (0..).zip(&self.writes) {
            let mut write = writes.reborrow().get(i);
            write.set_path(path);
            write.set_contents(contents);
        }
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        builder
            .set_deletions(&self.deletions[..])
            .expect("`set_deletions` should not fail");
        Ok(())
    }
}

/// A [`tlog_core::HashReader`] overlaying an existing tree with
/// appended hashes.
struct AppendingReader<'a> {
    /// The base tree to which hashes are being appended.
    old_tree: &'a TreeReader,
    /// Appended hashes in the process of integration.
    new_hashes: Vec<tlog_core::Hash>,
}

impl tlog_core::HashReader for AppendingReader<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<tlog_core::Hash>, tlog_core::TlogError> {
        let slots = indexes.iter().map(|&index| {
            index
                .checked_sub(tlog_core::stored_hash_index(0, self.old_tree.size))
                .and_then(|offset| self.new_hashes.get(usize::try_from(offset).ok()?).copied())
                .ok_or(index)
        });
        let base_indexes: Vec<_> = slots.clone().filter_map(Result::err).collect();
        // TODO: Report this bug upstream…
        let mut base_hashes = if base_indexes.is_empty() {
            Vec::new().into_iter()
        } else {
            self.old_tree
                .hash_reader()
                .read_hashes(&base_indexes)?
                .into_iter()
        };
        Ok(slots
            .map(|slot| {
                slot.unwrap_or_else(|_index| {
                    base_hashes
                        .next()
                        .expect("base reader should return as many hashes as requested")
                })
            })
            .collect())
    }
}
