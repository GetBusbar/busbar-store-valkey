// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R0 CELLS (MIGRATE-ON-BOOT r6 §4; IF §8.1 `CELL`): the rows this store's own `open` writes into `IMPORT_NS`.
//! A row's key is its table tag (u8) followed by its primary-key cells; its value is the run of cells in the
//! table's fixed column order. A cell is one record: tag `CELL`, `CellRec { kind, 0 }`, then its tail (INT = i64
//! LE, REAL = f64 bits LE, TEXT and BLOB = their bytes, NULL = none), padded to eight bytes like every record.
//! Core reads them back through the ordinary `scan`; the encoding is the SDK's, spelled here because a store
//! builds its own rows and the SDK has no store-side encoder.

use busbar_plugin_sdk::typed::store::{
    self, CELL_BLOB, CELL_INT, CELL_NULL, CELL_TEXT, R0_AUDIT, R0_CREDENTIAL, R0_DENY, R0_HEAD,
    R0_KEY, R0_METERING, R0_REVISION, R0_ROW, R0_SUMMARY, R0_USAGE,
};

/// The R0 table tags. KEY, USAGE and METERING are written by no row of this store: they are the roles its legacy
/// tables state in their heads (the retired tag each one's 1.5.5 records held).
pub(crate) mod table {
    use super::*;
    pub(crate) const SUMMARY: u8 = R0_SUMMARY;
    pub(crate) const KEY: u8 = R0_KEY;
    pub(crate) const CREDENTIAL: u8 = R0_CREDENTIAL;
    pub(crate) const REVISION: u8 = R0_REVISION;
    pub(crate) const DENY: u8 = R0_DENY;
    pub(crate) const USAGE: u8 = R0_USAGE;
    pub(crate) const METERING: u8 = R0_METERING;
    pub(crate) const AUDIT: u8 = R0_AUDIT;
    /// A legacy row: the table id, then the record's cells under its head's names (E01 `R0_ROW`).
    pub(crate) const ROW: u8 = R0_ROW;
    /// The head of one legacy table: its role, its key-cell count and its column names (E01 `R0_HEAD`).
    pub(crate) const HEAD: u8 = R0_HEAD;
    /// The last tag SUMMARY counts (heads are not counted).
    pub(crate) const LAST: u8 = R0_ROW;
}

/// One cell.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cell<'a> {
    Null,
    Int(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

impl std::fmt::Debug for Cell<'_> {
    /// Never a value: a cell may hold a credential or a key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Int(v) => write!(f, "Int({v})"),
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Blob(_) => f.write_str("Blob(..)"),
        }
    }
}

/// Append `cells` as CELL records.
pub(crate) fn encode(cells: &[Cell<'_>], out: &mut Vec<u8>) {
    for cell in cells {
        let scalar;
        let (kind, tail): (u32, &[u8]) = match cell {
            Cell::Null => (CELL_NULL, &[]),
            Cell::Int(v) => {
                scalar = v.to_le_bytes();
                (CELL_INT, &scalar[..])
            }
            Cell::Text(text) => (CELL_TEXT, text.as_bytes()),
            Cell::Blob(bytes) => (CELL_BLOB, bytes),
        };
        let len = 8 + tail.len();
        out.extend_from_slice(&store::CELL_RECORD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(tail);
        out.resize(out.len() + (8 - len % 8) % 8, 0);
    }
}

/// A row's key: the table tag, then the primary-key cells.
pub(crate) fn key(tag: u8, primary: &[Cell<'_>]) -> Vec<u8> {
    let mut out = vec![tag];
    encode(primary, &mut out);
    out
}

/// A row's value: its cells in the table's column order.
pub(crate) fn value(cells: &[Cell<'_>]) -> Vec<u8> {
    // Reserve the entire encoded run before copying any credential bytes, so Vec never
    // reallocates a partially encoded secret row into an unwiped allocation.
    let size = cells.iter().fold(0usize, |total, cell| {
        let tail = match cell {
            Cell::Null => 0,
            Cell::Int(_) => 8,
            Cell::Text(text) => text.len(),
            Cell::Blob(bytes) => bytes.len(),
        };
        let body = 8usize.saturating_add(tail);
        total
            .saturating_add(8)
            .saturating_add(body)
            .saturating_add((8 - body % 8) % 8)
    });
    let mut out = Vec::with_capacity(size);
    encode(cells, &mut out);
    out
}

/// The number of cells in the SUMMARY row: the two formats, three counts for each of tags 1..=LAST, headless,
/// ignored and the digest.
#[cfg(test)]
pub(crate) const SUMMARY_CELLS: usize = 2 + 3 * table::LAST as usize + 3;

/// A value that is not a run of well-formed cells.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

/// Read a value back into its cells (the tests' check of what the conversion wrote).
#[cfg(test)]
pub(crate) fn decode(mut bytes: &[u8]) -> Result<Vec<Cell<'_>>, Malformed> {
    let mut cells = Vec::new();
    while !bytes.is_empty() {
        let word = |at: usize, n: usize| bytes.get(at..at + n).ok_or(Malformed);
        let tag = u16::from_le_bytes(word(0, 2)?.try_into().map_err(|_| Malformed)?);
        let reserved = u16::from_le_bytes(word(2, 2)?.try_into().map_err(|_| Malformed)?);
        let len = u32::from_le_bytes(word(4, 4)?.try_into().map_err(|_| Malformed)?);
        let len = usize::try_from(len).map_err(|_| Malformed)?;
        if tag != store::CELL_RECORD || reserved != 0 || len < 8 {
            return Err(Malformed);
        }
        let padded = len.checked_add(8 + (8 - len % 8) % 8).ok_or(Malformed)?;
        let record = bytes.get(..padded).ok_or(Malformed)?;
        let body = &record[8..8 + len];
        if record[8 + len..].iter().any(|b| *b != 0) {
            return Err(Malformed);
        }
        let kind = u32::from_le_bytes(body[..4].try_into().map_err(|_| Malformed)?);
        if body[4..8] != [0; 4] {
            return Err(Malformed);
        }
        let tail = &body[8..];
        let scalar = || -> Result<[u8; 8], Malformed> { tail.try_into().map_err(|_| Malformed) };
        cells.push(match kind {
            CELL_NULL if tail.is_empty() => Cell::Null,
            CELL_INT => Cell::Int(i64::from_le_bytes(scalar()?)),
            CELL_TEXT => Cell::Text(std::str::from_utf8(tail).map_err(|_| Malformed)?),
            CELL_BLOB => Cell::Blob(tail),
            _ => return Err(Malformed),
        });
        bytes = &bytes[padded..];
    }
    Ok(cells)
}

#[cfg(test)]
#[path = "tests/cells_tests.rs"]
mod tests;
