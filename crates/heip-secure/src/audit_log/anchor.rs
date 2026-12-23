//! The file an [`AuditLog`](super::AuditLog) can keep outside itself: how many
//! entries the log has and the tag of the last one, authenticated with the
//! audit key. It is replaced as a whole after every entry.

use std::fs::File;
use std::io::{Error, ErrorKind, Result as IoResult, Write};
use std::path::Path;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::{tag_from_hex, tag_to_hex, AuditError, AuditKey, Tag};
use crate::mode::SecurityMode;
use crate::permissions::restrict_for;

const FORMAT_VERSION: u32 = 1;
/// Differs from the log's, so that neither tag passes for the other.
const DOMAIN: &[u8] = b"heip-audit-anchor";

/// How far a log has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Position {
    pub entries: usize,
    pub last_tag: Tag,
}

impl Position {
    fn mac(&self, key: &AuditKey) -> Hmac<Sha256> {
        let version = FORMAT_VERSION.to_be_bytes();
        let entries = (self.entries as u64).to_be_bytes();
        key.mac_fields(&[DOMAIN, &version, &entries, &self.last_tag])
    }

    fn to_text(self, key: &AuditKey) -> String {
        let content = Content {
            version: FORMAT_VERSION,
            entries: self.entries,
            last_tag: tag_to_hex(&self.last_tag),
            tag: tag_to_hex(&self.mac(key).finalize().into_bytes().into()),
        };
        serde_json::to_string(&content).expect("numbers and strings always serialize") + "\n"
    }
}

/// The file's only line, as JSON.
#[derive(Serialize, Deserialize)]
struct Content {
    version: u32,
    entries: usize,
    last_tag: String,
    /// HMAC-SHA-256 over the other fields, as hexadecimal digits.
    tag: String,
}

pub(super) fn exists(path: &str) -> Result<bool, AuditError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AuditError::Anchor(e)),
    }
}

pub(super) fn read(path: &str, key: &AuditKey) -> Result<Position, AuditError> {
    let failed = |e: Error| match e.kind() {
        ErrorKind::NotFound => AuditError::AnchorMissing,
        ErrorKind::InvalidData => AuditError::AnchorInvalid,
        _ => AuditError::Anchor(e),
    };
    // Replacing a link would leave the file it names behind, out of date.
    if std::fs::symlink_metadata(path)
        .map_err(failed)?
        .is_symlink()
    {
        let reason = "it is a symbolic link; name the file itself";
        return Err(AuditError::Anchor(Error::new(
            ErrorKind::InvalidInput,
            reason,
        )));
    }
    let text = std::fs::read_to_string(path).map_err(failed)?;
    let content: Content = serde_json::from_str(&text).map_err(|_| AuditError::AnchorInvalid)?;
    let last_tag = tag_from_hex(&content.last_tag).ok_or(AuditError::AnchorInvalid)?;
    let tag = tag_from_hex(&content.tag).ok_or(AuditError::AnchorInvalid)?;
    let position = Position {
        entries: content.entries,
        last_tag,
    };
    // Compares in constant time.
    position
        .mac(key)
        .verify_slice(&tag)
        .map_err(|_| AuditError::AnchorInvalid)?;
    // As in the log, the text has to be the one this program writes.
    if position.to_text(key) != text {
        return Err(AuditError::AnchorInvalid);
    }
    Ok(position)
}

/// Replaces the anchor and waits until that is on disk. After a crash the file
/// holds either the old position or the new one, never a mixture.
pub(super) fn write(
    path: &str,
    position: &Position,
    key: &AuditKey,
    mode: SecurityMode,
) -> Result<(), AuditError> {
    replace(path, position.to_text(key).as_bytes(), mode).map_err(AuditError::Anchor)
}

fn replace(path: &str, content: &[u8], mode: SecurityMode) -> IoResult<()> {
    // In the same folder, because only then is renaming atomic.
    let new = format!("{path}.tmp");
    let mut file = File::create(&new)?;
    restrict_for(mode, &new)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&new, path)?;
    sync_rename(Path::new(path))
}

/// On Unix the name belongs to the folder, so that is what has to reach the disk.
#[cfg(unix)]
fn sync_rename(path: &Path) -> IoResult<()> {
    let folder = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match File::open(folder)?.sync_all() {
        // Some network file systems can't do this for folders.
        Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => Ok(()),
        result => result,
    }
}

/// Windows can't flush a folder without administrator rights. Flushing the
/// renamed file also writes its name.
#[cfg(not(unix))]
fn sync_rename(path: &Path) -> IoResult<()> {
    File::options().write(true).open(path)?.sync_all()
}
