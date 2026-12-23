//! Tamper-evident audit log for key-touching operations (key generation,
//! decryption, project open/unlock, ...). Each entry carries an HMAC-SHA-256
//! tag over its content and the previous entry's tag, so without the key
//! nobody can change, reorder, insert or remove an entry and have the rest
//! still verify.
//!
//! What the log alone can't show: that entries were cut off the end, that an
//! older copy of the file was put back, or that the whole file was removed. The
//! file that remains is one this key really wrote. An anchor shows it: a second
//! file, best kept where whoever can change the log can't, with the number of
//! entries and the last tag. It has a tag of its own, made with the same key.
//!
//! An entry is on disk before the anchor counts it. So a crash can leave the
//! log one entry ahead of the anchor, which is accepted, and never behind it,
//! which is reported. That one entry can be cut off unnoticed until the anchor
//! has caught up. `record` hasn't returned success for it, though, and adds no
//! other before the anchor counts it.
//!
//! Someone who can change both files can put back old copies that match, and
//! someone who can read the key can also forge entries. Neither is detected.

mod anchor;

use std::io::{ErrorKind, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::mode::SecurityMode;
use crate::permissions::restrict_for;
use anchor::Position;

/// Version 1 was a chain of unkeyed 64-bit hashes, without a version field.
const FORMAT_VERSION: u32 = 2;
const DOMAIN: &[u8] = b"heip-audit-log";
const MIN_KEY_LEN: usize = 32;

type Tag = [u8; 32];
/// Stands in for the previous tag in the first entry.
const NO_TAG: Tag = [0; 32];

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "the audit key must be at least {MIN_KEY_LEN} random bytes, written as hexadecimal digits"
    )]
    InvalidKey,
    #[error("it is in the old format, which had no key; move the file away to start a new log")]
    OldFormat,
    #[error("its first entry was written with another key, or was altered; check the audit key, or move the file away to start a new log")]
    WrongKey,
    #[error("entry {0} was altered, or an entry before it was removed, added or moved; move the file away to start a new log")]
    Altered(usize),
    #[error("line {0} is not an audit entry; move the file away to start a new log")]
    Malformed(usize),
    #[error("its last line is incomplete, probably because writing it was interrupted; move the file away to start a new log")]
    Incomplete,
    #[error("an earlier entry could not be written completely")]
    Broken,
    #[error("the log is missing, but its anchor counts {0} entries; put the log back, or, if it was moved away on purpose, move the anchor away too and make a new one")]
    LogMissing(usize),
    #[error("the log was cut short or replaced by an older copy: it has {found} complete entries, but its anchor counts {anchored}")]
    Truncated { found: usize, anchored: usize },
    #[error("the log is not the one its anchor belongs to: entry {0} is a different one, so the log was replaced, or the anchor is that of another log")]
    Diverged(usize),
    #[error("the log has {found} entries, but its anchor counts only {anchored}, which is more than a crash can explain: the anchor is an older copy, or the log was continued without it")]
    AnchorBehind { found: usize, anchored: usize },
    #[error("the log's anchor is missing, so entries may have been removed unnoticed; put it back, or make one if this log never had any")]
    AnchorMissing,
    #[error("the log's anchor was altered or damaged, or was written with another key")]
    AnchorInvalid,
    #[error("the log's anchor was changed by something else while the log was in use")]
    AnchorChanged,
    #[error("there is an anchor already; move it away first if it is no longer needed")]
    AnchorExists,
    #[error("the log and its anchor must be different files")]
    AnchorIsLog,
    #[error("can't read or write the log's anchor: {0}")]
    Anchor(std::io::Error),
}

/// The secret that makes entries unforgeable. Wiped from memory on drop.
pub struct AuditKey(Zeroizing<Vec<u8>>);

impl AuditKey {
    pub fn from_hex(hex: &str) -> Result<Self, AuditError> {
        let digits = hex.trim().as_bytes();
        if digits.len() < 2 * MIN_KEY_LEN || !digits.len().is_multiple_of(2) {
            return Err(AuditError::InvalidKey);
        }
        let digit = |d: u8| (d as char).to_digit(16).ok_or(AuditError::InvalidKey);
        // Reserved up front: growing would leave unwiped copies behind.
        let mut key = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
        for pair in digits.as_chunks::<2>().0 {
            key.push((digit(pair[0])? << 4 | digit(pair[1])?) as u8);
        }
        Ok(Self(key))
    }

    /// A new random key, in the form `from_hex` reads.
    pub fn generate_hex() -> Zeroizing<String> {
        let mut key = Zeroizing::new([0u8; MIN_KEY_LEN]);
        rand::rngs::OsRng.fill_bytes(key.as_mut());
        let mut hex = Zeroizing::new(String::with_capacity(2 * MIN_KEY_LEN));
        for byte in key.iter() {
            for nibble in [byte >> 4, byte & 15] {
                hex.push(char::from(b"0123456789abcdef"[usize::from(nibble)]));
            }
        }
        hex
    }

    /// The tag's input: every field with its length in front, so that no two
    /// entries produce the same bytes.
    fn mac(&self, entry: &AuditEntry, prev: &Tag) -> Hmac<Sha256> {
        self.mac_fields(&[
            DOMAIN,
            &entry.version.to_be_bytes(),
            &entry.timestamp_ms.to_be_bytes(),
            entry.action.as_bytes(),
            entry.detail.as_bytes(),
            prev,
        ])
    }

    fn mac_fields(&self, fields: &[&[u8]]) -> Hmac<Sha256> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes keys of any length");
        for field in fields {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        mac
    }
}

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditKey(<redacted>)")
    }
}

/// One line of the log, as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub version: u32,
    pub timestamp_ms: u64,
    pub action: String,
    pub detail: String,
    /// HMAC-SHA-256 as hexadecimal digits.
    pub tag: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn tag_to_hex(tag: &Tag) -> String {
    tag.iter().map(|b| format!("{b:02x}")).collect()
}

fn tag_from_hex(hex: &str) -> Option<Tag> {
    let digits = hex.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let mut tag = NO_TAG;
    for (byte, pair) in tag.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = ((pair[0] as char).to_digit(16)? << 4 | (pair[1] as char).to_digit(16)?) as u8;
    }
    Some(tag)
}

pub struct AuditLog {
    path: String,
    key: AuditKey,
    mode: SecurityMode,
    entries: usize,
    last_tag: Tag,
    broken: bool,
    anchor: Option<Anchor>,
}

struct Anchor {
    path: String,
    /// What the file holds, as far as this log knows.
    position: Position,
}

impl AuditLog {
    /// Opens the log at `path` and verifies all of it with `key`. A file that
    /// doesn't exist is created by the first `record`. In production mode it is
    /// an error if the file can't be restricted to its owner.
    pub fn open(path: &str, key: AuditKey, mode: SecurityMode) -> Result<Self, AuditError> {
        let Position { entries, last_tag } = read_or_empty(path, &key)?.complete()?;
        Ok(Self {
            path: path.to_string(),
            key,
            mode,
            entries,
            last_tag,
            broken: false,
            anchor: None,
        })
    }

    /// Like `open`, and also compares the log with the anchor at `anchor_path`,
    /// which `record` then keeps up to date. The anchor must exist: see
    /// `init_anchor`. Changes neither file.
    pub fn open_anchored(
        path: &str,
        anchor_path: &str,
        key: AuditKey,
        mode: SecurityMode,
    ) -> Result<Self, AuditError> {
        let (log, position) = compare(path, anchor_path, &key)?;
        let anchor = Some(Anchor {
            path: anchor_path.to_string(),
            position,
        });
        Ok(Self {
            path: path.to_string(),
            key,
            mode,
            entries: log.entries,
            last_tag: log.last_tag,
            broken: false,
            anchor,
        })
    }

    /// Appends one entry and waits until it is on disk, and in the anchor if
    /// there is one. If only the anchor can't be written, the entry stays in
    /// the log, and the next call tries the anchor again before anything else.
    pub fn record(&mut self, action: &str, detail: &str) -> Result<(), AuditError> {
        // Anything written after half a line would make both unreadable.
        if self.broken {
            return Err(AuditError::Broken);
        }
        self.update_anchor()?;
        let mut entry = AuditEntry {
            version: FORMAT_VERSION,
            timestamp_ms: now_ms(),
            action: action.to_string(),
            detail: detail.to_string(),
            tag: String::new(),
        };
        let tag: Tag = self
            .key
            .mac(&entry, &self.last_tag)
            .finalize()
            .into_bytes()
            .into();
        entry.tag = tag_to_hex(&tag);
        let line = serde_json::to_string(&entry).map_err(std::io::Error::from)? + "\n";

        // A log that already has entries must not silently start over.
        let mut file = std::fs::OpenOptions::new()
            .create(self.entries == 0)
            .append(true)
            .open(&self.path)?;
        restrict_for(self.mode, &self.path)?;
        if let Err(e) = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_data())
        {
            self.broken = true;
            return Err(e.into());
        }

        self.entries += 1;
        self.last_tag = tag;
        self.update_anchor()
    }

    /// Brings the anchor up to the log's last entry, unless it is there already.
    fn update_anchor(&mut self) -> Result<(), AuditError> {
        let current = Position {
            entries: self.entries,
            last_tag: self.last_tag,
        };
        let Some(anchor) = self.anchor.as_mut().filter(|a| a.position != current) else {
            return Ok(());
        };
        // It may already hold the new position, if only flushing it failed. A
        // missing one isn't recreated: its disk may just not be mounted.
        let found = anchor::read(&anchor.path, &self.key)?;
        if found != anchor.position && found != current {
            return Err(AuditError::AnchorChanged);
        }
        anchor::write(&anchor.path, &current, &self.key, self.mode)?;
        anchor.position = current;
        Ok(())
    }
}

/// The entries of a log whose tags are all right.
#[derive(Default)]
struct Chain {
    tags: Vec<Tag>,
    /// The file goes on after them with a line that has no end.
    incomplete: bool,
}

impl Chain {
    fn position(&self) -> Position {
        Position {
            entries: self.tags.len(),
            last_tag: self.tags.last().copied().unwrap_or(NO_TAG),
        }
    }

    fn complete(&self) -> Result<Position, AuditError> {
        if self.incomplete {
            return Err(AuditError::Incomplete);
        }
        Ok(self.position())
    }
}

fn read_or_empty(path: &str, key: &AuditKey) -> Result<Chain, AuditError> {
    match read_chain(path, key) {
        Err(AuditError::Io(e)) if e.kind() == ErrorKind::NotFound => Ok(Chain::default()),
        result => result,
    }
}

fn read_chain(path: &str, key: &AuditKey) -> Result<Chain, AuditError> {
    let text = std::fs::read_to_string(path)?;
    let mut chain = Chain::default();
    for line in text.split_inclusive('\n') {
        let Position {
            entries: count,
            last_tag: prev,
        } = chain.position();
        let number = count + 1;
        let Some(line) = line.strip_suffix('\n') else {
            chain.incomplete = true;
            break;
        };
        let entry: AuditEntry =
            serde_json::from_str(line).map_err(|_| {
                match serde_json::from_str::<serde_json::Value>(line) {
                    Ok(old) if old.get("version").is_none() && old.get("entry_hash").is_some() => {
                        AuditError::OldFormat
                    }
                    _ => AuditError::Malformed(number),
                }
            })?;
        let altered = if count == 0 {
            AuditError::WrongKey
        } else {
            AuditError::Altered(number)
        };
        // The tag covers the values. Comparing the text as well leaves no room
        // for extra fields or other spellings of the same entry.
        let same_text = serde_json::to_string(&entry).is_ok_and(|written| written == line);
        let Some(tag) =
            tag_from_hex(&entry.tag).filter(|_| same_text && entry.version == FORMAT_VERSION)
        else {
            return Err(altered);
        };
        // Compares in constant time.
        if key.mac(&entry, &prev).verify_slice(&tag).is_err() {
            return Err(altered);
        }
        chain.tags.push(tag);
    }
    Ok(chain)
}

/// Verifies the log on its own and then against its anchor. Returns how far
/// each of them has got; the log may be one entry ahead.
fn compare(
    path: &str,
    anchor_path: &str,
    key: &AuditKey,
) -> Result<(Position, Position), AuditError> {
    if path == anchor_path {
        return Err(AuditError::AnchorIsLog);
    }
    let anchor = anchor::read(anchor_path, key);
    // An error in the log itself says more, for instance that the key is wrong.
    let (chain, missing) = match read_chain(path, key) {
        Err(AuditError::Io(e)) if e.kind() == ErrorKind::NotFound => (Chain::default(), true),
        result => (result?, false),
    };
    let anchor = anchor?;
    let (found, anchored) = (chain.tags.len(), anchor.entries);
    if missing && anchored > 0 {
        return Err(AuditError::LogMissing(anchored));
    }
    if found < anchored {
        return Err(AuditError::Truncated { found, anchored });
    }
    if anchored > 0 && chain.tags[anchored - 1] != anchor.last_tag {
        return Err(AuditError::Diverged(anchored));
    }
    let log = chain.complete()?;
    if found > anchored + 1 {
        return Err(AuditError::AnchorBehind { found, anchored });
    }
    Ok((log, anchor))
}

/// Verifies the whole log with `key`, and returns how many entries it has.
pub fn verify_log(path: &str, key: &AuditKey) -> Result<usize, AuditError> {
    Ok(read_chain(path, key)?.complete()?.entries)
}

/// How many entries a log has, and how many of them its anchor counts: all, or
/// all but the last if the anchor couldn't be updated after that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchoredEntries {
    pub log: usize,
    pub anchor: usize,
}

/// Like `verify_log`, and also compares the log with its anchor. A log that
/// doesn't exist is all right as long as the anchor counts no entries. Don't
/// use it while a server is writing: the files are not read at the same moment.
pub fn verify_anchored_log(
    path: &str,
    anchor_path: &str,
    key: &AuditKey,
) -> Result<AnchoredEntries, AuditError> {
    let (log, anchor) = compare(path, anchor_path, key)?;
    Ok(AnchoredEntries {
        log: log.entries,
        anchor: anchor.entries,
    })
}

/// Makes the anchor for a log that has none, and returns how many entries it
/// counts: 0 if there is no log yet. This trusts the log as it is now, so it is
/// for the operator to call, never as a reaction to `AnchorMissing`.
pub fn init_anchor(
    path: &str,
    anchor_path: &str,
    key: &AuditKey,
    mode: SecurityMode,
) -> Result<usize, AuditError> {
    if path == anchor_path {
        return Err(AuditError::AnchorIsLog);
    }
    if anchor::exists(anchor_path)? {
        return Err(AuditError::AnchorExists);
    }
    let position = read_or_empty(path, key)?.complete()?;
    anchor::write(anchor_path, &position, key, mode)?;
    Ok(position.entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn key() -> AuditKey {
        AuditKey::from_hex(KEY).unwrap()
    }

    fn other_key() -> AuditKey {
        AuditKey::from_hex(&AuditKey::generate_hex()).unwrap()
    }

    /// A path of its own for every test; the file is removed at the end.
    struct TestLog(String);

    /// A separate file whose lifetime follows the test.
    struct TestAnchor(String);

    impl TestAnchor {
        fn new(log: &TestLog, name: &str) -> Self {
            let path = format!("{}.anchor_{name}", log.0);
            std::fs::remove_file(&path).ok();
            Self(path)
        }
    }

    impl Drop for TestAnchor {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).ok();
            std::fs::remove_file(format!("{}.tmp", self.0)).ok();
        }
    }

    impl TestLog {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "heip_secure_test_audit_{}_{name}.log",
                std::process::id()
            ));
            std::fs::remove_file(&path).ok();
            Self(path.to_str().unwrap().to_string())
        }

        fn with_entries(name: &str, key: AuditKey) -> Self {
            let log = Self::new(name);
            let mut writer = AuditLog::open(&log.0, key, SecurityMode::Production).unwrap();
            for (action, detail) in [
                ("key_gen", "context 1"),
                ("decrypt", "ciphertext 5"),
                ("project_unlock", "project 'demo'"),
            ] {
                writer.record(action, detail).unwrap();
            }
            log
        }

        fn lines(&self) -> Vec<String> {
            std::fs::read_to_string(&self.0)
                .unwrap()
                .lines()
                .map(String::from)
                .collect()
        }

        /// What verification says once the file holds `lines`. Opening the log
        /// has to refuse it as well, and leave the file alone.
        fn after_writing(&self, lines: &[String]) -> Result<usize, AuditError> {
            self.after_writing_text(
                &lines
                    .iter()
                    .map(|line| format!("{line}\n"))
                    .collect::<String>(),
            )
        }

        fn after_writing_text(&self, text: &str) -> Result<usize, AuditError> {
            std::fs::write(&self.0, text).unwrap();
            let result = verify_log(&self.0, &key());
            assert_eq!(
                AuditLog::open(&self.0, key(), SecurityMode::Demo).is_ok(),
                result.is_ok()
            );
            assert_eq!(std::fs::read_to_string(&self.0).unwrap(), text);
            result
        }
    }

    impl Drop for TestLog {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).ok();
        }
    }

    #[test]
    fn a_reopened_log_continues_its_chain() {
        let log = TestLog::with_entries("reopen", key());
        assert_eq!(verify_log(&log.0, &key()).unwrap(), 3);
        assert!(crate::permissions::is_restricted_to_owner(&log.0).unwrap());
        AuditLog::open(&log.0, key(), SecurityMode::Demo)
            .unwrap()
            .record("decrypt", "ciphertext 6")
            .unwrap();
        assert_eq!(verify_log(&log.0, &key()).unwrap(), 4);
    }

    // Computed with Python's hmac module.
    #[test]
    fn tags_match_a_known_answer() {
        let mut entry = AuditEntry {
            version: 2,
            timestamp_ms: 1_700_000_000_123,
            action: "key_gen".to_string(),
            detail: "context 1".to_string(),
            tag: String::new(),
        };
        let first: Tag = key().mac(&entry, &NO_TAG).finalize().into_bytes().into();
        assert_eq!(
            tag_to_hex(&first),
            "2822c54862b81024cde91dee0d10008ed7e1c684dbd9a324eb9d884ea868dcbe"
        );
        entry.action = "decrypt".to_string();
        let second: Tag = key().mac(&entry, &first).finalize().into_bytes().into();
        assert_eq!(
            tag_to_hex(&second),
            "ab4fa056f3ee4d905deac6d9c4b9b4b98741ea61037d256b8b4e0fee72a7eb75"
        );
        assert_eq!(
            tag_from_hex("ab4fa056f3ee4d905deac6d9c4b9b4b98741ea61037d256b8b4e0fee72a7eb75"),
            Some(second)
        );
    }

    #[test]
    fn field_borders_are_part_of_the_tag() {
        let entry = |action: &str, detail: &str| AuditEntry {
            version: 2,
            timestamp_ms: 1,
            action: action.to_string(),
            detail: detail.to_string(),
            tag: String::new(),
        };
        let tag = |entry: AuditEntry| {
            tag_to_hex(&key().mac(&entry, &NO_TAG).finalize().into_bytes().into())
        };
        assert_ne!(tag(entry("ab", "c")), tag(entry("a", "bc")));
    }

    #[test]
    fn edits_are_detected() {
        let log = TestLog::with_entries("edit", key());
        let original = log.lines();
        for (from, to) in [
            ("ciphertext 5", "ciphertext 6"),
            ("decrypt", "encrypt"),
            ("\"version\":2", "\"version\":3"),
            ("{", "{\"note\":1,"),
            ("{", "{ "),
        ] {
            let mut lines = original.clone();
            lines[1] = lines[1].replacen(from, to, 1);
            assert_ne!(lines, original);
            assert!(
                matches!(log.after_writing(&lines), Err(AuditError::Altered(2))),
                "{from} -> {to}"
            );
        }
        assert_eq!(log.after_writing(&original).unwrap(), 3);
    }

    #[test]
    fn reordered_removed_and_repeated_entries_are_detected() {
        let log = TestLog::with_entries("order", key());
        let l = log.lines();
        let pick = |order: &[usize]| order.iter().map(|&i| l[i].clone()).collect::<Vec<_>>();
        assert!(matches!(
            log.after_writing(&pick(&[0, 2, 1])),
            Err(AuditError::Altered(2))
        ));
        assert!(matches!(
            log.after_writing(&pick(&[0, 2])),
            Err(AuditError::Altered(2))
        ));
        assert!(matches!(
            log.after_writing(&pick(&[0, 1, 1, 2])),
            Err(AuditError::Altered(3))
        ));
        assert!(matches!(
            log.after_writing(&pick(&[1, 2])),
            Err(AuditError::WrongKey)
        ));
    }

    // The documented limit, so that nobody mistakes it for a guarantee.
    #[test]
    fn entries_cut_off_the_end_are_not_detected() {
        let log = TestLog::with_entries("cut", key());
        assert_eq!(log.after_writing(&log.lines()[..2]).unwrap(), 2);
    }

    #[test]
    fn an_anchor_detects_a_cut_off_log_and_a_missing_log() {
        let log = TestLog::with_entries("anchored_cut", key());
        let anchor = TestAnchor::new(&log, "cut");
        let original = log.lines();
        assert_eq!(
            init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap(),
            3
        );

        std::fs::write(
            &log.0,
            original[..2]
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
        )
        .unwrap();
        assert!(matches!(
            verify_anchored_log(&log.0, &anchor.0, &key()),
            Err(AuditError::Truncated {
                found: 2,
                anchored: 3
            })
        ));

        std::fs::remove_file(&log.0).unwrap();
        assert!(matches!(
            verify_anchored_log(&log.0, &anchor.0, &key()),
            Err(AuditError::LogMissing(3))
        ));

        std::fs::write(
            &log.0,
            original
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
        )
        .unwrap();
        assert_eq!(
            verify_anchored_log(&log.0, &anchor.0, &key()).unwrap(),
            AnchoredEntries { log: 3, anchor: 3 }
        );
    }

    #[test]
    fn an_anchor_rejects_a_different_valid_log_at_the_same_length() {
        let log = TestLog::with_entries("anchored_original", key());
        let other = TestLog::with_entries("anchored_other", key());
        let anchor = TestAnchor::new(&log, "diverged");
        assert_eq!(
            init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap(),
            3
        );

        let mut other_lines = other.lines();
        let mut entry: AuditEntry = serde_json::from_str(&other_lines[1]).unwrap();
        entry.detail.push_str(" changed");
        let first: AuditEntry = serde_json::from_str(&other_lines[0]).unwrap();
        let previous = tag_from_hex(&first.tag).unwrap();
        entry.tag = tag_to_hex(&key().mac(&entry, &previous).finalize().into_bytes().into());
        other_lines[1] = serde_json::to_string(&entry).unwrap();
        let second_tag = tag_from_hex(&entry.tag).unwrap();
        let mut last: AuditEntry = serde_json::from_str(&other_lines[2]).unwrap();
        last.tag = tag_to_hex(&key().mac(&last, &second_tag).finalize().into_bytes().into());
        other_lines[2] = serde_json::to_string(&last).unwrap();
        std::fs::write(
            &other.0,
            other_lines
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
        )
        .unwrap();
        std::fs::copy(&other.0, &log.0).unwrap();

        assert!(matches!(
            verify_anchored_log(&log.0, &anchor.0, &key()),
            Err(AuditError::Diverged(3))
        ));
    }

    #[test]
    fn a_crash_left_one_entry_ahead_is_accepted_and_caught_up() {
        let log = TestLog::with_entries("anchored_crash", key());
        let anchor = TestAnchor::new(&log, "crash");
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();

        // Model a process stopping after the durable log append but before
        // replacing the anchor.
        AuditLog::open(&log.0, key(), SecurityMode::Demo)
            .unwrap()
            .record("decrypt", "ciphertext 6")
            .unwrap();
        assert_eq!(
            verify_anchored_log(&log.0, &anchor.0, &key()).unwrap(),
            AnchoredEntries { log: 4, anchor: 3 }
        );

        AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Demo)
            .unwrap()
            .record("decrypt", "ciphertext 7")
            .unwrap();
        assert_eq!(
            verify_anchored_log(&log.0, &anchor.0, &key()).unwrap(),
            AnchoredEntries { log: 5, anchor: 5 }
        );
    }

    #[test]
    fn a_chain_made_with_another_key_is_rejected() {
        let forged = TestLog::with_entries("forged", other_key());
        assert!(matches!(
            verify_log(&forged.0, &key()),
            Err(AuditError::WrongKey)
        ));

        // Also when it only replaces the end of a genuine log.
        let log = TestLog::with_entries("spliced", key());
        let mut lines = log.lines();
        let first_tag = verify_log(&log.0, &key())
            .map(|_| serde_json::from_str::<AuditEntry>(&lines[0]).unwrap().tag)
            .unwrap();
        let mut entry: AuditEntry = serde_json::from_str(&lines[1]).unwrap();
        entry.detail = "nothing to see".to_string();
        entry.tag = tag_to_hex(
            &other_key()
                .mac(&entry, &tag_from_hex(&first_tag).unwrap())
                .finalize()
                .into_bytes()
                .into(),
        );
        lines[1] = serde_json::to_string(&entry).unwrap();
        assert!(matches!(
            log.after_writing(&lines),
            Err(AuditError::Altered(2))
        ));
    }

    #[test]
    fn old_logs_are_refused_and_kept() {
        let log = TestLog::new("old");
        let old = r#"{"timestamp_ms":1,"action":"key_gen","detail":"context 1","prev_hash":0,"entry_hash":12345}"#;
        assert!(matches!(
            log.after_writing(&[old.to_string()]),
            Err(AuditError::OldFormat)
        ));
    }

    #[test]
    fn incomplete_and_foreign_lines_are_refused() {
        let log = TestLog::with_entries("torn", key());
        let text = std::fs::read_to_string(&log.0).unwrap();
        for missing in [1, 2, 40] {
            assert!(
                matches!(
                    log.after_writing_text(&text[..text.len() - missing]),
                    Err(AuditError::Incomplete)
                ),
                "{missing} bytes missing"
            );
        }
        assert!(matches!(
            log.after_writing_text(&format!("{text}not an entry\n")),
            Err(AuditError::Malformed(4))
        ));
        assert!(matches!(
            log.after_writing_text(&format!("{text}\n")),
            Err(AuditError::Malformed(4))
        ));
    }

    #[test]
    fn a_log_that_disappears_is_not_started_over() {
        let log = TestLog::new("gone");
        let mut writer = AuditLog::open(&log.0, key(), SecurityMode::Demo).unwrap();
        writer.record("key_gen", "context 1").unwrap();
        std::fs::remove_file(&log.0).unwrap();
        assert!(matches!(
            writer.record("decrypt", "ciphertext 5"),
            Err(AuditError::Io(_))
        ));
        assert!(!std::path::Path::new(&log.0).exists());
    }

    #[test]
    fn unsuitable_keys_are_refused_without_showing_them() {
        let not_hex = "secret_z".repeat(8);
        for bad in ["", &KEY[2..], &KEY[1..], &not_hex, &format!("{KEY}0")] {
            let error = AuditKey::from_hex(bad).unwrap_err();
            assert!(matches!(error, AuditError::InvalidKey));
            assert!(bad.is_empty() || !format!("{error} {error:?}").contains(bad));
        }
        assert_eq!(format!("{:?}", key()), "AuditKey(<redacted>)");
        assert_eq!(key().0.as_slice(), (0..32).collect::<Vec<u8>>());
        assert_ne!(AuditKey::generate_hex(), AuditKey::generate_hex());
    }

    #[test]
    fn an_anchor_more_than_one_entry_behind_is_refused() {
        let log = TestLog::with_entries("anchored_behind", key());
        let anchor = TestAnchor::new(&log, "behind");
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();
        let mut writer = AuditLog::open(&log.0, key(), SecurityMode::Demo).unwrap();
        writer.record("decrypt", "ciphertext 6").unwrap();
        writer.record("decrypt", "ciphertext 7").unwrap();
        assert!(matches!(
            verify_anchored_log(&log.0, &anchor.0, &key()),
            Err(AuditError::AnchorBehind {
                found: 5,
                anchored: 3
            })
        ));
        assert!(matches!(
            AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Demo),
            Err(AuditError::AnchorBehind { .. })
        ));
    }

    #[test]
    fn a_missing_anchor_is_refused_and_never_made_by_itself() {
        let log = TestLog::with_entries("anchored_missing", key());
        let anchor = TestAnchor::new(&log, "missing");
        let refused = || {
            assert!(matches!(
                verify_anchored_log(&log.0, &anchor.0, &key()),
                Err(AuditError::AnchorMissing)
            ));
            assert!(matches!(
                AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Demo),
                Err(AuditError::AnchorMissing)
            ));
            assert!(!std::path::Path::new(&anchor.0).exists());
        };
        refused();
        std::fs::remove_file(&log.0).unwrap();
        refused();

        // Not while the log is in use either.
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();
        let mut writer =
            AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Demo).unwrap();
        writer.record("key_gen", "context 1").unwrap();
        std::fs::remove_file(&anchor.0).unwrap();
        assert!(matches!(
            writer.record("decrypt", "ciphertext 5"),
            Err(AuditError::AnchorMissing)
        ));
        assert!(matches!(
            writer.record("decrypt", "ciphertext 5"),
            Err(AuditError::AnchorMissing)
        ));
        assert_eq!(log.lines().len(), 2);
        refused();
    }

    #[test]
    fn an_invalid_anchor_is_refused() {
        let log = TestLog::with_entries("anchored_invalid", key());
        let anchor = TestAnchor::new(&log, "invalid");
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();
        let good = std::fs::read_to_string(&anchor.0).unwrap();
        let last_tag = tag_to_hex(
            &AuditLog::open(&log.0, key(), SecurityMode::Demo)
                .unwrap()
                .last_tag,
        );
        let forged = Position {
            entries: 2,
            last_tag: NO_TAG,
        };
        let other = TestAnchor::new(&log, "other_key");
        anchor::write(&other.0, &forged, &other_key(), SecurityMode::Demo).unwrap();
        for bad in [
            String::new(),
            "nonsense".to_string(),
            good.replace("\"entries\":3", "\"entries\":2"),
            good.replace("\"version\":1", "\"version\":2"),
            good.replace(&last_tag, &tag_to_hex(&NO_TAG)),
            good.replace('{', "{ "),
            good.trim_end().to_string(),
            std::fs::read_to_string(&other.0).unwrap(),
        ] {
            assert_ne!(bad, good);
            std::fs::write(&anchor.0, &bad).unwrap();
            assert!(
                matches!(
                    verify_anchored_log(&log.0, &anchor.0, &key()),
                    Err(AuditError::AnchorInvalid)
                ),
                "{bad}"
            );
            assert!(
                matches!(
                    AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Demo),
                    Err(AuditError::AnchorInvalid)
                ),
                "{bad}"
            );
        }
        std::fs::write(&anchor.0, &good).unwrap();
        verify_anchored_log(&log.0, &anchor.0, &key()).unwrap();
        // With the wrong key both files are wrong; the log's error says so.
        assert!(matches!(
            verify_anchored_log(&log.0, &anchor.0, &other_key()),
            Err(AuditError::WrongKey)
        ));
    }

    // Computed with Python's hmac module.
    #[test]
    fn the_anchor_matches_a_known_answer() {
        let log = TestLog::new("anchor_format");
        let anchor = TestAnchor::new(&log, "format");
        let last_tag = "ab4fa056f3ee4d905deac6d9c4b9b4b98741ea61037d256b8b4e0fee72a7eb75";
        let position = Position {
            entries: 2,
            last_tag: tag_from_hex(last_tag).unwrap(),
        };
        anchor::write(&anchor.0, &position, &key(), SecurityMode::Production).unwrap();
        let tag = "221b72c13e72d19927b356f7691cc63c7ae3ef41a51c8cb267a1505b3ac78393";
        let expected = format!(
            "{{\"version\":1,\"entries\":2,\"last_tag\":\"{last_tag}\",\"tag\":\"{tag}\"}}\n"
        );
        assert_eq!(std::fs::read_to_string(&anchor.0).unwrap(), expected);
        assert_eq!(anchor::read(&anchor.0, &key()).unwrap(), position);
        assert!(crate::permissions::is_restricted_to_owner(&anchor.0).unwrap());
    }

    #[test]
    fn an_anchor_is_only_made_for_a_sound_log_and_never_replaced() {
        let log = TestLog::with_entries("anchored_init", key());
        let anchor = TestAnchor::new(&log, "init");
        let init = || init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo);
        assert!(matches!(
            init_anchor(&log.0, &log.0, &key(), SecurityMode::Demo),
            Err(AuditError::AnchorIsLog)
        ));
        assert!(matches!(
            verify_anchored_log(&log.0, &log.0, &key()),
            Err(AuditError::AnchorIsLog)
        ));

        let text = std::fs::read_to_string(&log.0).unwrap();
        std::fs::write(&log.0, text.replace("ciphertext 5", "ciphertext 6")).unwrap();
        assert!(matches!(init(), Err(AuditError::Altered(2))));
        std::fs::write(&log.0, &text[..text.len() - 1]).unwrap();
        assert!(matches!(init(), Err(AuditError::Incomplete)));
        assert!(!std::path::Path::new(&anchor.0).exists());

        std::fs::write(&log.0, &text).unwrap();
        assert_eq!(init().unwrap(), 3);
        assert!(matches!(init(), Err(AuditError::AnchorExists)));
    }

    #[test]
    fn a_new_log_can_start_with_an_anchor() {
        let log = TestLog::new("anchored_new");
        let anchor = TestAnchor::new(&log, "new");
        assert_eq!(
            init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap(),
            0
        );
        assert_eq!(
            verify_anchored_log(&log.0, &anchor.0, &key()).unwrap(),
            AnchoredEntries { log: 0, anchor: 0 }
        );
        let mut writer =
            AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Production).unwrap();
        for count in 1..=3 {
            writer.record("decrypt", "ciphertext 5").unwrap();
            assert_eq!(
                verify_anchored_log(&log.0, &anchor.0, &key()).unwrap(),
                AnchoredEntries {
                    log: count,
                    anchor: count
                }
            );
        }
        // The log itself is an ordinary one.
        assert_eq!(verify_log(&log.0, &key()).unwrap(), 3);
        assert!(!std::path::Path::new(&format!("{}.tmp", anchor.0)).exists());
    }

    #[test]
    fn an_anchor_tells_a_cut_line_from_an_interrupted_one() {
        let log = TestLog::with_entries("anchored_torn", key());
        let anchor = TestAnchor::new(&log, "torn");
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();
        let text = std::fs::read_to_string(&log.0).unwrap();
        std::fs::write(&log.0, &text[..text.len() - 10]).unwrap();
        assert!(matches!(
            verify_anchored_log(&log.0, &anchor.0, &key()),
            Err(AuditError::Truncated {
                found: 2,
                anchored: 3
            })
        ));
        std::fs::write(&log.0, format!("{text}{{\"version\":2,")).unwrap();
        assert!(matches!(
            verify_anchored_log(&log.0, &anchor.0, &key()),
            Err(AuditError::Incomplete)
        ));
    }

    #[test]
    fn nothing_more_is_logged_until_the_anchor_can_be_written() {
        let log = TestLog::with_entries("anchored_failure", key());
        let anchor = TestAnchor::new(&log, "failure");
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();
        let mut writer =
            AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Demo).unwrap();

        // A folder in place of the temporary file makes every write fail.
        let blocker = format!("{}.tmp", anchor.0);
        std::fs::create_dir(&blocker).unwrap();
        for _ in 0..3 {
            assert!(matches!(
                writer.record("decrypt", "ciphertext 6"),
                Err(AuditError::Anchor(_))
            ));
            assert_eq!(
                verify_anchored_log(&log.0, &anchor.0, &key()).unwrap(),
                AnchoredEntries { log: 4, anchor: 3 }
            );
        }
        std::fs::remove_dir(&blocker).unwrap();
        // What a crash leaves of a temporary file doesn't matter.
        std::fs::write(&blocker, "half an anch").unwrap();
        writer.record("decrypt", "ciphertext 7").unwrap();
        assert_eq!(
            verify_anchored_log(&log.0, &anchor.0, &key()).unwrap(),
            AnchoredEntries { log: 5, anchor: 5 }
        );
    }

    #[test]
    fn an_anchor_changed_while_in_use_is_reported() {
        let log = TestLog::with_entries("anchored_changed", key());
        let anchor = TestAnchor::new(&log, "changed");
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();
        let old = std::fs::read(&anchor.0).unwrap();
        let mut writer =
            AuditLog::open_anchored(&log.0, &anchor.0, key(), SecurityMode::Demo).unwrap();
        writer.record("decrypt", "ciphertext 6").unwrap();
        std::fs::write(&anchor.0, old).unwrap();
        assert!(matches!(
            writer.record("decrypt", "ciphertext 7"),
            Err(AuditError::AnchorChanged)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn an_anchor_that_is_a_link_is_refused() {
        let log = TestLog::with_entries("anchored_link", key());
        let (anchor, link) = (
            TestAnchor::new(&log, "target"),
            TestAnchor::new(&log, "link"),
        );
        init_anchor(&log.0, &anchor.0, &key(), SecurityMode::Demo).unwrap();
        std::os::unix::fs::symlink(&anchor.0, &link.0).unwrap();
        assert!(matches!(
            verify_anchored_log(&log.0, &link.0, &key()),
            Err(AuditError::Anchor(_))
        ));
        assert!(matches!(
            init_anchor(&log.0, &link.0, &key(), SecurityMode::Demo),
            Err(AuditError::AnchorExists)
        ));
    }

    #[test]
    fn without_an_anchor_there_is_only_the_log_in_its_old_form() {
        let folder =
            std::env::temp_dir().join(format!("heip_secure_test_no_anchor_{}", std::process::id()));
        std::fs::remove_dir_all(&folder).ok();
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("audit.log");
        let path = path.to_str().unwrap();
        // Written before anchors existed; the tags are those of the known answer.
        let old = concat!(
            r#"{"version":2,"timestamp_ms":1700000000123,"action":"key_gen","detail":"context 1","tag":"2822c54862b81024cde91dee0d10008ed7e1c684dbd9a324eb9d884ea868dcbe"}"#,
            "\n",
            r#"{"version":2,"timestamp_ms":1700000000123,"action":"decrypt","detail":"context 1","tag":"ab4fa056f3ee4d905deac6d9c4b9b4b98741ea61037d256b8b4e0fee72a7eb75"}"#,
            "\n"
        );
        std::fs::write(path, old).unwrap();
        AuditLog::open(path, key(), SecurityMode::Demo)
            .unwrap()
            .record("decrypt", "ciphertext 6")
            .unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        let new: serde_json::Value = serde_json::from_str(text.strip_prefix(old).unwrap()).unwrap();
        assert_eq!(new.as_object().unwrap().len(), 5);
        assert_eq!(verify_log(path, &key()).unwrap(), 3);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
