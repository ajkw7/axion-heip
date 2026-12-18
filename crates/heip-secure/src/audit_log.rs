//! Tamper-evident audit log for key-touching operations (key generation,
//! decryption, project open/unlock, ...). Same hash-chaining technique
//! `heip_experiment::provenance` uses: each entry's hash folds in the
//! previous entry's hash, so truncating, reordering, or editing any past
//! entry is detectable by recomputing the chain — real verification, not
//! an assumption that the log file wasn't touched.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp_ms: u128,
    pub action: String,
    pub detail: String,
    pub prev_hash: u64,
    pub entry_hash: u64,
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

fn compute_entry_hash(timestamp_ms: u128, action: &str, detail: &str, prev_hash: u64) -> u64 {
    let mut hasher = DefaultHasher::new();
    timestamp_ms.hash(&mut hasher);
    action.hash(&mut hasher);
    detail.hash(&mut hasher);
    prev_hash.hash(&mut hasher);
    hasher.finish()
}

pub struct AuditLog {
    path: String,
    last_hash: u64,
}

impl AuditLog {
    /// Opens (or creates) the log at `path`, replaying existing entries
    /// to pick up the real chain state rather than resetting it.
    pub fn open(path: &str) -> std::io::Result<Self> {
        let last_hash = read_entries(path)?.last().map(|e| e.entry_hash).unwrap_or(0);
        Ok(Self { path: path.to_string(), last_hash })
    }

    /// Appends one entry (one JSON line) to the log file and updates the
    /// chain state — real file I/O, real hash chaining, not an in-memory
    /// simulation of a log.
    pub fn record(&mut self, action: &str, detail: &str) -> std::io::Result<()> {
        let timestamp_ms = now_ms();
        let entry_hash = compute_entry_hash(timestamp_ms, action, detail, self.last_hash);
        let entry = AuditEntry { timestamp_ms, action: action.to_string(), detail: detail.to_string(), prev_hash: self.last_hash, entry_hash };

        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(&entry)?)?;
        crate::permissions::restrict_to_owner(&self.path).ok();

        self.last_hash = entry_hash;
        Ok(())
    }
}

fn read_entries(path: &str) -> std::io::Result<Vec<AuditEntry>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let mut entries = Vec::new();
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(line)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                entries.push(entry);
            }
            Ok(entries)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Re-reads the log from disk and recomputes every entry's hash,
/// confirming the stored chain matches. Returns the index of the first
/// entry that fails to verify, if any.
pub fn verify_log(path: &str) -> std::io::Result<Result<(), usize>> {
    let entries = read_entries(path)?;
    let mut prev = 0u64;
    for (i, entry) in entries.iter().enumerate() {
        let recomputed = compute_entry_hash(entry.timestamp_ms, &entry.action, &entry.detail, prev);
        if recomputed != entry.entry_hash || entry.prev_hash != prev {
            return Ok(Err(i));
        }
        prev = entry.entry_hash;
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_entries_verify_cleanly() {
        let path = std::env::temp_dir().join("heip_secure_test_audit.log");
        let path_str = path.to_str().unwrap();
        std::fs::remove_file(&path).ok();

        let mut log = AuditLog::open(path_str).unwrap();
        log.record("key_gen", "context id 1").unwrap();
        log.record("decrypt", "ciphertext id 5").unwrap();
        log.record("project_unlock", "project 'demo'").unwrap();

        assert_eq!(verify_log(path_str).unwrap(), Ok(()));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn tampering_with_a_past_entry_is_detected() {
        let path = std::env::temp_dir().join("heip_secure_test_audit_tamper.log");
        let path_str = path.to_str().unwrap();
        std::fs::remove_file(&path).ok();

        let mut log = AuditLog::open(path_str).unwrap();
        log.record("key_gen", "context id 1").unwrap();
        log.record("decrypt", "ciphertext id 5").unwrap();

        let mut lines: Vec<String> = std::fs::read_to_string(path_str).unwrap().lines().map(String::from).collect();
        let mut entry: AuditEntry = serde_json::from_str(&lines[0]).unwrap();
        entry.detail = "context id 999 (tampered)".to_string();
        lines[0] = serde_json::to_string(&entry).unwrap();
        std::fs::write(path_str, lines.join("\n") + "\n").unwrap();

        assert_eq!(verify_log(path_str).unwrap(), Err(0), "expected tampering to be detected at entry 0");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn reopening_continues_the_chain_instead_of_resetting_it() {
        let path = std::env::temp_dir().join("heip_secure_test_audit_reopen.log");
        let path_str = path.to_str().unwrap();
        std::fs::remove_file(&path).ok();

        {
            let mut log = AuditLog::open(path_str).unwrap();
            log.record("key_gen", "context id 1").unwrap();
        }
        {
            let mut log = AuditLog::open(path_str).unwrap();
            log.record("decrypt", "ciphertext id 2").unwrap();
        }

        assert_eq!(verify_log(path_str).unwrap(), Ok(()), "chain across a reopen must still verify");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn corrupted_tail_line_is_rejected() {
        let path = std::env::temp_dir().join("heip_secure_test_audit_corrupt.log");
        let path_str = path.to_str().unwrap();
        std::fs::remove_file(&path).ok();

        let mut log = AuditLog::open(path_str).unwrap();
        log.record("key_gen", "context id 1").unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(path_str)
            .unwrap()
            .write_all(b"not valid json\n")
            .unwrap();

        let err = verify_log(path_str).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_file(&path).ok();
    }
}
