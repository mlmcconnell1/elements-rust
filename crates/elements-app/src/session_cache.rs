//! Small bounded caches and snapshot-bound continuation claims for sessions.
//!
//! Session state is disposable. This module deliberately keeps the policy
//! explicit: callers choose entry and byte limits, and a snapshot transition
//! can invalidate all resident values without affecting authority artifacts.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// The exact structural authority selected when a session opened or refreshed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotBinding {
    pub snapshot_id: String,
    pub content_witness: String,
}

/// One immutable continuation claim. The token is an opaque encoding of this
/// data; callers must present the same operation and normalized request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContinuationClaim {
    pub operation_id: String,
    pub request_digest: String,
    pub snapshot_id: String,
    pub content_witness: String,
    pub result_witness: String,
    pub offset: usize,
}

const TOKEN_PREFIX: &str = "elements-session-page-v2.";

/// Encode a continuation without exposing fields that clients should parse.
///
/// # Errors
///
/// Returns an internal error if the claim cannot be serialized.
pub fn encode_continuation(claim: &ContinuationClaim) -> Result<String, MachineError> {
    let bytes = serde_json::to_vec(claim).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize continuation claim: {error}"),
            false,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(b"elements.session.continuation/1\0");
    digest.update(bytes.len().to_be_bytes());
    digest.update(&bytes);
    Ok(format!(
        "{TOKEN_PREFIX}{:x}.{}",
        digest.finalize(),
        hex_encode(&bytes)
    ))
}

/// Decode an opaque continuation claim.
///
/// # Errors
///
/// Returns an invalid-input error when the token is malformed or fails its
/// integrity check.
pub fn decode_continuation(token: &str) -> Result<ContinuationClaim, MachineError> {
    let payload = token
        .strip_prefix(TOKEN_PREFIX)
        .ok_or_else(|| invalid_continuation("continuation token is not a session token"))?;
    let (digest, encoded) = payload
        .split_once('.')
        .ok_or_else(|| invalid_continuation("continuation token is malformed"))?;
    let bytes = hex_decode(encoded)
        .ok_or_else(|| invalid_continuation("continuation token is malformed"))?;
    let mut expected = Sha256::new();
    expected.update(b"elements.session.continuation/1\0");
    expected.update(bytes.len().to_be_bytes());
    expected.update(&bytes);
    if digest != format!("{:x}", expected.finalize()) {
        return Err(invalid_continuation(
            "continuation token integrity check failed",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| invalid_continuation("continuation token payload is malformed"))
}

/// Digest the normalized request fields used to produce a page.
///
/// # Errors
///
/// Returns an internal error if the request cannot be serialized.
pub fn request_digest<T: Serialize>(request: &T) -> Result<String, MachineError> {
    let bytes = serde_json::to_vec(request).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize normalized continuation request: {error}"),
            false,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(b"elements.session.continuation-request/1\0");
    digest.update(bytes.len().to_be_bytes());
    digest.update(bytes);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

/// A byte- and entry-bounded least-recently-used cache.
#[derive(Debug)]
pub struct BoundedLruCache<T> {
    entries: BTreeMap<String, CacheEntry<T>>,
    order: VecDeque<String>,
    maximum_entries: usize,
    maximum_bytes: usize,
    resident_bytes: usize,
}

#[derive(Debug)]
struct CacheEntry<T> {
    value: T,
    bytes: usize,
}

impl<T> BoundedLruCache<T> {
    /// Construct a cache. Zero limits are accepted and mean caching is off.
    #[must_use]
    pub fn new(maximum_entries: usize, maximum_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            maximum_entries,
            maximum_bytes,
            resident_bytes: 0,
        }
    }

    /// Return the configured entry limit.
    #[must_use]
    pub const fn maximum_entries(&self) -> usize {
        self.maximum_entries
    }

    /// Return the configured byte limit.
    #[must_use]
    pub const fn maximum_bytes(&self) -> usize {
        self.maximum_bytes
    }

    /// Return the resident byte count.
    #[must_use]
    pub const fn resident_bytes(&self) -> usize {
        self.resident_bytes
    }

    /// Look up a value and promote it to most-recently-used.
    pub fn get(&mut self, key: &str) -> Option<&T> {
        if !self.entries.contains_key(key) {
            return None;
        }
        self.touch(key);
        self.entries.get(key).map(|entry| &entry.value)
    }

    /// Insert a value, evicting least-recently-used entries as needed.
    pub fn insert(&mut self, key: String, value: T, bytes: usize) -> bool {
        if self.maximum_entries == 0 || self.maximum_bytes == 0 || bytes > self.maximum_bytes {
            return false;
        }
        if let Some(previous) = self.entries.remove(&key) {
            self.resident_bytes = self.resident_bytes.saturating_sub(previous.bytes);
            self.remove_from_order(&key);
        }
        while self.entries.len() >= self.maximum_entries
            || self.resident_bytes.saturating_add(bytes) > self.maximum_bytes
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(previous) = self.entries.remove(&oldest) {
                self.resident_bytes = self.resident_bytes.saturating_sub(previous.bytes);
            }
        }
        self.resident_bytes = self.resident_bytes.saturating_add(bytes);
        self.order.push_back(key.clone());
        self.entries.insert(key, CacheEntry { value, bytes });
        true
    }

    /// Remove all values, normally at a session revision transition.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.resident_bytes = 0;
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn touch(&mut self, key: &str) {
        self.remove_from_order(key);
        self.order.push_back(key.to_owned());
    }

    fn remove_from_order(&mut self, key: &str) {
        if let Some(index) = self.order.iter().position(|candidate| candidate == key) {
            self.order.remove(index);
        }
    }
}

fn invalid_continuation(message: &str) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, true)
        .with_detail("error_code", "continuation_invalid")
        .with_detail("code", "STRUCTURAL_CONTINUATION_INVALID")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?))
        .collect()
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_enforces_entries_bytes_and_promotes_hits() {
        let mut cache = BoundedLruCache::new(2, 6);
        assert!(cache.insert("a".into(), "aa", 2));
        assert!(cache.insert("b".into(), "bb", 2));
        assert_eq!(cache.get("a"), Some(&"aa"));
        assert!(cache.insert("c".into(), "ccc", 3));
        assert!(cache.get("a").is_some());
        assert!(cache.get("b").is_none());
        assert_eq!(cache.resident_bytes(), 5);
        assert!(!cache.insert("too-large".into(), "xxxxxxx", 7));
    }

    #[test]
    fn continuation_claims_are_opaque_and_tamper_evident() {
        let claim = ContinuationClaim {
            operation_id: "structural.search".into(),
            request_digest: "sha256:request".into(),
            snapshot_id: "snapshot:one".into(),
            content_witness: "sha256:content".into(),
            result_witness: "sha256:result".into(),
            offset: 4,
        };
        let token = encode_continuation(&claim).unwrap();
        assert!(token.starts_with(TOKEN_PREFIX));
        assert!(!token.contains("structural.search"));
        assert_eq!(decode_continuation(&token).unwrap(), claim);
        let mut tampered = token;
        tampered.push('0');
        assert!(decode_continuation(&tampered).is_err());
    }
}
