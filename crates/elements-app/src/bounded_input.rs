//! Bounded byte input for request bodies and other explicitly limited inputs.

use std::{
    fs,
    io::{self, Read},
    path::Path,
};

use crate::{ErrorKind, MachineError};

/// Stable machine-readable detail for an input that exceeds its limit.
pub const INPUT_TOO_LARGE_CODE: &str = "input_too_large";

const READ_CHUNK_BYTES: usize = 8 * 1024;

/// Read a stream without retaining more than `maximum_bytes` plus one byte.
///
/// The extra byte distinguishes an input exactly at the limit from an input
/// that exceeds it. The reader is not required to be seekable.
///
/// # Errors
///
/// Returns an `invalid_input` error for an oversized stream and an `internal`
/// error for other I/O failures.
pub fn read<R: Read>(mut reader: R, maximum_bytes: usize) -> Result<Vec<u8>, MachineError> {
    let mut bytes = Vec::with_capacity(maximum_bytes.min(READ_CHUNK_BYTES));
    let mut chunk = [0_u8; READ_CHUNK_BYTES];

    loop {
        let remaining = maximum_bytes.saturating_sub(bytes.len());
        let read_bytes = if remaining == 0 {
            1
        } else {
            remaining.min(READ_CHUNK_BYTES)
        };
        let count = reader
            .read(&mut chunk[..read_bytes])
            .map_err(|error| io_error(None, &error))?;

        if count == 0 {
            return Ok(bytes);
        }
        if remaining == 0 {
            return Err(input_too_large(
                maximum_bytes,
                maximum_bytes_as_u64(maximum_bytes).saturating_add(1),
            ));
        }

        bytes.extend_from_slice(&chunk[..count]);
    }
}

/// Open and read one path, checking regular-file metadata before reading.
///
/// Regular files that are already known to exceed the limit are rejected
/// before their contents are allocated. Other file types use the same capped
/// streaming path as [`read`].
///
/// # Errors
///
/// Returns `not_found` when the path cannot be found, `invalid_input` for an
/// oversized input, and `internal` for other opening, metadata, or read
/// failures.
pub fn read_file(path: impl AsRef<Path>, maximum_bytes: usize) -> Result<Vec<u8>, MachineError> {
    let path = path.as_ref();
    let file = fs::File::open(path).map_err(|error| io_error(Some(path), &error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error(Some(path), &error))?;
    if metadata.is_file() && metadata.len() > maximum_bytes_as_u64(maximum_bytes) {
        return Err(input_too_large(maximum_bytes, metadata.len())
            .with_detail("path", path.display().to_string()));
    }

    read(file, maximum_bytes).map_err(|error| error.with_detail("path", path.display().to_string()))
}

fn input_too_large(maximum_bytes: usize, observed_bytes: u64) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        "input exceeds the maximum byte limit",
        false,
    )
    .with_detail("error_code", INPUT_TOO_LARGE_CODE)
    .with_detail("maximum_bytes", maximum_bytes.to_string())
    .with_detail("observed_bytes", observed_bytes.to_string())
}

fn maximum_bytes_as_u64(maximum_bytes: usize) -> u64 {
    u64::try_from(maximum_bytes).unwrap_or(u64::MAX)
}

fn io_error(path: Option<&Path>, error: &io::Error) -> MachineError {
    let kind = if error.kind() == io::ErrorKind::NotFound {
        ErrorKind::NotFound
    } else {
        ErrorKind::Internal
    };
    let mut machine = MachineError::new(kind, format!("read bounded input: {error}"), true);
    if let Some(path) = path {
        machine = machine.with_detail("path", path.display().to_string());
    }
    machine
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Read},
        path::Path,
    };

    use tempfile::tempdir;

    use super::{INPUT_TOO_LARGE_CODE, read, read_file};
    use crate::ErrorKind;

    struct ScriptedReader {
        chunks: Vec<Vec<u8>>,
        next: usize,
        fail_after: Option<usize>,
    }

    impl ScriptedReader {
        fn new(chunks: &[&[u8]]) -> Self {
            Self {
                chunks: chunks.iter().map(|chunk| (*chunk).to_vec()).collect(),
                next: 0,
                fail_after: None,
            }
        }

        fn failing(chunks: &[&[u8]], fail_after: usize) -> Self {
            Self {
                fail_after: Some(fail_after),
                ..Self::new(chunks)
            }
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.fail_after == Some(self.next) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected read failure",
                ));
            }
            let Some(chunk) = self.chunks.get(self.next) else {
                return Ok(0);
            };
            self.next += 1;
            let count = chunk.len().min(buffer.len());
            buffer[..count].copy_from_slice(&chunk[..count]);
            Ok(count)
        }
    }

    fn assert_oversized(error: &crate::MachineError, maximum: usize, observed: usize) {
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(error.details["error_code"], INPUT_TOO_LARGE_CODE);
        assert_eq!(error.details["maximum_bytes"], maximum.to_string());
        assert_eq!(error.details["observed_bytes"], observed.to_string());
    }

    #[test]
    fn bounded_stream_cases_are_table_driven() {
        let cases = [
            (
                "exact bound",
                vec![b'a', b'b', b'c', b'd'],
                4,
                Some(vec![b'a', b'b', b'c', b'd']),
                None,
            ),
            (
                "one byte over",
                vec![b'a', b'b', b'c', b'd', b'e'],
                4,
                None,
                Some(5),
            ),
            ("empty", Vec::new(), 4, Some(Vec::new()), None),
        ];

        for (name, input, maximum, expected, observed) in cases {
            let result = read(input.as_slice(), maximum);
            match (expected, observed) {
                (Some(expected), None) => assert_eq!(result.unwrap(), expected, "{name}"),
                (None, Some(observed)) => {
                    assert_oversized(&result.unwrap_err(), maximum, observed);
                }
                _ => unreachable!("test case must specify one expected outcome"),
            }
        }
    }

    #[test]
    fn short_reads_are_reassembled_without_seek_support() {
        let reader = ScriptedReader::new(&[b"ab", b"c", b"d"]);
        assert_eq!(read(reader, 4).unwrap(), b"abcd");
    }

    #[test]
    fn non_seekable_streams_are_capped_at_maximum_plus_one() {
        let reader = ScriptedReader::new(&[b"ab", b"cd", b"e", b"unread"]);
        let error = read(reader, 4).unwrap_err();
        assert_oversized(&error, 4, 5);
    }

    #[test]
    fn read_failures_remain_distinct_from_oversize_failures() {
        let reader = ScriptedReader::failing(&[b"ab"], 1);
        let error = read(reader, 4).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal);
        assert!(error.message.contains("injected read failure"));
    }

    #[test]
    fn regular_file_metadata_rejects_oversize_before_reading() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("request.json");
        std::fs::write(&path, b"12345").unwrap();

        let error = read_file(&path, 4).unwrap_err();
        assert_oversized(&error, 4, 5);
    }

    #[test]
    fn missing_files_are_not_found() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("missing.json");

        let error = read_file(&path, 4).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
        assert_eq!(error.details["path"], path.display().to_string());
    }

    #[test]
    fn file_reads_preserve_exact_bytes_at_the_bound() {
        let directory = tempdir().unwrap();
        let path = directory.path().join(Path::new("request.json"));
        std::fs::write(&path, b"abcd").unwrap();

        assert_eq!(read_file(&path, 4).unwrap(), b"abcd");
    }
}
