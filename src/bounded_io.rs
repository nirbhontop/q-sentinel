//! Bounded line reading for the local state files (audit log, replay WAL).
//!
//! `BufRead::lines` buffers a line of any length, so one oversized line in a
//! file could exhaust memory at startup. `read_line_bounded` stops at `max`
//! bytes and reports an error instead.

use std::io::{self, BufRead};

/// Read one `\n`-terminated line into `buf` (cleared first, newline
/// stripped). Returns `Ok(false)` at end of input. A line longer than `max`
/// bytes is an `InvalidData` error; at most `max + 1` bytes are buffered.
pub(crate) fn read_line_bounded(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<bool> {
    buf.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(!buf.is_empty());
        }
        let (chunk, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(index) => (&available[..index], Some(index + 1)),
            None => (available, None),
        };
        if buf.len() + chunk.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("line exceeds {max} bytes"),
            ));
        }
        buf.extend_from_slice(chunk);
        let consumed = done.unwrap_or(chunk.len());
        reader.consume(consumed);
        if done.is_some() {
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8], max: usize) -> io::Result<Vec<Vec<u8>>> {
        let mut reader = io::BufReader::with_capacity(4, input);
        let mut buf = Vec::new();
        let mut out = Vec::new();
        while read_line_bounded(&mut reader, &mut buf, max)? {
            out.push(buf.clone());
        }
        Ok(out)
    }

    #[test]
    fn splits_lines_across_small_buffers() {
        assert_eq!(
            lines(b"abc\ndefgh\n\nxy", 8).unwrap(),
            vec![b"abc".to_vec(), b"defgh".to_vec(), vec![], b"xy".to_vec()]
        );
        assert!(lines(b"", 8).unwrap().is_empty());
    }

    #[test]
    fn oversized_line_is_an_error_at_the_exact_limit() {
        assert!(lines(b"12345678\n", 8).is_ok());
        let error = lines(b"123456789\n", 8).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(lines(b"ok\n123456789", 8).is_err());
    }
}
