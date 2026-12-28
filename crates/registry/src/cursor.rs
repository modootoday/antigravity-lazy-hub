use agy_lazy_contracts::{LazyFindInput, LazyFindKind};

pub(crate) const CURSOR_VERSION: u8 = 2;

/// Compute a deterministic 64-bit FNV-1a fingerprint binding a cursor to
/// `(query, kind, source, catalog_epoch)`.
pub(crate) fn query_fingerprint(input: &LazyFindInput, catalog_epoch: u64) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0000_0100_0000_01b3;

    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(prime);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(prime);
    };

    feed(input.query.trim().to_lowercase().as_bytes());
    let kind_tag = match input.kind {
        LazyFindKind::All => b"all".as_slice(),
        LazyFindKind::Skill => b"skill".as_slice(),
        LazyFindKind::McpTool => b"mcp_tool".as_slice(),
    };
    feed(kind_tag);
    match input.source.as_deref() {
        Some(src) => feed(src.trim().to_lowercase().as_bytes()),
        None => feed(b""),
    }
    feed(&catalog_epoch.to_be_bytes());

    hash
}

/// Encode `(fingerprint, offset)` into a deterministic opaque hexadecimal cursor token.
pub(crate) fn encode_cursor(fingerprint: u64, offset: usize) -> String {
    let mut buf = [0u8; 17];
    buf[0] = CURSOR_VERSION;
    buf[1..9].copy_from_slice(&fingerprint.to_be_bytes());
    buf[9..17].copy_from_slice(&(offset as u64).to_be_bytes());

    let mut out = String::with_capacity(buf.len() * 2);
    for b in buf {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0f));
    }
    out
}

/// Decode and verify an opaque cursor against the expected query fingerprint.
/// Returns `None` if malformed, unsupported version, or belonging to a different query.
pub(crate) fn decode_cursor(cursor: &str, expected_fingerprint: u64) -> Option<usize> {
    if cursor.len() != 34 {
        return None;
    }
    let mut buf = [0u8; 17];
    let bytes = cursor.as_bytes();
    for (i, slot) in buf.iter_mut().enumerate() {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    if buf[0] != CURSOR_VERSION {
        return None;
    }
    let mut fp_bytes = [0u8; 8];
    fp_bytes.copy_from_slice(&buf[1..9]);
    if u64::from_be_bytes(fp_bytes) != expected_fingerprint {
        return None;
    }
    let mut offset_bytes = [0u8; 8];
    offset_bytes.copy_from_slice(&buf[9..17]);
    let offset = usize::try_from(u64::from_be_bytes(offset_bytes)).ok()?;
    Some(offset)
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
