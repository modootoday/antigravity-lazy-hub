//! Pure-Rust ScaleMCP TDWA-weighted dense feature-hashed vectors and optional
//! external `embeddings.json` plug-in pack loader.

use crate::synonyms;
use crate::text::is_cjk_or_hangul;
use agy_lazy_contracts::Bm25fWeights;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::Path;

/// Default dimension for built-in TDWA feature-hashed dense vectors.
pub const DEFAULT_DIM: usize = 256;

/// Fixed deterministic seed for Weinberger signed feature hashing.
pub const HASH_SEED: u64 = 0x5CA1_E000_0000_0001;

/// Minimum cosine similarity threshold for semantic RRF ranking.
pub const MIN_COSINE: f32 = 0.08;

/// Stricter admission threshold when a doc has zero BM25F and zero trigram matches
/// under built-in feature-hashed TDWA vectors, preventing random-hash noise on
/// zero-signal queries (e.g. `"nonexistentxyz"`).
pub(crate) const SEMANTIC_ONLY_MIN_COSINE: f32 = 0.30;

/// Supported schema version for external `embeddings.json` packs.
pub const EMBEDDINGS_PACK_VERSION: u32 = 1;

/// Maximum allowed file size for `embeddings.json` (64 MiB).
pub const MAX_EMBEDDINGS_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum allowed external embedding vector dimension.
pub const MIN_EMBEDDING_DIM: usize = 32;

/// Maximum allowed external embedding vector dimension.
pub const MAX_EMBEDDING_DIM: usize = 4096;

const NGRAM_WEIGHT_FACTOR: f32 = 0.6;
const SYNONYM_VEC_WEIGHT_FACTOR: f32 = 0.5;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Contiguous row-major dense `f32` matrix storing L2-normalized TDWA document vectors.
#[derive(Debug, Clone)]
pub(crate) struct DenseMatrix {
    dim: usize,
    data: Vec<f32>,
}

impl Default for DenseMatrix {
    fn default() -> Self {
        Self::new(DEFAULT_DIM)
    }
}

impl DenseMatrix {
    pub(crate) fn new(dim: usize) -> Self {
        Self {
            dim,
            data: Vec::new(),
        }
    }

    /// Append a new row vector and return its row index.
    pub(crate) fn push_row(&mut self, vec: &[f32]) -> usize {
        debug_assert_eq!(vec.len(), self.dim);
        let row = self.data.len() / self.dim;
        self.data.extend_from_slice(vec);
        row
    }

    /// Overwrite an existing row vector in place.
    pub(crate) fn set_row(&mut self, row: usize, vec: &[f32]) {
        debug_assert_eq!(vec.len(), self.dim);
        let start = row * self.dim;
        self.data[start..start + self.dim].copy_from_slice(vec);
    }

    /// Borrow a row vector slice.
    pub(crate) fn row(&self, row: usize) -> &[f32] {
        let start = row * self.dim;
        &self.data[start..start + self.dim]
    }
}

/// Compute a TDWA-weighted, L2-normalized dense feature-hashed document vector
/// from pre-tokenized sorted `(term, tf)` lists for `[name, tags, summary, args]`.
pub(crate) fn encode_doc_tdwa(
    tf_lists: &[Vec<(String, u32)>; 4],
    weights: &Bm25fWeights,
    enable_synonyms: bool,
) -> [f32; DEFAULT_DIM] {
    let safe_w = |w: f64| {
        if w.is_finite() && w > 0.0 {
            let f = w as f32;
            if f.is_finite() {
                f
            } else {
                0.0
            }
        } else {
            0.0
        }
    };
    let field_weights = [
        safe_w(weights.name),
        safe_w(weights.tags),
        safe_w(weights.summary),
        safe_w(weights.args),
    ];
    let mut vec = [0.0f32; DEFAULT_DIM];

    for (field_idx, tf_list) in tf_lists.iter().enumerate() {
        let w_f = field_weights[field_idx];
        if w_f == 0.0 {
            continue;
        }
        for (term, tf) in tf_list {
            if *tf == 0 {
                continue;
            }
            let sublinear_tf = 1.0 + (*tf as f32).ln();
            let base = w_f * sublinear_tf;
            add_token_features(&mut vec, term, base, enable_synonyms);
        }
    }

    l2_normalize_in_place(&mut vec);
    vec
}

/// Compute an L2-normalized dense feature-hashed query vector using the exact same
/// seed and subword extractor as [`encode_doc_tdwa`].
pub(crate) fn encode_query_tdwa(
    query_terms: &[String],
    enable_synonyms: bool,
) -> [f32; DEFAULT_DIM] {
    let mut vec = [0.0f32; DEFAULT_DIM];
    for term in query_terms {
        add_token_features(&mut vec, term, 1.0, enable_synonyms);
    }
    l2_normalize_in_place(&mut vec);
    vec
}

/// Compute the dot product between two equal-length `f32` slices.
#[inline]
pub(crate) fn dot_product(a: &[f32], b: &[f32]) -> f32 {
    let mut sum0 = 0.0f32;
    let mut sum1 = 0.0f32;
    let mut sum2 = 0.0f32;
    let mut sum3 = 0.0f32;
    let n = a.len().min(b.len());
    let mut i = 0;
    while i + 4 <= n {
        sum0 += a[i] * b[i];
        sum1 += a[i + 1] * b[i + 1];
        sum2 += a[i + 2] * b[i + 2];
        sum3 += a[i + 3] * b[i + 3];
        i += 4;
    }
    let mut sum = (sum0 + sum1) + (sum2 + sum3);
    while i < n {
        sum += a[i] * b[i];
        i += 1;
    }
    sum
}

/// Check whether a fixed-size vector has any non-zero energy.
#[inline]
pub(crate) fn is_nonzero(vec: &[f32]) -> bool {
    vec.iter().any(|&v| v != 0.0)
}

/// Add whole-word, padded boundary char n-gram, and optional 1-hop synonym features.
fn add_token_features(
    vec: &mut [f32; DEFAULT_DIM],
    term: &str,
    weight: f32,
    enable_synonyms: bool,
) {
    // Whole-word feature: w:{term}
    add_hashed(vec, b"w:", term.as_bytes(), weight);

    // Padded boundary Unicode scalar n-grams on `<{term}>`.
    let mut chars = Vec::with_capacity(term.chars().count() + 2);
    chars.push('<');
    let mut has_cjk_or_hangul = false;
    for ch in term.chars() {
        if is_cjk_or_hangul(ch) {
            has_cjk_or_hangul = true;
        }
        chars.push(ch);
    }
    chars.push('>');
    let term_char_len = chars.len() - 2;
    let ngram_w = weight * NGRAM_WEIGHT_FACTOR;

    if has_cjk_or_hangul {
        add_char_ngrams(vec, &chars, 2, ngram_w);
        if term_char_len >= 3 {
            add_char_ngrams(vec, &chars, 3, ngram_w);
        }
    } else {
        add_char_ngrams(vec, &chars, 3, ngram_w);
        if term_char_len >= 4 {
            add_char_ngrams(vec, &chars, 4, ngram_w);
        }
    }

    if enable_synonyms {
        let cluster = synonyms::expand(term);
        if !cluster.is_empty() {
            let syn_w = weight * SYNONYM_VEC_WEIGHT_FACTOR;
            for &syn in cluster {
                if syn != term {
                    add_hashed(vec, b"w:", syn.as_bytes(), syn_w);
                }
            }
        }
    }
}

fn add_char_ngrams(vec: &mut [f32; DEFAULT_DIM], chars: &[char], n: usize, weight: f32) {
    if chars.len() < n {
        return;
    }
    let mut buf = [0u8; 20];
    for window in chars.windows(n) {
        let mut len = 0usize;
        for &ch in window {
            let encoded = ch.encode_utf8(&mut buf[len..]);
            len += encoded.len();
        }
        add_hashed(vec, b"c:", &buf[..len], weight);
    }
}

#[inline]
fn add_hashed(vec: &mut [f32; DEFAULT_DIM], prefix: &[u8], bytes: &[u8], weight: f32) {
    let h = hash_feature(prefix, bytes);
    let idx = (h as usize) & (DEFAULT_DIM - 1);
    let sign = if (h >> 63) == 0 { 1.0f32 } else { -1.0f32 };
    vec[idx] += sign * weight;
}

/// Deterministic FNV-1a seeded with [`HASH_SEED`] followed by a SplitMix64 avalanche finalizer.
#[inline]
fn hash_feature(prefix: &[u8], bytes: &[u8]) -> u64 {
    let mut h = HASH_SEED;
    for &b in prefix {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    // SplitMix64 finalizer for uniform bit distribution across bucket & sign bits.
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

fn l2_normalize_in_place(vec: &mut [f32]) -> bool {
    let norm_sq: f64 = vec.iter().map(|&v| f64::from(v) * f64::from(v)).sum();
    if !norm_sq.is_finite() || norm_sq <= 0.0 {
        vec.fill(0.0);
        return false;
    }
    let inv = (1.0 / norm_sq.sqrt()) as f32;
    if !inv.is_finite() {
        vec.fill(0.0);
        return false;
    }
    for v in vec.iter_mut() {
        *v *= inv;
    }
    true
}

/// Validated external `embeddings.json` plug-in pack.
///
/// External packs live in their own vector space and are never dot-producted against
/// built-in TDWA feature-hashed vectors.
#[derive(Debug, Clone)]
pub struct EmbeddingsPack {
    model: String,
    dimensions: usize,
    items: HashMap<String, Vec<f32>>,
    tokens: HashMap<String, Vec<f32>>,
}

impl EmbeddingsPack {
    /// Deterministic order-independent 64-bit digest over model, dimensions, item, and token vectors.
    pub(crate) fn digest(&self) -> u64 {
        let mut items_acc: u64 = 0;
        for (id, vec) in &self.items {
            let mut h = hash_feature(b"emb:item:", id.as_bytes());
            for &v in vec {
                h = h.wrapping_mul(FNV_PRIME) ^ u64::from(v.to_bits());
            }
            items_acc = items_acc.wrapping_add(hash_feature(b"emb:if:", &h.to_be_bytes()));
        }
        let mut tokens_acc: u64 = 0;
        for (tok, vec) in &self.tokens {
            let mut h = hash_feature(b"emb:tok:", tok.as_bytes());
            for &v in vec {
                h = h.wrapping_mul(FNV_PRIME) ^ u64::from(v.to_bits());
            }
            tokens_acc = tokens_acc.wrapping_add(hash_feature(b"emb:tf:", &h.to_be_bytes()));
        }
        let mut h = hash_feature(b"emb:model:", self.model.as_bytes());
        h ^= (self.dimensions as u64).rotate_left(13);
        h = h.wrapping_mul(FNV_PRIME) ^ items_acc;
        h = h.wrapping_mul(FNV_PRIME) ^ tokens_acc;
        h = h.wrapping_mul(FNV_PRIME) ^ (self.items.len() as u64);
        h = h.wrapping_mul(FNV_PRIME) ^ (self.tokens.len() as u64);
        (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9)
    }

    /// Load and strictly validate an `embeddings.json` file from disk.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        let (file, handle_meta) = open_regular_no_follow(path, &mut opts, true, "embeddings pack")
            .map_err(|err| format!("failed to open embeddings pack {}: {err}", path.display()))?;
        if handle_meta.len() > MAX_EMBEDDINGS_FILE_BYTES {
            return Err(format!(
                "embeddings pack exceeds max size of {MAX_EMBEDDINGS_FILE_BYTES} bytes ({} bytes)",
                handle_meta.len()
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_EMBEDDINGS_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("failed to read embeddings pack {}: {err}", path.display()))?;
        if bytes.len() as u64 > MAX_EMBEDDINGS_FILE_BYTES {
            return Err(format!(
                "embeddings pack exceeds max size of {MAX_EMBEDDINGS_FILE_BYTES} bytes"
            ));
        }
        Self::from_json_bytes(&bytes)
    }

    /// Parse and strictly validate an `embeddings.json` payload from bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_EMBEDDINGS_FILE_BYTES {
            return Err(format!(
                "embeddings pack exceeds max size of {MAX_EMBEDDINGS_FILE_BYTES} bytes ({} bytes)",
                bytes.len()
            ));
        }
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|err| format!("invalid embeddings JSON: {err}"))?;
        Self::from_value(&value)
    }

    /// Parse and strictly validate an `embeddings.json` payload from a JSON string.
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        Self::from_json_bytes(raw.as_bytes())
    }

    fn from_value(value: &Value) -> Result<Self, String> {
        let obj = value
            .as_object()
            .ok_or_else(|| "embeddings pack root must be a JSON object".to_string())?;

        let version = obj
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "embeddings pack missing integer field 'version'".to_string())?;
        if version != u64::from(EMBEDDINGS_PACK_VERSION) {
            return Err(format!(
                "unsupported embeddings pack version {version} (expected {EMBEDDINGS_PACK_VERSION})"
            ));
        }

        let model = match obj.get("model") {
            None => String::new(),
            Some(v) => v
                .as_str()
                .ok_or_else(|| "embeddings pack field 'model' must be a string".to_string())?
                .to_string(),
        };

        let dim_u64 = obj
            .get("dimensions")
            .and_then(Value::as_u64)
            .ok_or_else(|| "embeddings pack missing integer field 'dimensions'".to_string())?;
        let dimensions = usize::try_from(dim_u64)
            .map_err(|_| "embeddings pack 'dimensions' out of range".to_string())?;
        if !(MIN_EMBEDDING_DIM..=MAX_EMBEDDING_DIM).contains(&dimensions) {
            return Err(format!(
                "embeddings pack 'dimensions' ({dimensions}) must be in {MIN_EMBEDDING_DIM}..={MAX_EMBEDDING_DIM}"
            ));
        }

        let normalized = match obj.get("normalized") {
            None => false,
            Some(v) => v.as_bool().ok_or_else(|| {
                "embeddings pack field 'normalized' must be a boolean".to_string()
            })?,
        };

        let items_val = obj
            .get("items")
            .ok_or_else(|| "embeddings pack missing object field 'items'".to_string())?;
        let items = parse_vector_map(items_val, "items", dimensions, normalized)?;

        let tokens = match obj.get("tokens") {
            None => HashMap::new(),
            Some(tokens_val) => parse_vector_map(tokens_val, "tokens", dimensions, normalized)?,
        };

        Ok(Self {
            model,
            dimensions,
            items,
            tokens,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn dimensions(&self) -> usize {
        self.dimensions
    }

    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    pub fn item_vector(&self, id: &str) -> Option<&[f32]> {
        self.items.get(id).map(Vec::as_slice)
    }

    /// Encode query tokens into the external pack's vector space.
    ///
    /// Returns `None` if no token matches or the resulting vector has zero norm,
    /// signaling the search engine to fall back wholesale to built-in TDWA vectors.
    pub fn encode_query(&self, query_terms: &[String]) -> Option<Vec<f32>> {
        if self.tokens.is_empty() {
            return None;
        }
        let mut out = vec![0.0f32; self.dimensions];
        let mut hits = 0usize;
        for term in query_terms {
            if let Some(tok_vec) = self.tokens.get(term) {
                for (dst, &src) in out.iter_mut().zip(tok_vec.iter()) {
                    *dst += src;
                }
                hits += 1;
            }
        }
        if hits == 0 || !l2_normalize_in_place(&mut out) {
            return None;
        }
        Some(out)
    }
}

fn parse_vector_map(
    value: &Value,
    field_name: &str,
    dimensions: usize,
    already_normalized: bool,
) -> Result<HashMap<String, Vec<f32>>, String> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("embeddings pack field '{field_name}' must be an object"))?;
    let mut parsed = HashMap::with_capacity(map.len());

    for (key, raw_vec) in map {
        let arr = raw_vec
            .as_array()
            .ok_or_else(|| format!("embeddings pack '{field_name}.{key}' must be an array"))?;
        if arr.len() != dimensions {
            return Err(format!(
                "embeddings pack '{field_name}.{key}' length {} does not match dimensions {dimensions}",
                arr.len()
            ));
        }

        let mut vec = Vec::with_capacity(dimensions);
        for (idx, elem) in arr.iter().enumerate() {
            let f64_val = elem.as_f64().ok_or_else(|| {
                format!("embeddings pack '{field_name}.{key}[{idx}]' must be a finite number")
            })?;
            let f32_val = f64_val as f32;
            if !f64_val.is_finite() || !f32_val.is_finite() {
                return Err(format!(
                    "embeddings pack '{field_name}.{key}[{idx}]' must be finite"
                ));
            }
            vec.push(f32_val);
        }

        if already_normalized {
            let norm_sq: f64 = vec.iter().map(|&v| f64::from(v) * f64::from(v)).sum();
            if norm_sq <= 0.0 || !norm_sq.is_finite() {
                continue;
            }
            // Re-normalize vectors that claim `normalized: true` when norm drifts beyond tolerance.
            if (norm_sq - 1.0).abs() > 1e-2 && !l2_normalize_in_place(&mut vec) {
                continue;
            }
        } else if !l2_normalize_in_place(&mut vec) {
            continue;
        }

        parsed.insert(key.clone(), vec);
    }

    Ok(parsed)
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
fn unix_no_follow_flags(_read_only: bool) -> Option<i32> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        const O_NOFOLLOW: i32 = 0x0002_0000;
        const O_NONBLOCK: i32 = 0x0000_0800;
        Some(O_NOFOLLOW | O_NONBLOCK)
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        const O_NOFOLLOW: i32 = 0x0000_8000;
        const O_NONBLOCK: i32 = 0x0000_0800;
        Some(O_NOFOLLOW | O_NONBLOCK)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        const O_NOFOLLOW: i32 = 0x0100;
        const O_NONBLOCK: i32 = 0x0004;
        Some(O_NOFOLLOW | O_NONBLOCK)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        ),
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        None
    }
}

fn open_regular_no_follow(
    path: &Path,
    opts: &mut OpenOptions,
    read_only: bool,
    label: &str,
) -> std::io::Result<(File, fs::Metadata)> {
    #[cfg(unix)]
    let pre_meta = {
        use std::os::unix::fs::OpenOptionsExt;
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => {
                if is_reparse_or_symlink(&m) || !m.file_type().is_file() {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing symlink, reparse-point, or non-file {label} {}",
                            path.display()
                        ),
                    ));
                }
                Some(m)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        if let Some(flags) = unix_no_follow_flags(read_only) {
            opts.custom_flags(flags);
        }
        meta
    };

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let _ = read_only;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    #[cfg(not(any(unix, windows)))]
    let _ = read_only;

    let file = opts.open(path)?;
    let handle_meta = file.metadata()?;
    if is_reparse_or_symlink(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing symlink, reparse-point, or non-file {label} {}",
                path.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(ref pre) = pre_meta {
            if handle_meta.dev() != pre.dev() || handle_meta.ino() != pre.ino() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing {label} {} whose identity changed during open",
                        path.display()
                    ),
                ));
            }
        } else if unix_no_follow_flags(read_only).is_none() {
            let post_meta = fs::symlink_metadata(path)?;
            if is_reparse_or_symlink(&post_meta)
                || !post_meta.file_type().is_file()
                || handle_meta.dev() != post_meta.dev()
                || handle_meta.ino() != post_meta.ino()
            {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing {label} {} whose identity changed during open",
                        path.display()
                    ),
                ));
            }
        }
    }

    Ok((file, handle_meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renormalizes_drifted_vectors_even_when_normalized_flag_is_true() {
        let mut vec = vec![0.0f32; 32];
        vec[0] = 5.0; // claims normalized=true but norm is 5.0
        let raw = json!({
            "version": 1,
            "dimensions": 32,
            "normalized": true,
            "items": { "mcp:s:a": vec }
        })
        .to_string();
        let pack = EmbeddingsPack::from_json_str(&raw).unwrap();
        let stored = pack.item_vector("mcp:s:a").unwrap();
        let norm_sq: f32 = stored.iter().map(|v| v * v).sum();
        assert!((norm_sq - 1.0).abs() < 1e-5, "got norm_sq={norm_sq}");
    }

    #[test]
    fn encode_doc_tdwa_guards_non_finite_bm25f_weights() {
        let tf = [vec![("alpha".to_string(), 1)], vec![], vec![], vec![]];
        let weights = Bm25fWeights {
            name: f64::INFINITY,
            tags: f64::NAN,
            summary: 1e308,
            args: -5.0,
        };
        let encoded = encode_doc_tdwa(&tf, &weights, false);
        assert!(encoded.iter().all(|v| v.is_finite()));
    }

    #[test]
    fn from_file_rejects_non_file_and_symlink_targets() {
        let dir = std::env::temp_dir().join(format!("agy-lazy-emb-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert!(EmbeddingsPack::from_file(&dir).is_err());

        let target = dir.join("real.json");
        let vec = vec![0.0f32; 32];
        fs::write(
            &target,
            json!({
                "version": 1,
                "dimensions": 32,
                "items": { "x": vec }
            })
            .to_string(),
        )
        .unwrap();
        let link = dir.join("link.json");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &link).is_ok();
        if linked {
            assert!(EmbeddingsPack::from_file(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
