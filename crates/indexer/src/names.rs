//! Nearest-name search without per-candidate allocation.
//!
//! Built once per loaded index for symbol names and file basenames: lowercase
//! copies, token counts and a token -> names inverted index, so a NOT_FOUND
//! lookup costs a length-filtered edit-distance pass plus a token-overlap pass
//! over only the names that share a token.

use std::collections::HashMap;

pub(crate) const MAX_CANDIDATES: usize = 3;

/// Work caps for one `nearest` call. Names and queries both come from hostile
/// input (the reporter picks the repository), and lookups run on blocking
/// threads a client timeout does not stop, so suggestions are best effort.
/// DP cells: ~4M is a few ms in release, whatever the index looks like.
const MAX_DP_CELLS: usize = 4_000_000;
/// Posting-list entries visited in the token pass.
const MAX_POSTINGS: usize = 400_000;
/// Longer queries get no suggestions (symbols are <= 128, basenames <= 255).
const MAX_QUERY: usize = 256;

#[derive(Debug, Default)]
pub(crate) struct NameIndex {
    names: Vec<String>,
    lower: Vec<String>,
    /// Byte histograms (32 buckets) of `lower`: half their L1 distance is a
    /// lower bound on edit distance, which skips most DP runs.
    hist: Vec<[u8; 32]>,
    tok_count: Vec<u8>,
    by_token: HashMap<String, Vec<u32>>,
}

/// Split `Curl_ws_decodeFrame` into lowercase tokens [curl, ws, decode, frame] (deduplicated).
pub(crate) fn tokens(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if !cur.is_empty() {
            let t = std::mem::take(cur);
            if !out.contains(&t) {
                out.push(t);
            }
        }
    };
    for c in s.chars() {
        if !c.is_alphanumeric() {
            flush(&mut cur, &mut out);
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower {
            flush(&mut cur, &mut out);
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        cur.extend(c.to_lowercase());
    }
    flush(&mut cur, &mut out);
    out
}

fn histogram(s: &str) -> [u8; 32] {
    let mut h = [0u8; 32];
    for b in s.bytes() {
        let i = (b & 31) as usize;
        h[i] = h[i].saturating_add(1);
    }
    h
}

fn hist_bound(a: &[u8; 32], b: &[u8; 32]) -> usize {
    let l1: usize = a.iter().zip(b).map(|(x, y)| x.abs_diff(*y) as usize).sum();
    l1.div_ceil(2)
}

/// Levenshtein distance on bytes, giving up once it exceeds `max`.
#[cfg(test)]
pub(crate) fn edit_distance(a: &[u8], b: &[u8], max: usize) -> Option<usize> {
    let mut prev = Vec::new();
    let mut cur = Vec::new();
    edit_distance_buf(a, b, max, &mut prev, &mut cur)
}

/// [`edit_distance`] with caller-owned row buffers (no allocation in loops).
fn edit_distance_buf(
    a: &[u8],
    b: &[u8],
    max: usize,
    prev: &mut Vec<usize>,
    cur: &mut Vec<usize>,
) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    prev.clear();
    prev.extend(0..=b.len());
    cur.clear();
    cur.resize(b.len() + 1, 0);
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        let mut row_min = cur[0];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
            row_min = row_min.min(cur[j + 1]);
        }
        if row_min > max {
            return None;
        }
        std::mem::swap(prev, cur);
    }
    (prev[b.len()] <= max).then_some(prev[b.len()])
}

impl NameIndex {
    pub(crate) fn new<'a>(names: impl Iterator<Item = &'a str>) -> NameIndex {
        let mut names: Vec<String> = names.map(str::to_string).collect();
        names.sort_unstable();
        names.dedup();
        let mut idx = NameIndex {
            lower: names.iter().map(|n| n.to_lowercase()).collect(),
            hist: Vec::with_capacity(names.len()),
            tok_count: Vec::with_capacity(names.len()),
            by_token: HashMap::new(),
            names: Vec::new(),
        };
        for (i, n) in names.iter().enumerate() {
            let toks = tokens(n);
            idx.tok_count.push(toks.len().min(255) as u8);
            for t in toks {
                idx.by_token.entry(t).or_default().push(i as u32);
            }
        }
        idx.hist = idx.lower.iter().map(|l| histogram(l)).collect();
        idx.names = names;
        idx
    }

    /// Up to [`MAX_CANDIDATES`] names close to `want`: small edit distance
    /// first, then token overlap (Jaccard >= 0.5).
    pub(crate) fn nearest(&self, want: &str) -> Vec<String> {
        if want.len() > MAX_QUERY {
            return Vec::new();
        }
        let want_lower = want.to_lowercase();
        let max = (want_lower.len() / 4).max(2);
        let mut cells = 0usize;
        let want_hist = histogram(&want_lower);
        let (mut prev, mut cur) = (Vec::new(), Vec::new());
        let mut by_edit: Vec<(usize, u32)> = Vec::new();
        for (i, n) in self.lower.iter().enumerate() {
            if n.len().abs_diff(want_lower.len()) > max
                || hist_bound(&want_hist, &self.hist[i]) > max
            {
                continue;
            }
            cells += want_lower.len().max(1) * n.len().max(1);
            if cells > MAX_DP_CELLS {
                break;
            }
            if let Some(d) = edit_distance_buf(
                want_lower.as_bytes(),
                n.as_bytes(),
                max,
                &mut prev,
                &mut cur,
            ) {
                by_edit.push((d, i as u32));
            }
        }
        by_edit.sort_unstable();

        let want_toks = tokens(want);
        let mut shared: HashMap<u32, u8> = HashMap::new();
        let mut postings = 0usize;
        'tok: for t in &want_toks {
            if let Some(ids) = self.by_token.get(t) {
                for &id in ids {
                    postings += 1;
                    if postings > MAX_POSTINGS {
                        break 'tok;
                    }
                    let c = shared.entry(id).or_default();
                    *c = c.saturating_add(1);
                }
            }
        }
        let mut by_tok: Vec<(f64, u32)> = shared
            .into_iter()
            .filter_map(|(id, inter)| {
                let union = want_toks.len() + self.tok_count[id as usize] as usize - inter as usize;
                let j = inter as f64 / union.max(1) as f64;
                (j >= 0.5).then_some((j, id))
            })
            .collect();
        by_tok.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));

        let mut out: Vec<String> = Vec::new();
        for id in by_edit
            .iter()
            .map(|x| x.1)
            .chain(by_tok.iter().map(|x| x.1))
        {
            let n = &self.names[id as usize];
            if n != want && !out.contains(n) {
                out.push(n.clone());
            }
            if out.len() >= MAX_CANDIDATES {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance() {
        assert_eq!(edit_distance(b"kitten", b"sitting", 3), Some(3));
        assert_eq!(edit_distance(b"kitten", b"sitting", 2), None);
        assert_eq!(edit_distance(b"abc", b"abc", 0), Some(0));
    }

    #[test]
    fn token_split() {
        assert_eq!(
            tokens("Curl_ws_decodeFrame"),
            ["curl", "ws", "decode", "frame"]
        );
        assert_eq!(tokens("HTTP_GET_x"), ["http", "get", "x"]);
    }

    #[test]
    fn nearest_by_edit_then_tokens() {
        let idx = NameIndex::new(
            [
                "Curl_cookie_add",
                "Curl_cookie_init",
                "ws_decode",
                "unrelated_thing",
                "Curl_cookie_add",
            ]
            .into_iter(),
        );
        assert_eq!(idx.nearest("curl_cookie_ad")[0], "Curl_cookie_add");
        let c = idx.nearest("Curl_cookie_add_secure_v2");
        assert!(c.contains(&"Curl_cookie_add".to_string()), "{c:?}");
        assert!(idx.nearest("zzzzzzzzzzzzzz").is_empty());
    }
}
