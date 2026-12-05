//! 64-bit simhash over word 3-shingles for near-duplicate detection (T0).

/// FNV-1a 64, inline so the crate has no hashing dependency.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Simhash of `text`: lower-cased alphanumeric words, 3-word shingles.
/// Texts shorter than 3 words hash their words individually.
pub fn simhash(text: &str) -> u64 {
    let (text, _) = crate::cap(text, crate::MAX_INPUT);
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    if words.is_empty() {
        return 0;
    }
    let mut acc = [0i64; 64];
    let mut add = |h: u64| {
        for (i, a) in acc.iter_mut().enumerate() {
            if (h >> i) & 1 == 1 {
                *a += 1;
            } else {
                *a -= 1;
            }
        }
    };
    if words.len() < 3 {
        for w in &words {
            add(fnv1a(w.as_bytes()));
        }
    } else {
        for win in words.windows(3) {
            let s = format!("{} {} {}", win[0], win[1], win[2]);
            add(fnv1a(s.as_bytes()));
        }
    }
    acc.iter()
        .enumerate()
        .fold(0u64, |h, (i, a)| if *a > 0 { h | (1 << i) } else { h })
}

/// Hamming distance between two simhashes.
pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ~100 words: with fewer shingles one edited word moves too many bits
    // (expected distance ~ 64/pi * angle between shingle vectors).
    const A: &str = "A heap buffer overflow exists in the websocket frame decoder when a large \
        payload length is received from a malicious server. The decoder reads the extended length \
        field, trusts it without comparing against the remaining bytes in the receive buffer, and \
        copies that many bytes into a fixed allocation sized for the default frame. An attacker who \
        controls the server can therefore write past the end of the heap chunk with chosen data. \
        We reproduced this on a debug build with address sanitizer enabled, using a small python \
        server that answers the upgrade request and then sends one oversized binary frame. The \
        crash happens on the first read after the handshake completes, before any callback runs.";

    #[test]
    fn identical_modulo_case_and_spacing() {
        let b = A.to_uppercase().replace(' ', "   ");
        assert_eq!(simhash(A), simhash(&b));
    }

    #[test]
    fn small_edit_is_near() {
        let b = A.replace("malicious", "hostile");
        assert!(
            hamming(simhash(A), simhash(&b)) <= 10,
            "{}",
            hamming(simhash(A), simhash(&b))
        );
    }

    #[test]
    fn unrelated_is_far() {
        let b = "Cookie parser accepts an expired Max-Age value and keeps the cookie for a session \
                 longer than the server intended, which is a policy issue rather than memory safety.";
        assert!(hamming(simhash(A), simhash(b)) > 10);
    }

    #[test]
    fn empty() {
        assert_eq!(simhash(""), 0);
        assert_eq!(simhash("!!!"), 0);
    }
}
