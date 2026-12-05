//! extractor: pulls checkable claims out of untrusted report text.
//!
//! Everything here runs on attacker-controlled input, so:
//! - only the `regex` crate (linear time, no backtracking => no ReDoS),
//! - input is capped at [`MAX_INPUT`] bytes (cut on a char boundary),
//! - every output list is capped.
//!
//! Symbols are taken from prose and inline code only, never from fenced PoC
//! blocks: a PoC legitimately defines its own helpers and calls libc, and those
//! must not count as "invented symbols". Sanitizer stack frames inside blocks
//! are extracted separately, because a fabricated ASan trace is a strong tell.

mod refs;
mod rules;
mod simhash;

pub use refs::{CodeBlock, Extraction, RefKind, Reference, extract};
pub use rules::{RuleHit, slop_rules};
pub use simhash::{hamming, simhash};

/// Maximum report bytes processed; the rest is ignored and `truncated` set.
pub const MAX_INPUT: usize = 512 * 1024;
/// Maximum references returned per report.
pub const MAX_REFS: usize = 512;
/// Maximum code blocks returned per report.
pub const MAX_BLOCKS: usize = 64;

/// Cut `s` to at most `max` bytes on a UTF-8 boundary.
pub fn cap(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}
