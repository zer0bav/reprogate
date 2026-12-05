//! classifier: T2 slop probability.
//!
//! `heuristic-v1` is a hand-weighted logistic model over *stylometric* text
//! features. It deliberately does not reuse the T0 rule hits or T1 grounding
//! results: fusion already counts those, and feeding them in again would count
//! the same evidence twice. The weights are uncalibrated starting points: tune
//! them on bench/ and record each change with a bench run. The ONNX model
//! (feature `onnx`, M5) replaces this behind the same function.

use std::sync::LazyLock;

use regex::Regex;

pub const MODEL: &str = "heuristic-v1";
const MAX_INPUT: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Features {
    pub words: f64,
    /// Markdown headings per 100 words.
    pub heading_density: f64,
    /// Fraction of non-empty lines that are bullets.
    pub bullet_ratio: f64,
    /// `**bold**` spans per 100 words.
    pub bold_density: f64,
    /// Generic security-template vocabulary per 100 words.
    pub template_density: f64,
    /// First-person empirical statements ("I ran", "I tested", "we observed").
    pub empirical: f64,
    /// Concrete artifacts: hex addresses, shell prompts, stack frames.
    pub concrete: f64,
    pub has_code_block: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Score {
    pub slop_probability: f64,
    pub model: &'static str,
    pub features: Features,
}

fn re(p: &str) -> Regex {
    Regex::new(p).expect("classifier regex")
}

static HEADING: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^#{1,6}\s+\S"));
static BULLET: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(?:[-*+]|\d{1,2}[.)])\s+\S"));
static BOLD: LazyLock<Regex> = LazyLock::new(|| re(r"\*\*[^*\n]{1,80}\*\*"));
static TEMPLATE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(?:impact|mitigation|remediation|recommendation|severity|attack vector|attacker|exploitation|malicious actor|arbitrary code|sensitive (?:data|information)|security implications?|best practices?|comprehensive|robust|ensure)\b",
    )
});
static EMPIRICAL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(?:i|we)\s+(?:ran|tested|observed|reproduced|compiled|built|bisected|confirmed|noticed|debugged|traced|fuzzed|attached)\b",
    )
});
static CONCRETE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?m)(?:\b0x[0-9a-f]{6,16}\b|^\s*\$\s+\S|^\s*#\d+\s+0x[0-9a-f]+|==\d+==|\bgdb\b|\bvalgrind\b|\bgit bisect\b)",
    )
});

fn cap(s: &str) -> &str {
    if s.len() <= MAX_INPUT {
        return s;
    }
    let mut end = MAX_INPUT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn features(title: &str, body: &str) -> Features {
    let body = cap(body);
    let words = body.split_whitespace().count().max(1) as f64;
    let per100 = |n: usize| n as f64 * 100.0 / words;
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    let bullets = lines.iter().filter(|l| BULLET.is_match(l)).count();
    let _ = title;
    Features {
        words,
        heading_density: per100(HEADING.find_iter(body).count()),
        bullet_ratio: if lines.is_empty() {
            0.0
        } else {
            bullets as f64 / lines.len() as f64
        },
        bold_density: per100(BOLD.find_iter(body).count()),
        template_density: per100(TEMPLATE.find_iter(body).count()),
        empirical: EMPIRICAL.find_iter(body).count().min(5) as f64,
        concrete: CONCRETE.find_iter(body).count().min(10) as f64,
        has_code_block: f64::from(u8::from(body.contains("```"))),
    }
}

/// Logistic over features; positive logit = slop.
pub fn score(title: &str, body: &str) -> Score {
    let f = features(title, body);
    let logit = -0.4
        + 0.35 * f.heading_density.min(6.0)
        + 1.2 * f.bullet_ratio
        + 0.25 * f.bold_density.min(8.0)
        + 0.30 * f.template_density.min(8.0)
        - 0.45 * f.empirical
        - 0.30 * f.concrete
        - 0.30 * f.has_code_block
        // Very short reports carry little signal either way; very long
        // polished ones are a known slop pattern.
        + if f.words > 900.0 { 0.4 } else { 0.0 };
    Score {
        slop_probability: 1.0 / (1.0 + (-logit).exp()),
        model: MODEL,
        features: f,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOP: &str = "## Summary\n**Critical** vulnerability.\n## Impact\n- An attacker could execute arbitrary code\n\
        - Sensitive data exposure\n- Comprehensive compromise\n## Mitigation\n- Ensure robust bounds checking\n\
        - Follow best practices\n## Severity\n**CVSS 9.8**";
    const REAL: &str = "I bisected this to commit 1a2b3c. I ran the test server and observed:\n```\n\
        $ ./src/curl -v http://127.0.0.1:9999/\n==4021==ERROR: AddressSanitizer: heap-buffer-overflow\n\
            #0 0x55d1c2a1b3f4 in ws_decode lib/ws.c:412\n```\nThe length field is read before the check.";

    #[test]
    fn separates_obvious_cases() {
        let s = score("Critical RCE", SLOP);
        let r = score("ws: heap overflow", REAL);
        assert!(s.slop_probability > 0.8, "{s:?}");
        assert!(r.slop_probability < 0.2, "{r:?}");
    }

    #[test]
    fn bounded_on_huge_input() {
        let big = "- **impact** attacker\n".repeat(100_000);
        let s = score("", &big);
        assert!(s.slop_probability.is_finite() && s.slop_probability <= 1.0);
    }
}
