//! Adversarial tests (agent F): hostile report text against the extractor.
//!
//! The `regex` crate is linear per search, but iterating matches can still
//! rescan text, and several regexes run per report. These inputs target each
//! pattern's worst shape at the full input cap and check total time, output
//! caps, span validity and UTF-8 boundaries.

use std::time::{Duration, Instant};

use extractor::{MAX_INPUT, MAX_REFS, extract, simhash, slop_rules};

/// Debug-build bound for one full extract + rules + simhash on 512 KiB. The
/// release bench measures the real latency target; this only catches
/// super-linear blowups (which take minutes, not seconds).
const BUDGET: Duration = Duration::from_secs(6);

fn fill(unit: &str) -> String {
    let mut s = String::with_capacity(MAX_INPUT + unit.len());
    while s.len() < MAX_INPUT {
        s.push_str(unit);
    }
    s
}

fn check_spans(body: &str) {
    let ex = extract("title `Curl_t_sym()` lib/t.c:1", body);
    assert!(ex.references.len() <= MAX_REFS);
    let capped = if body.len() > MAX_INPUT {
        let mut e = MAX_INPUT;
        while !body.is_char_boundary(e) {
            e -= 1;
        }
        &body[..e]
    } else {
        body
    };
    for r in &ex.references {
        if r.span_end == 0 {
            continue; // title mention
        }
        let (s, e) = (r.span_start as usize, r.span_end as usize);
        assert!(
            s <= e && e <= capped.len(),
            "span {s}..{e} out of range for {:?}",
            r
        );
        assert!(
            capped.is_char_boundary(s) && capped.is_char_boundary(e),
            "span {s}..{e} splits a char: {r:?}"
        );
        let text = &capped[s..e];
        assert!(
            text.starts_with(r.raw.as_str()),
            "raw {:?} is not the spanned text {:?}",
            r.raw,
            text
        );
    }
    for b in &ex.code_blocks {
        let (s, e) = (b.span_start as usize, b.span_end as usize);
        assert!(
            s <= e && e <= capped.len() && capped.is_char_boundary(s) && capped.is_char_boundary(e)
        );
        assert!(capped[s..e].contains(b.content.as_str()));
    }
}

#[test]
fn pathological_inputs_are_linear() {
    let cases: Vec<(&str, String)> = vec![
        // PATH: endless path characters after a valid file, no delimiter.
        ("path tail", format!(" a.c{}", fill("/a.c.b+-_"))),
        ("path starts", fill(" a/")),
        ("path:line", fill(" a.c:1234567")),
        // LINE_OF: repeated prefixes that never complete.
        ("line of", fill("line 1 of ")),
        ("lines range", fill("lines 1 - 2 in a/")),
        // BLOB_URL: many URL heads, path that never reaches an extension.
        ("blob", fill("https://h/o/r/blob/m/a/")),
        // INLINE_CODE / SIGNATURE: backticks with near-signatures.
        ("inline", fill("`static int f(a, b, c")),
        ("inline sig", fill("`int Curl_x(a)` ")),
        // IDENT_CALL / STRUCT.
        ("idents", fill("Curl_ab_cd ")),
        ("struct", fill("struct struct struct ")),
        ("call ws", fill("abc_def        ")),
        // FENCE: unclosed fences, fences with long info strings, ASan frames.
        ("fences", fill("```c\n")),
        ("fence info", format!("```{}", fill("x"))),
        (
            "asan",
            format!("```\n{}", fill("#1 0xdead in Curl_f /src/lib/a.c ")),
        ),
        ("asan tail", format!("```\n#1 0x1 in f {}", fill("a.c.c.c"))),
        // VERSION / CVE / CWE.
        ("versions", fill("v1.2.3 curl 8.4 ")),
        ("cve", fill("CVE-2023-1234567 CWE-1 ")),
        // Rules: hedged phrases and hashes everywhere.
        ("rules", fill("could potentially 0123456789abcdef ")),
        // Multibyte everywhere (char-boundary handling in caps and windows).
        ("multibyte", fill("ğ✓é𝄞 `Curl_ğ()` lib/ü.c ")),
    ];
    for (name, body) in cases {
        let t = Instant::now();
        check_spans(&body);
        let _ = slop_rules(&body[..64.min(body.len())], &body);
        let _ = simhash(&body);
        let took = t.elapsed();
        eprintln!("{name:>12}: {took:?}");
        assert!(took < BUDGET, "{name}: {took:?}");
    }
}

/// Deterministic fuzz: random mixes of markdown and claim tokens with
/// multibyte noise. Asserts no panic and valid spans.
#[test]
fn fuzz_spans_and_boundaries() {
    const TOKENS: &[&str] = &[
        "```",
        "```c\n",
        "\n",
        " ",
        "`",
        "(",
        ")",
        "lib/",
        "a.c",
        ":12",
        "line 3 of ",
        "struct ",
        "Curl_x",
        "_y(",
        "#0 0x1 in f ",
        "/src/lib/u.c:9",
        "https://github.com/o/r/blob/m/",
        "CVE-2024-1234",
        "ğ",
        "✓",
        "\u{202e}",
        "\u{0}",
        "\u{1b}[31m",
        "é",
        "attached ",
        "poc.c",
        "v1.2.3",
        "static int f(int a)",
        "#L10",
        ".",
        "-",
        "–",
        "\t",
    ];
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..3000 {
        let n = (next() % 200) as usize;
        let mut body = String::new();
        for _ in 0..n {
            body.push_str(TOKENS[(next() % TOKENS.len() as u64) as usize]);
        }
        check_spans(&body);
        let _ = slop_rules(&body, &body);
    }
}

/// Input just over the cap with a multibyte char straddling the cut.
#[test]
fn cap_boundary_with_multibyte() {
    for pad in 0..4 {
        let mut body = "x".repeat(MAX_INPUT - 2 + pad);
        body.push_str("𝄞 lib/url.c:10 `Curl_a()`");
        check_spans(&body);
        let ex = extract("", &body);
        assert!(ex.truncated);
    }
}
