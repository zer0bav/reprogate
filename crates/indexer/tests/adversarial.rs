//! Adversarial tests (agent F): hostile repository + hostile report.
//!
//! The reporter picks the repository, so file names, symbol names and the
//! claims looked up against them are all attacker-controlled. Lookups run on
//! blocking engine threads that a client timeout does not stop, so each one
//! must be bounded no matter what the index contains.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use indexer::{
    Claim, ClaimKind, FileEntry, INDEX_VERSION, Index, IndexData, Lang, Status, SymKind, Symbol,
};

/// Debug builds are ~10-30x slower than release; the bound is generous on
/// purpose and still far below the unbounded behaviour (tens of seconds).
const BUDGET: Duration = Duration::from_millis(1500);

fn index(files: Vec<String>, symbols: Vec<String>) -> Index {
    let files: Vec<FileEntry> = files
        .into_iter()
        .map(|path| FileEntry {
            lang: Lang::from_path(&path),
            path,
            lines: 10,
            bytes: 100,
        })
        .collect();
    let symbols = symbols
        .into_iter()
        .map(|name| Symbol {
            name,
            kind: SymKind::Function,
            file: 0,
            line: 1,
            signature: String::new(),
            params: -1,
        })
        .collect();
    let data = IndexData {
        version: INDEX_VERSION,
        repo_key: "ab".into(),
        commit: "a".repeat(40),
        files,
        symbols,
        idents: Vec::new(),
        skipped_symlinks: 0,
        skipped_large: 0,
        build_ms: 0,
    };
    Index::new(data, PathBuf::from("/nonexistent"))
}

/// Deterministic permutations of `base`: same length and byte histogram, so
/// the histogram lower bound never prunes and every name costs a full DP.
fn permutations(base: &str, n: usize) -> Vec<String> {
    let mut bytes = base.as_bytes().to_vec();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..n)
        .map(|_| {
            for i in (1..bytes.len()).rev() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                bytes.swap(i, (x % (i as u64 + 1)) as usize);
            }
            String::from_utf8(bytes.clone()).unwrap()
        })
        .collect()
}

fn claim<'a>(kind: ClaimKind, s: &'a str) -> Claim<'a> {
    Claim {
        kind,
        raw: s,
        normalized: s,
        file: "",
        line: 0,
    }
}

// F-03a: NOT_FOUND file claim whose basename shares its histogram with every
// file in a hostile repo: one edit-distance DP per file (255x255 cells each).
#[test]
fn nearest_basename_search_is_bounded() {
    let base = format!("{}.c", "ab_".repeat(80)); // 242 bytes
    let names = permutations(&base, 20_000);
    let idx = index(names.iter().map(|n| format!("d/{n}")).collect(), vec![]);
    let want = format!("{}.c", "ba_".repeat(80));
    let t = Instant::now();
    let r = idx.resolve(&claim(ClaimKind::File, &want));
    let took = t.elapsed();
    assert_eq!(r.status, Status::NotFound);
    assert!(took < BUDGET, "one file lookup took {took:?}");
}

// F-03b: same against symbol names (up to 128 bytes, millions per repo).
#[test]
fn nearest_symbol_search_is_bounded() {
    let base = "Ab_".repeat(42); // 126 bytes
    let idx = index(vec!["a.c".into()], permutations(&base, 60_000));
    // The name index is built once per loaded index (cost ~ index size);
    // what must be bounded is each further claim (up to 512 per report).
    let _ = idx.resolve(&claim(ClaimKind::Symbol, "warm_up_name"));
    let want = "bA_".repeat(42);
    let t = Instant::now();
    let r = idx.resolve(&claim(ClaimKind::Symbol, &want));
    let took = t.elapsed();
    assert_eq!(r.status, Status::NotFound);
    assert!(took < BUDGET, "one symbol lookup took {took:?}");
}

// F-03c: token pass. Every symbol shares every token of the claim, so each
// claim token walks a posting list as long as the symbol table.
#[test]
fn token_overlap_search_is_bounded() {
    let toks: Vec<String> = (0..40).map(|i| format!("t{i:02}x")).collect();
    let syms: Vec<String> = (0..120_000)
        .map(|i| format!("{}_{i}", toks.join("_")))
        .map(|s| s.chars().take(128).collect())
        .collect();
    let idx = index(vec!["a.c".into()], syms);
    let want: String = toks.join("_").chars().take(120).collect::<String>() + "_zz";
    let t = Instant::now();
    let _ = idx.resolve(&claim(ClaimKind::Symbol, &want));
    let took = t.elapsed();
    assert!(took < BUDGET, "one token lookup took {took:?}");
}

// F-03d: a claim with hundreds of path components against a repo where every
// file has the claimed basename: suffix search was O(components x files)
// with an allocation per comparison.
#[test]
fn deep_path_suffix_search_is_bounded() {
    let files: Vec<String> = (0..100_000).map(|i| format!("d{i}/x.c")).collect();
    let idx = index(files, vec![]);
    let want = format!("{}x.c", "q/".repeat(250));
    let t = Instant::now();
    let r = idx.resolve(&claim(ClaimKind::File, &want));
    let took = t.elapsed();
    assert_eq!(
        r.status,
        Status::Fuzzy,
        "basename exists, directories do not"
    );
    assert!(took < BUDGET, "one path lookup took {took:?}");
}

// Regression for the suffix rewrite: same answers as before.
#[test]
fn suffix_matching_semantics() {
    let idx = index(
        vec![
            "lib/vtls/openssl.c".into(),
            "src/vtls/openssl.c".into(),
            "lib/url.c".into(),
            "include/curl/curl.h".into(),
        ],
        vec![],
    );
    let r = idx.resolve(&claim(ClaimKind::File, "curl/lib/url.c"));
    assert_eq!(
        (r.status, r.matched_path.as_str()),
        (Status::Found, "lib/url.c")
    );
    let r = idx.resolve(&claim(ClaimKind::File, "vtls/openssl.c"));
    assert_eq!(r.status, Status::Found);
    assert_eq!(r.candidates.len(), 2, "{r:?}");
    let r = idx.resolve(&claim(ClaimKind::File, "other/dir/url.c"));
    assert_eq!(r.status, Status::Fuzzy);
    let r = idx.resolve(&claim(ClaimKind::File, "url.c"));
    assert_eq!(r.status, Status::Found);
    let r = idx.resolve(&claim(ClaimKind::File, "x/curl/curl.h"));
    assert_eq!(r.status, Status::Found, "two trailing components match");
}
