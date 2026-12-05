//! Indexer latency on a real checkout.
//!
//! RG_BENCH_WORKTREE=<abs path> [RG_BENCH_ITERS=200] cargo bench -p indexer
//! Reports cold build, disk load, and p50/p95 per lookup kind. Skips if unset.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use indexer::{BuildOptions, Claim, ClaimKind, load_or_build};

const COMMIT: &str = "0000000000000000000000000000000000000000";

fn pct(mut v: Vec<Duration>, p: f64) -> Duration {
    v.sort_unstable();
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

fn report(name: &str, v: Vec<Duration>) {
    println!(
        "{name:<34} n={:<5} p50={:>9.1?} p95={:>9.1?} max={:>9.1?}",
        v.len(),
        pct(v.clone(), 0.50),
        pct(v.clone(), 0.95),
        pct(v, 1.0)
    );
}

fn main() {
    let Ok(wt) = std::env::var("RG_BENCH_WORKTREE") else {
        println!("lookup bench skipped: set RG_BENCH_WORKTREE to a checkout (e.g. curl)");
        return;
    };
    let iters: usize = std::env::var("RG_BENCH_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let cache = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bench-index");
    let _ = std::fs::remove_dir_all(&cache);
    let opt = BuildOptions::default();

    let t = Instant::now();
    let (idx, _) = load_or_build(Some(&cache), None, "be0c", COMMIT, &wt, &opt).expect("build");
    println!(
        "cold build ({} threads)               {:>9.1?}  files={} symbols={} idents={}",
        opt.threads,
        t.elapsed(),
        idx.file_count(),
        idx.symbol_count(),
        idx.data.idents.len()
    );
    let mut loads = Vec::new();
    for _ in 0..10 {
        let t = Instant::now();
        let (i2, hit) = load_or_build(Some(&cache), None, "be0c", COMMIT, &wt, &opt).expect("load");
        assert!(hit);
        loads.push(t.elapsed());
        drop(i2);
    }
    report("disk load (warm cache)", loads);

    // Pick real names from the index so the bench works on any repo.
    let real_sym = idx
        .data
        .symbols
        .iter()
        .find(|s| s.params > 0)
        .map(|s| s.name.clone())
        .expect("a function");
    let real_file = idx
        .data
        .files
        .iter()
        .find(|f| f.lines > 50)
        .map(|f| f.path.clone())
        .expect("a file");
    let cases: Vec<(&str, Claim)> = vec![
        (
            "symbol FOUND",
            Claim {
                kind: ClaimKind::Symbol,
                raw: &real_sym,
                normalized: &real_sym,
                file: "",
                line: 0,
            },
        ),
        (
            "symbol NOT_FOUND (+candidates)",
            Claim {
                kind: ClaimKind::Symbol,
                raw: "",
                normalized: "Curl_ws_frame_parse_header",
                file: "",
                line: 0,
            },
        ),
        (
            "file FOUND",
            Claim {
                kind: ClaimKind::File,
                raw: "",
                normalized: &real_file,
                file: "",
                line: 0,
            },
        ),
        (
            "file NOT_FOUND (+candidates)",
            Claim {
                kind: ClaimKind::File,
                raw: "",
                normalized: "lib/ws_frame_parser.c",
                file: "",
                line: 0,
            },
        ),
        (
            "line FOUND (reads file)",
            Claim {
                kind: ClaimKind::Line,
                raw: "",
                normalized: &real_file,
                file: &real_file,
                line: 40,
            },
        ),
        (
            "line MISMATCH",
            Claim {
                kind: ClaimKind::Line,
                raw: "",
                normalized: &real_file,
                file: &real_file,
                line: 999_999,
            },
        ),
    ];
    for (name, c) in &cases {
        let mut v = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t = Instant::now();
            std::hint::black_box(idx.resolve(c));
            v.push(t.elapsed());
        }
        report(name, v);
    }

    // A 30-reference batch: 10 found, 10 missing symbols, 5 lines, 5 files.
    let missing: Vec<String> = (0..10)
        .map(|i| format!("Curl_invented_helper_{i}"))
        .collect();
    let mut batch: Vec<Claim> = Vec::new();
    for s in idx.data.symbols.iter().filter(|s| s.params >= 0).take(10) {
        batch.push(Claim {
            kind: ClaimKind::Symbol,
            raw: "",
            normalized: &s.name,
            file: "",
            line: 0,
        });
    }
    for m in &missing {
        batch.push(Claim {
            kind: ClaimKind::Symbol,
            raw: "",
            normalized: m,
            file: "",
            line: 0,
        });
    }
    for i in 0..5 {
        batch.push(Claim {
            kind: ClaimKind::Line,
            raw: "",
            normalized: &real_file,
            file: &real_file,
            line: 10 + i,
        });
        batch.push(Claim {
            kind: ClaimKind::File,
            raw: "",
            normalized: &real_file,
            file: "",
            line: 0,
        });
    }
    let mut v = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        for c in &batch {
            std::hint::black_box(idx.resolve(c));
        }
        v.push(t.elapsed());
    }
    report(&format!("batch of {} refs", batch.len()), v);

    // Extraction on a typical slop-style report.
    let body = include_str!("../../../examples/reports/slop-demo.md");
    let mut v = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        std::hint::black_box(extractor::extract("title", body));
        v.push(t.elapsed());
    }
    report("extract (slop-demo.md)", v);
    let _ = std::fs::remove_dir_all(&cache);
}
