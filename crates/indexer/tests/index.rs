use std::fs;
use std::path::PathBuf;

use indexer::{BuildOptions, CacheError, Claim, ClaimKind, Index, Status, load_or_build};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// A throwaway repo under the cargo target dir (never /tmp: it is RAM here).
fn fixture(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("lib/vtls")).unwrap();
    fs::create_dir_all(root.join("include/curl")).unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::write(
        root.join(".git/secret.c"),
        "int git_internal_fn(void) { return 0; }\n",
    )
    .unwrap();
    fs::write(
        root.join("lib/cookie.c"),
        "/* cookie handling */\n#include \"cookie.h\"\n\nstatic void\nfreecookie(struct Cookie *co)\n{\n  free(co->name);\n}\n\n\
         struct Cookie *Curl_cookie_add(struct Curl_easy *data, struct CookieInfo *c, bool httpheader,\n\
                                        bool noexpire, const char *lineptr, const char *domain,\n\
                                        const char *path, bool secure)\n{\n  return NULL;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("lib/vtls/openssl.c"),
        "int ossl_init(void) { return CURL_MAGIC_MACRO; }\n",
    )
    .unwrap();
    fs::write(
        root.join("include/curl/curl.h"),
        "#define CURL_MAGIC_MACRO 1\nCURL_EXTERN CURLcode curl_easy_perform(CURL *curl);\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", root.join("lib/evil.c")).unwrap();
        std::os::unix::fs::symlink("/etc", root.join("lib/etcdir")).unwrap();
    }
    root
}

fn index(name: &str) -> Index {
    let root = fixture(name);
    let (idx, hit) = load_or_build(
        None,
        None,
        "abcd1234",
        COMMIT,
        root.to_str().unwrap(),
        &BuildOptions::default(),
    )
    .unwrap();
    assert!(!hit);
    idx
}

fn claim(kind: ClaimKind, s: &str) -> Claim<'_> {
    Claim {
        kind,
        raw: s,
        normalized: s,
        file: "",
        line: 0,
    }
}

#[test]
fn walk_skips_symlinks_and_git() {
    let idx = index("walk");
    let paths: Vec<&str> = idx.data.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"lib/cookie.c"));
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("evil") || p.contains("etcdir") || p.starts_with(".git")),
        "{paths:?}"
    );
    assert!(idx.data.skipped_symlinks >= 2);
    assert_eq!(
        idx.resolve(&claim(ClaimKind::Symbol, "git_internal_fn"))
            .status,
        Status::NotFound
    );
}

#[test]
fn paths() {
    let idx = index("paths");
    let r = |s| idx.resolve(&claim(ClaimKind::File, s));
    assert_eq!(r("lib/cookie.c").status, Status::Found);
    assert_eq!(r("cookie.c").status, Status::Found);
    let s = r("src/lib/cookie.c");
    assert_eq!(
        (s.status, s.matched_path.as_str()),
        (Status::Found, "lib/cookie.c")
    );
    assert_eq!(r("lib/http/cookie.c").status, Status::Fuzzy);
    let nf = r("lib/cookies.c");
    assert_eq!(nf.status, Status::NotFound);
    assert!(
        nf.candidates.contains(&"lib/cookie.c".to_string()),
        "{nf:?}"
    );
    // Traversal and symlink escapes.
    assert_eq!(r("../../../etc/passwd").status, Status::Rejected);
    assert_eq!(r("lib/../../etc/shadow").status, Status::Rejected);
    assert_eq!(r("lib/evil.c").status, Status::NotFound);
    assert_eq!(r("lib/etcdir/passwd").status, Status::NotFound);
}

#[test]
fn lines() {
    let idx = index("lines");
    let line = |f, n| {
        idx.resolve(&Claim {
            kind: ClaimKind::Line,
            raw: "",
            normalized: f,
            file: f,
            line: n,
        })
    };
    let ok = line("lib/cookie.c", 7);
    assert_eq!(ok.status, Status::Found);
    assert_eq!(ok.snippet, "free(co->name);");
    let bad = line("lib/cookie.c", 1337);
    assert_eq!(bad.status, Status::Mismatch);
    assert!(bad.note.contains("has 15 lines"), "{}", bad.note);
    assert_eq!(line("lib/nope.c", 3).status, Status::NotFound);
}

#[test]
fn symbols() {
    let idx = index("symbols");
    let r = |s| idx.resolve(&claim(ClaimKind::Symbol, s));
    let f = r("Curl_cookie_add");
    assert_eq!(
        (f.status, f.matched_path.as_str(), f.matched_line),
        (Status::Found, "lib/cookie.c", 10)
    );
    assert_eq!(r("freecookie()").status, Status::Found);
    assert_eq!(r("struct Cookie").status, Status::Found); // used, not defined here
    assert_eq!(r("CURL_MAGIC_MACRO").status, Status::Found);
    assert_eq!(r("curl_easy_perform").status, Status::Found);
    assert_eq!(r("curl_cookie_add").status, Status::Fuzzy);
    let nf = r("Curl_cookie_add_secure_v2");
    assert_eq!(nf.status, Status::NotFound);
    assert!(
        nf.candidates.contains(&"Curl_cookie_add".to_string()),
        "{nf:?}"
    );
}

#[test]
fn signatures() {
    let idx = index("sigs");
    let sig = |raw| {
        idx.resolve(&Claim {
            kind: ClaimKind::Signature,
            raw,
            normalized: "Curl_cookie_add",
            file: "",
            line: 0,
        })
    };
    let m = sig("struct Cookie *Curl_cookie_add(struct Curl_easy *data, const char *lineptr)");
    assert_eq!(m.status, Status::Mismatch);
    assert!(
        m.note.contains("claimed 2 parameters; defined with 8"),
        "{}",
        m.note
    );
    let ok = sig(
        "struct Cookie *Curl_cookie_add(struct Curl_easy *data, struct CookieInfo *c, bool h, bool n, const char *l, const char *d, const char *p, bool s)",
    );
    assert_eq!(ok.status, Status::Found);
}

#[test]
fn cache_roundtrip_and_validation() {
    let root = fixture("cache");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cache-dir");
    let _ = fs::remove_dir_all(&dir);
    let opt = BuildOptions::default();
    let wt = root.to_str().unwrap();
    let (a, hit1) = load_or_build(Some(&dir), None, "abcd1234", COMMIT, wt, &opt).unwrap();
    let (b, hit2) = load_or_build(Some(&dir), None, "abcd1234", COMMIT, wt, &opt).unwrap();
    assert!(!hit1 && hit2);
    assert_eq!(a.file_count(), b.file_count());
    assert_eq!(a.symbol_count(), b.symbol_count());

    let bad = |key: &str, commit: &str, wt: &str, allow: Option<&std::path::Path>| {
        matches!(
            load_or_build(Some(&dir), allow, key, commit, wt, &opt),
            Err(CacheError::Invalid(_))
        )
    };
    assert!(bad("../x", COMMIT, wt, None));
    assert!(bad("abcd", "HEAD", wt, None));
    assert!(bad("abcd", COMMIT, "relative/path", None));
    let elsewhere = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("allowed-root");
    fs::create_dir_all(&elsewhere).unwrap();
    assert!(bad("abcd", COMMIT, wt, Some(&elsewhere)));
}
