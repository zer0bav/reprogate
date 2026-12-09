//! Reference extraction: files, file:line, symbols, signatures, versions, CVE/CWE, code blocks.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::{MAX_BLOCKS, MAX_INPUT, MAX_REFS, cap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefKind {
    File,
    Symbol,
    Line,
    Version,
    Cve,
    Cwe,
    Signature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub kind: RefKind,
    /// Exact text from the report.
    pub raw: String,
    /// Path relative to repo root, bare symbol name, or upper-cased id.
    pub normalized: String,
    /// For Line: the file the line belongs to.
    pub file: String,
    pub line: u32,
    pub span_start: u32,
    pub span_end: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeBlock {
    pub lang: String,
    pub content: String,
    pub span_start: u32,
    pub span_end: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Extraction {
    pub references: Vec<Reference>,
    pub code_blocks: Vec<CodeBlock>,
    pub truncated: bool,
}

/// Byte that replaces fenced-block content in the prose copy.
const MASK: u8 = 0x01;

const EXT: &str = r"(?:c|h|cc|cpp|cxx|hpp|hh|go|rs|py|js|mjs|ts|java|rb|php|pl|sh|m4|cmake)";

static FENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)```[ \t]*([A-Za-z0-9_+.-]*)[^\n]*\n(.*?)```").unwrap());
static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?:^|[\s`'(\[<])((?:\.?/)?(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.{EXT})(?::(\d{{1,7}}))?\b"
    ))
    .unwrap()
});
static LINE_OF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\blines?\s+(\d{{1,7}})(?:\s*[-–]\s*\d{{1,7}})?\s+(?:of|in)\s+`?((?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.{EXT})\b"
    ))
    .unwrap()
});
/// Source links: github.com/o/r/blob/<ref>/lib/x.c#L420 (also GitLab "/-/blob/").
static BLOB_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"https?://[A-Za-z0-9.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:-/)?blob/[A-Za-z0-9_.-]+/((?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.{EXT})(?:#L(\d{{1,7}}))?"
    ))
    .unwrap()
});
static INLINE_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`([^`\n]{1,200})`").unwrap());
static IDENT_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]{2,63})\s*\(").unwrap());
static IDENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:struct\s+|enum\s+|union\s+)?([A-Za-z_][A-Za-z0-9_]{2,63})(?:\(\))?$").unwrap()
});
static STRUCT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:struct|union|enum)\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b").unwrap()
});
/// A claimed signature: `type name(args)` on one line inside inline code.
static SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:static\s+|const\s+|unsigned\s+|struct\s+)*[A-Za-z_][A-Za-z0-9_]*[\s*]+\**([A-Za-z_][A-Za-z0-9_]{2,63})\s*\(([^()]{0,160})\)\s*;?\s*$").unwrap()
});
static CVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bCVE-(\d{4})-(\d{4,7})\b").unwrap());
static CWE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bCWE-(\d{1,4})\b").unwrap());
static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:curl|libcurl|version|ver\.?|v)\s*[:=]?\s*(\d{1,3}\.\d{1,3}(?:\.\d{1,4})?)\b",
    )
    .unwrap()
});
/// Sanitizer frame: "#3 0x55d4 in Curl_foo /src/curl/lib/foo.c:123:9"
static ASAN_FRAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"#\d{{1,3}}\s+0x[0-9a-fA-F]+\s+in\s+([A-Za-z_][A-Za-z0-9_]{{1,63}})\s+(\S+?\.{EXT}):(\d{{1,7}})"
    ))
    .unwrap()
});

/// Words that look like calls in prose but are not project symbols.
static STOP_SYMBOLS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        // keywords / operators
        "if",
        "for",
        "while",
        "switch",
        "return",
        "sizeof",
        "typeof",
        "alignof",
        "defined",
        "case",
        "else",
        // libc / POSIX: present in reports, never defined in the repo
        "strcpy",
        "strncpy",
        "strcat",
        "strncat",
        "strlen",
        "strnlen",
        "strcmp",
        "strncmp",
        "strcasecmp",
        "strdup",
        "strndup",
        "strchr",
        "strrchr",
        "strstr",
        "strtok",
        "strtol",
        "strtoul",
        "strtoll",
        "sprintf",
        "snprintf",
        "vsnprintf",
        "printf",
        "fprintf",
        "vprintf",
        "scanf",
        "sscanf",
        "fscanf",
        "malloc",
        "calloc",
        "realloc",
        "free",
        "memcpy",
        "memmove",
        "memset",
        "memcmp",
        "memchr",
        "fopen",
        "fclose",
        "fread",
        "fwrite",
        "fgets",
        "fputs",
        "fileno",
        "fseek",
        "ftell",
        "fflush",
        "open",
        "close",
        "read",
        "write",
        "recv",
        "send",
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "select",
        "poll",
        "getenv",
        "setenv",
        "atoi",
        "atol",
        "abort",
        "exit",
        "assert",
        "main",
        "gets",
        "inet_ntop",
        "inet_pton",
        "getaddrinfo",
        "freeaddrinfo",
        "gethostbyname",
        "time",
        "rand",
        "srand",
        // common prose false positives
        "e.g",
        "i.e",
        "etc",
        "see",
        "and",
        "the",
        "function",
        "method",
        "call",
        "line",
        "file",
        "note",
        // other languages' builtins
        "print",
        "len",
        "range",
        "str",
        "int",
        "fmt",
        "make",
        "append",
        "panic",
        "println",
        "require",
    ]
    .into_iter()
    .collect()
});

/// Extract references and code blocks from a report.
pub fn extract(title: &str, body: &str) -> Extraction {
    let (body, truncated) = cap(body, MAX_INPUT);
    let mut out = Extraction {
        truncated,
        ..Default::default()
    };
    let mut seen: HashSet<(RefKind, String, u32)> = HashSet::new();
    let mut push = |out: &mut Extraction, r: Reference| {
        if out.references.len() < MAX_REFS && seen.insert((r.kind, r.normalized.clone(), r.line)) {
            out.references.push(r);
        }
    };

    // 1. Fenced blocks: record them, mask them out of the prose.
    let mut prose = body.as_bytes().to_vec();
    for m in FENCE.captures_iter(body) {
        let whole = m.get(0).unwrap();
        let content = m.get(2).unwrap();
        if out.code_blocks.len() < MAX_BLOCKS {
            out.code_blocks.push(CodeBlock {
                lang: m.get(1).map_or("", |l| l.as_str()).to_ascii_lowercase(),
                content: content.as_str().to_string(),
                span_start: whole.start() as u32,
                span_end: whole.end() as u32,
            });
        }
        // Sanitizer frames inside blocks are claims about the source.
        for f in ASAN_FRAME.captures_iter(content.as_str()) {
            let off = content.start();
            let g = f.get(0).unwrap();
            let file = normalize_path(f.get(2).unwrap().as_str());
            let line: u32 = f.get(3).unwrap().as_str().parse().unwrap_or(0);
            let sym = f.get(1).unwrap().as_str();
            let (s, e) = ((off + g.start()) as u32, (off + g.end()) as u32);
            if !STOP_SYMBOLS.contains(sym) && !sym.starts_with("__") {
                push(&mut out, mk(RefKind::Symbol, g.as_str(), sym, "", 0, s, e));
            }
            push(
                &mut out,
                mk(
                    RefKind::Line,
                    g.as_str(),
                    &format!("{file}:{line}"),
                    &file,
                    line,
                    s,
                    e,
                ),
            );
        }
        // Mask the block (same length keeps spans valid). SOH, not spaces: no
        // prose regex accepts it, so no match (`\s+`, `\s*\(`) can bridge
        // the text before and after a block into one claim.
        for b in &mut prose[whole.start()..whole.end()] {
            if *b != b'\n' {
                *b = MASK;
            }
        }
    }
    // Masking replaced whole bytes of multi-byte chars only inside blocks with an ASCII byte,
    // so the result is valid UTF-8.
    let prose = String::from_utf8(prose).unwrap_or_default();

    for (i, text) in [title, prose.as_str()].into_iter().enumerate() {
        // Spans index into the body; title matches carry an empty span.
        let is_title = i == 0;
        let span = |s: usize, e: usize| {
            if is_title {
                (0, 0)
            } else {
                (s as u32, e as u32)
            }
        };

        // 2. "line N of file.c"
        for c in LINE_OF.captures_iter(text) {
            let g = c.get(0).unwrap();
            let line: u32 = c[1].parse().unwrap_or(0);
            let file = normalize_path(&c[2]);
            let (s, e) = span(g.start(), g.end());
            push(&mut out, mk(RefKind::File, g.as_str(), &file, "", 0, s, e));
            push(
                &mut out,
                mk(
                    RefKind::Line,
                    g.as_str(),
                    &format!("{file}:{line}"),
                    &file,
                    line,
                    s,
                    e,
                ),
            );
        }
        // 2b. source links (the plain path regex skips paths inside URLs)
        for c in BLOB_URL.captures_iter(text) {
            let g = c.get(0).unwrap();
            let file = normalize_path(&c[1]);
            let (s, e) = span(g.start(), g.end());
            push(&mut out, mk(RefKind::File, g.as_str(), &file, "", 0, s, e));
            if let Some(l) = c.get(2) {
                let line: u32 = l.as_str().parse().unwrap_or(0);
                push(
                    &mut out,
                    mk(
                        RefKind::Line,
                        g.as_str(),
                        &format!("{file}:{line}"),
                        &file,
                        line,
                        s,
                        e,
                    ),
                );
            }
        }
        // 3. paths and path:line
        for c in PATH.captures_iter(text) {
            let p = c.get(1).unwrap();
            if looks_like_domain(p.as_str()) {
                continue;
            }
            let file = normalize_path(p.as_str());
            let end = c.get(2).map_or(p.end(), |l| l.end());
            let (s, e) = span(p.start(), end);
            push(
                &mut out,
                mk(RefKind::File, &text[p.start()..end], &file, "", 0, s, e),
            );
            if let Some(l) = c.get(2) {
                let line: u32 = l.as_str().parse().unwrap_or(0);
                push(
                    &mut out,
                    mk(
                        RefKind::Line,
                        &text[p.start()..end],
                        &format!("{file}:{line}"),
                        &file,
                        line,
                        s,
                        e,
                    ),
                );
            }
        }
        // 4. inline code: identifiers and signatures
        for c in INLINE_CODE.captures_iter(text) {
            let inner = c.get(1).unwrap();
            let (s, e) = span(inner.start(), inner.end());
            if let Some(sig) = SIGNATURE.captures(inner.as_str()) {
                let name = &sig[1];
                if !STOP_SYMBOLS.contains(name) {
                    push(
                        &mut out,
                        mk(RefKind::Signature, inner.as_str(), name, "", 0, s, e),
                    );
                    continue;
                }
            }
            if let Some(id) = IDENT.captures(inner.as_str().trim()) {
                let name = &id[1];
                if is_project_symbol(name) {
                    push(
                        &mut out,
                        mk(RefKind::Symbol, inner.as_str(), name, "", 0, s, e),
                    );
                }
            }
        }
        // 5. calls in prose: foo_bar(
        for c in IDENT_CALL.captures_iter(text) {
            let g = c.get(1).unwrap();
            if is_project_symbol(g.as_str()) {
                let (s, e) = span(g.start(), g.end());
                push(
                    &mut out,
                    mk(RefKind::Symbol, g.as_str(), g.as_str(), "", 0, s, e),
                );
            }
        }
        for c in STRUCT.captures_iter(text) {
            let g = c.get(0).unwrap();
            let name = &c[1];
            if is_project_symbol(name) {
                let (s, e) = span(g.start(), g.end());
                push(&mut out, mk(RefKind::Symbol, g.as_str(), name, "", 0, s, e));
            }
        }
        // 6. ids and versions (uncheckable by the indexer, still useful signals)
        for c in CVE.captures_iter(text) {
            let g = c.get(0).unwrap();
            let (s, e) = span(g.start(), g.end());
            push(
                &mut out,
                mk(
                    RefKind::Cve,
                    g.as_str(),
                    &format!("CVE-{}-{}", &c[1], &c[2]),
                    "",
                    0,
                    s,
                    e,
                ),
            );
        }
        for c in CWE.captures_iter(text) {
            let g = c.get(0).unwrap();
            let (s, e) = span(g.start(), g.end());
            push(
                &mut out,
                mk(
                    RefKind::Cwe,
                    g.as_str(),
                    &format!("CWE-{}", &c[1]),
                    "",
                    0,
                    s,
                    e,
                ),
            );
        }
        for c in VERSION.captures_iter(text) {
            let g = c.get(0).unwrap();
            let (s, e) = span(g.start(), g.end());
            push(
                &mut out,
                mk(RefKind::Version, g.as_str(), &c[1], "", 0, s, e),
            );
        }
    }
    // 6. Drop the reporter's own artifacts and system headers: they are not
    //    claims about the project, and counting them as "missing" flags
    //    genuine reports (bench: a valid CVE report citing its exploit.c).
    out.references
        .retain(|r| !is_reporter_artifact(r, body) && !is_system_header(r) && !is_env_var(r, body));
    out
}

/// An ALL_CAPS symbol the report uses as a shell environment variable
/// (`export LD_LIBRARY_PATH=...`, `$PATH`, `${CC}`): not a claim about the
/// project's code (bench: a valid CVE report's build instructions).
fn is_env_var(r: &Reference, body: &str) -> bool {
    let name = r.normalized.as_str();
    if r.kind != RefKind::Symbol
        || name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        || !name.as_bytes()[0].is_ascii_uppercase()
    {
        return false;
    }
    let bytes = body.as_bytes();
    let mut from = 0;
    while let Some(i) = body[from..].find(name) {
        let start = from + i;
        let end = start + name.len();
        from = end;
        let prev = if start > 0 { bytes[start - 1] } else { b'\n' };
        let next = bytes.get(end).copied().unwrap_or(b' ');
        if prev.is_ascii_alphanumeric() || prev == b'_' || next.is_ascii_alphanumeric() || next == b'_' {
            continue;
        }
        // `$NAME` or `${NAME}`
        if prev == b'$' || (prev == b'{' && start >= 2 && bytes[start - 2] == b'$') {
            return true;
        }
        // `NAME=value` at line start or after whitespace/export (shell assignment, no spaces)
        if next == b'=' && bytes.get(end + 1) != Some(&b'=') && matches!(prev, b'\n' | b' ' | b'\t' | b'`') {
            return true;
        }
    }
    false
}

/// libc / POSIX / OS headers: never part of the project tree.
static SYSTEM_HEADERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "assert.h",
        "ctype.h",
        "errno.h",
        "fcntl.h",
        "float.h",
        "inttypes.h",
        "limits.h",
        "locale.h",
        "malloc.h",
        "math.h",
        "netdb.h",
        "poll.h",
        "pthread.h",
        "setjmp.h",
        "signal.h",
        "stdarg.h",
        "stdbool.h",
        "stddef.h",
        "stdint.h",
        "stdio.h",
        "stdlib.h",
        "string.h",
        "strings.h",
        "termios.h",
        "time.h",
        "unistd.h",
        "wchar.h",
        "windows.h",
        "winsock2.h",
        "ws2tcpip.h",
        "dlfcn.h",
        "dirent.h",
        "pwd.h",
        "grp.h",
        "syslog.h",
    ]
    .into_iter()
    .collect()
});

fn is_system_header(r: &Reference) -> bool {
    if !matches!(r.kind, RefKind::File | RefKind::Line) {
        return false;
    }
    let path = if r.kind == RefKind::Line {
        &r.file
    } else {
        &r.normalized
    };
    let (dir, base) = path.rsplit_once('/').unwrap_or(("", path));
    SYSTEM_HEADERS.contains(base)
        || matches!(
            dir,
            "sys" | "netinet" | "arpa" | "linux" | "bits" | "asm" | "openssl"
        ) && base.ends_with(".h")
}

/// Bare file names that are almost always the reporter's PoC, not project files.
static POC_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:exploit|poc|pwn|repro|reproducer|crash|payload|attack|testcase|trigger|fuzz_?input|malicious|evil)[\w.-]*\.[a-z0-9]+$")
        .unwrap()
});

/// Ownership wording right next to a mention: "the attached exploit.c",
/// "the `ATTACK_SPEED` define of the code", "compile poc.c".
static OWNED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:attached|attachment|my (?:poc|exploit|code|program|script|server|client|test)|(?:the|this|our) (?:poc|exploit|script|reproducer|attached)|of the code|in the code below|compiled?|save (?:it |this )?as)\b")
        .unwrap()
});

const OWNED_WINDOW: usize = 48;

fn is_reporter_artifact(r: &Reference, body: &str) -> bool {
    match r.kind {
        RefKind::File if !r.normalized.contains('/') && POC_FILE.is_match(&r.normalized) => true,
        RefKind::File | RefKind::Symbol => {
            if r.span_end == 0 || r.span_end as usize > body.len() {
                return false; // title mention or no span
            }
            let mut lo = (r.span_start as usize).saturating_sub(OWNED_WINDOW);
            while !body.is_char_boundary(lo) {
                lo -= 1;
            }
            let mut hi = (r.span_end as usize + OWNED_WINDOW).min(body.len());
            while !body.is_char_boundary(hi) {
                hi += 1;
            }
            // Same sentence only: do not reach across a full stop or newline.
            let before = &body[lo..r.span_start as usize];
            let before = before.rsplit(['.', '\n']).next().unwrap_or(before);
            let after = &body[r.span_end as usize..hi];
            let after = after.split(['\n']).next().unwrap_or(after);
            OWNED.is_match(before) || OWNED.is_match(after)
        }
        _ => false,
    }
}

fn mk(kind: RefKind, raw: &str, norm: &str, file: &str, line: u32, s: u32, e: u32) -> Reference {
    Reference {
        kind,
        raw: raw.chars().take(200).collect(),
        normalized: norm.to_string(),
        file: file.to_string(),
        line,
        span_start: s,
        span_end: e,
    }
}

/// Repo-relative form: strip "./", leading "/", diff prefixes "a/" "b/", and
/// absolute build paths down to a known top-level dir when present.
/// The indexer still does its own safety checks; this is cosmetic.
pub(crate) fn normalize_path(p: &str) -> String {
    let mut p = p.trim_matches(|c| c == '`' || c == '\'' || c == '"');
    for pre in ["./", "a/", "b/"] {
        if let Some(rest) = p.strip_prefix(pre) {
            p = rest;
        }
    }
    let p = p.trim_start_matches('/');
    // "/src/curl/lib/url.c" -> "lib/url.c" when a common top-level dir appears.
    for top in [
        "lib/",
        "src/",
        "include/",
        "tests/",
        "docs/",
        "packages/",
        "scripts/",
        "cmd/",
        "pkg/",
        "internal/",
        "crates/",
    ] {
        if let Some(i) = p.find(&format!("/{top}")) {
            return p[i + 1..].to_string();
        }
    }
    p.to_string()
}

fn looks_like_domain(p: &str) -> bool {
    // "example.com" style tokens without a slash that end in .sh/.pl are often hosts or tools.
    !p.contains('/') && (p.starts_with("www.") || p.matches('.').count() > 2)
}

/// A name worth checking against the index: not libc, not a keyword, and
/// shaped like a project identifier (has '_' or mixed case or a known prefix).
fn is_project_symbol(name: &str) -> bool {
    if STOP_SYMBOLS.contains(name) || name.len() < 4 || name.starts_with("__") {
        return false;
    }
    let has_us = name.contains('_');
    let mixed = name.chars().any(|c| c.is_ascii_uppercase())
        && name.chars().any(|c| c.is_ascii_lowercase());
    has_us || mixed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_links() {
        let ex = extract(
            "",
            "located at https://github.com/curl/curl/blob/master/lib/transfer.c#L420.",
        );
        let norms: Vec<&str> = ex
            .references
            .iter()
            .map(|r| r.normalized.as_str())
            .collect();
        assert!(
            norms.contains(&"lib/transfer.c") && norms.contains(&"lib/transfer.c:420"),
            "{norms:?}"
        );
    }

    #[test]
    fn reporter_artifacts_and_system_headers_are_not_claims() {
        let body = "1. Compile exploit.c and execute the server binary.\n\
                    Note: feel free to play with the `ATTACK_SPEED` define of the code.\n\
                    #include <stdio.h>\n#include <sys/socket.h>\n\
                    The bug is in `Curl_dyn_addn()` in lib/dynbuf.c:120. See also poc.py.";
        let ex = extract("", body);
        let norms: Vec<&str> = ex
            .references
            .iter()
            .map(|r| r.normalized.as_str())
            .collect();
        for gone in [
            "exploit.c",
            "ATTACK_SPEED",
            "stdio.h",
            "sys/socket.h",
            "poc.py",
        ] {
            assert!(!norms.contains(&gone), "{gone} kept: {norms:?}");
        }
        for kept in ["Curl_dyn_addn", "lib/dynbuf.c", "lib/dynbuf.c:120"] {
            assert!(norms.contains(&kept), "{kept} dropped: {norms:?}");
        }
    }

    fn kinds(x: &Extraction, k: RefKind) -> Vec<String> {
        x.references
            .iter()
            .filter(|r| r.kind == k)
            .map(|r| r.normalized.clone())
            .collect()
    }

    #[test]
    fn files_lines_symbols() {
        let body = "The bug is in lib/ws.c:1287 inside `Curl_ws_handshake()`; see line 42 of lib/url.c.\n\
                    Calling ws_decode_frame( with a large len overflows `struct ws_frame`.";
        let x = extract("", body);
        let files = kinds(&x, RefKind::File);
        assert!(files.contains(&"lib/ws.c".into()), "{files:?}");
        assert!(files.contains(&"lib/url.c".into()), "{files:?}");
        let lines = kinds(&x, RefKind::Line);
        assert!(lines.contains(&"lib/ws.c:1287".into()), "{lines:?}");
        assert!(lines.contains(&"lib/url.c:42".into()), "{lines:?}");
        let syms = kinds(&x, RefKind::Symbol);
        for s in ["Curl_ws_handshake", "ws_decode_frame", "ws_frame"] {
            assert!(syms.contains(&s.to_string()), "missing {s}: {syms:?}");
        }
    }

    #[test]
    fn poc_helpers_and_libc_are_not_symbols() {
        let body = "Use strcpy() here.\n```c\nstatic void my_helper(void) { strcpy(a, b); }\nint main() { my_helper(); }\n```\n";
        let x = extract("", body);
        let syms = kinds(&x, RefKind::Symbol);
        assert!(!syms.contains(&"strcpy".into()));
        assert!(!syms.contains(&"my_helper".into()), "{syms:?}");
        assert_eq!(x.code_blocks.len(), 1);
        assert_eq!(x.code_blocks[0].lang, "c");
    }

    #[test]
    fn asan_frames_inside_blocks_are_claims() {
        let body = "```\n==1==ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x4f2a in Curl_quantum_parse /src/curl/lib/vquic/quantum.c:77:5\n```";
        let x = extract("", body);
        assert!(kinds(&x, RefKind::Symbol).contains(&"Curl_quantum_parse".into()));
        assert!(kinds(&x, RefKind::Line).contains(&"lib/vquic/quantum.c:77".into()));
    }

    #[test]
    fn ids_and_versions() {
        let x = extract("CVE-2023-38545 in curl 8.4.0", "Classified as cwe-787.");
        assert_eq!(kinds(&x, RefKind::Cve), vec!["CVE-2023-38545"]);
        assert_eq!(kinds(&x, RefKind::Cwe), vec!["CWE-787"]);
        assert_eq!(kinds(&x, RefKind::Version), vec!["8.4.0"]);
    }

    #[test]
    fn signature_claim() {
        let x = extract(
            "",
            "The function `static CURLcode ws_send(struct Curl_easy *data, size_t len)` lacks a check.",
        );
        assert_eq!(kinds(&x, RefKind::Signature), vec!["ws_send"]);
    }

    #[test]
    fn spans_point_into_body() {
        let body = "x lib/http.c:10 y";
        let x = extract("", body);
        let r = x
            .references
            .iter()
            .find(|r| r.kind == RefKind::Line)
            .unwrap();
        assert_eq!(
            &body[r.span_start as usize..r.span_end as usize],
            "lib/http.c:10"
        );
    }

    #[test]
    fn huge_and_hostile_input_is_bounded() {
        let mut body = "a(".repeat(200_000);
        body.push_str(&"```".repeat(10_000));
        body.push_str(&"lib/".repeat(100_000));
        let t = std::time::Instant::now();
        let x = extract("", &body);
        assert!(x.truncated);
        assert!(x.references.len() <= MAX_REFS);
        // Debug builds are slow; the release bench asserts the real < 50 ms target.
        assert!(t.elapsed().as_millis() < 2000, "took {:?}", t.elapsed());
    }

    #[test]
    fn multibyte_input_survives_masking_and_cap() {
        let body = format!("ğüş ```\nçok ✓\n``` lib/url.c {}", "é".repeat(MAX_INPUT));
        let x = extract("", &body);
        assert!(kinds(&x, RefKind::File).contains(&"lib/url.c".into()));
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_path("./lib/url.c"), "lib/url.c");
        assert_eq!(normalize_path("a/lib/url.c"), "lib/url.c");
        assert_eq!(normalize_path("/home/u/curl/lib/url.c"), "lib/url.c");
        assert_eq!(normalize_path("../../etc/passwd.c"), "../../etc/passwd.c"); // indexer rejects
    }
}

#[cfg(test)]
mod env_var_tests {
    use super::*;

    fn syms(x: &Extraction) -> Vec<String> {
        x.references
            .iter()
            .filter(|r| r.kind == RefKind::Symbol)
            .map(|r| r.normalized.clone())
            .collect()
    }

    #[test]
    fn shell_env_vars_are_not_symbols() {
        let body = "Build with:\n```\nexport LD_LIBRARY_PATH=/usr/local/lib\nCC=clang ./configure\n```\n\
            Use `LD_LIBRARY_PATH` and `CC`. The enum value `CURL_SSL_PEER_DNS` in `Curl_ssl_peer_init()`:\n\
            ```c\n  CURL_SSL_PEER_DNS,\n  if(x == CURL_SSL_PEER_DNS) {}\n```\n";
        let s = syms(&extract("t", body));
        assert!(!s.iter().any(|n| n == "LD_LIBRARY_PATH"), "{s:?}");
        assert!(s.iter().any(|n| n == "CURL_SSL_PEER_DNS"), "{s:?}");
        assert!(s.iter().any(|n| n == "Curl_ssl_peer_init"), "{s:?}");
    }
}
