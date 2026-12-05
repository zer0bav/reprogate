//! Index construction: safe walk + per-file symbol/identifier extraction.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use regex::Regex;
use tree_sitter::{Node, Parser};

use crate::{FileEntry, INDEX_VERSION, IndexData, Lang, SymKind, Symbol};

#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Worker threads for parsing (the machine is shared: keep it small).
    pub threads: usize,
    /// Stop walking after this many files.
    pub max_files: usize,
    /// Files larger than this are listed (with line count) but not parsed.
    pub max_parse_bytes: u64,
    /// Files larger than this are listed without reading them at all.
    pub max_read_bytes: u64,
    pub max_depth: usize,
}

impl Default for BuildOptions {
    fn default() -> Self {
        BuildOptions {
            threads: 2,
            max_files: 400_000,
            max_parse_bytes: 2 << 20,
            max_read_bytes: 16 << 20,
            max_depth: 48,
        }
    }
}

const MAX_SIGNATURE: usize = 200;
const MAX_NODES_PER_FILE: usize = 2_000_000;

struct Walked {
    files: Vec<FileEntry>,
    skipped_symlinks: u32,
}

/// Walk `root` without following symlinks. Paths are relative, `/`-separated, sorted.
fn walk(root: &Path, opt: &BuildOptions) -> io::Result<Walked> {
    let mut files = Vec::new();
    let mut skipped_symlinks = 0u32;
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, rel, depth)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if depth == 0 => return Err(e),
            Err(_) => continue,
        };
        for ent in rd {
            let Ok(ent) = ent else { continue };
            // DirEntry::file_type does not follow symlinks.
            let Ok(ft) = ent.file_type() else { continue };
            let name = ent.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.chars().any(|c| c.is_control() || c == '\\') {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name.to_string()
            } else {
                format!("{rel}/{name}")
            };
            if ft.is_symlink() {
                skipped_symlinks += 1;
            } else if ft.is_dir() {
                if name == ".git" || depth + 1 > opt.max_depth {
                    continue;
                }
                stack.push((ent.path(), child_rel, depth + 1));
            } else if ft.is_file() {
                let bytes = ent.metadata().map(|m| m.len()).unwrap_or(0);
                files.push(FileEntry {
                    lang: Lang::from_path(&child_rel),
                    path: child_rel,
                    lines: 0,
                    bytes,
                });
                if files.len() >= opt.max_files {
                    stack.clear();
                    break;
                }
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Walked {
        files,
        skipped_symlinks,
    })
}

pub(crate) fn count_lines(b: &[u8]) -> u32 {
    if b.is_empty() {
        return 0;
    }
    let n = b.iter().filter(|&&c| c == b'\n').count();
    (n + usize::from(*b.last().unwrap() != b'\n')) as u32
}

/// Every `[A-Za-z_][A-Za-z0-9_]{2,63}` token.
fn scan_idents(src: &[u8], out: &mut HashSet<String>) {
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                i += 1;
            }
            let len = i - start;
            if (3..=64).contains(&len) {
                // ASCII only, so this cannot fail.
                if let Ok(s) = std::str::from_utf8(&src[start..i])
                    && !out.contains(s)
                {
                    out.insert(s.to_string());
                }
            }
        } else if c.is_ascii_digit() {
            // Skip numbers like 0x1f so their tail is not an identifier.
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_SIGNATURE));
    for w in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
        if out.len() >= MAX_SIGNATURE {
            break;
        }
    }
    let mut end = out.len().min(MAX_SIGNATURE);
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    out.truncate(end);
    out
}

// ------------------------------------------------------------------ C (tree-sitter)

fn text<'a>(n: Node, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

/// The identifier at the bottom of a declarator chain.
fn declarator_name<'a>(mut n: Node<'a>) -> Option<Node<'a>> {
    for _ in 0..32 {
        match n.kind() {
            "identifier" | "field_identifier" | "type_identifier" => return Some(n),
            _ => n = n.child_by_field_name("declarator")?,
        }
    }
    None
}

/// The function_declarator inside a declarator chain, if any.
fn function_declarator(mut n: Node) -> Option<Node> {
    for _ in 0..32 {
        if n.kind() == "function_declarator" {
            return Some(n);
        }
        n = n.child_by_field_name("declarator")?;
    }
    None
}

fn param_count(params: Node, src: &[u8]) -> i16 {
    let mut count = 0i16;
    let mut only_void = false;
    let mut cur = params.walk();
    for ch in params.named_children(&mut cur) {
        match ch.kind() {
            "parameter_declaration" | "variadic_parameter" | "optional_parameter_declaration" => {
                count += 1;
                only_void = count == 1 && text(ch, src).trim() == "void";
            }
            _ => {}
        }
    }
    if count == 1 && only_void { 0 } else { count }
}

fn c_symbols(parser: &mut Parser, src: &[u8], file: u32, out: &mut Vec<Symbol>) {
    let Some(tree) = parser.parse(src, None) else {
        return;
    };
    let mut push = |name: Node, kind: SymKind, signature: String, params: i16| {
        let n = text(name, src);
        if n.len() < 2 || n.len() > 128 {
            return;
        }
        out.push(Symbol {
            name: n.to_string(),
            kind,
            file,
            line: name.start_position().row as u32 + 1,
            signature,
            params,
        });
    };
    let mut cursor = tree.walk();
    let mut visited = 0usize;
    'walk: loop {
        let node = cursor.node();
        visited += 1;
        let mut descend = true;
        match node.kind() {
            "function_definition" => {
                descend = false; // skip bodies
                if let Some(decl) = node.child_by_field_name("declarator")
                    && let (Some(fd), Some(name)) =
                        (function_declarator(decl), declarator_name(decl))
                {
                    let end = node
                        .child_by_field_name("body")
                        .map(|b| b.start_byte())
                        .unwrap_or(node.end_byte());
                    let sig = std::str::from_utf8(&src[node.start_byte()..end]).unwrap_or("");
                    let params = fd
                        .child_by_field_name("parameters")
                        .map(|p| param_count(p, src))
                        .unwrap_or(-1);
                    push(name, SymKind::Function, collapse_ws(sig), params);
                }
            }
            "declaration" => {
                let mut c = node.walk();
                for decl in node.children_by_field_name("declarator", &mut c) {
                    if let (Some(fd), Some(name)) =
                        (function_declarator(decl), declarator_name(decl))
                    {
                        let params = fd
                            .child_by_field_name("parameters")
                            .map(|p| param_count(p, src))
                            .unwrap_or(-1);
                        push(
                            name,
                            SymKind::Prototype,
                            collapse_ws(text(node, src)),
                            params,
                        );
                    }
                }
            }
            "preproc_def" | "preproc_function_def" => {
                if let Some(name) = node.child_by_field_name("name") {
                    let line = text(node, src).lines().next().unwrap_or("");
                    let params = if node.kind() == "preproc_function_def" {
                        node.child_by_field_name("parameters")
                            .map(|p| p.named_child_count() as i16)
                            .unwrap_or(-1)
                    } else {
                        -1
                    };
                    push(name, SymKind::Macro, collapse_ws(line), params);
                }
            }
            "struct_specifier" | "union_specifier" | "enum_specifier" => {
                if node.child_by_field_name("body").is_some()
                    && let Some(name) = node.child_by_field_name("name")
                {
                    let kind = if node.kind() == "enum_specifier" {
                        SymKind::Enum
                    } else {
                        SymKind::Struct
                    };
                    let head = text(node, src).split('{').next().unwrap_or("");
                    push(name, kind, collapse_ws(head), -1);
                }
            }
            "type_definition" => {
                let mut c = node.walk();
                for decl in node.children_by_field_name("declarator", &mut c) {
                    if let Some(name) = declarator_name(decl) {
                        push(name, SymKind::Typedef, String::new(), -1);
                    }
                }
            }
            "enumerator" => {
                if let Some(name) = node.child_by_field_name("name") {
                    push(name, SymKind::Enumerator, String::new(), -1);
                }
            }
            _ => {}
        }
        if visited > MAX_NODES_PER_FILE {
            break;
        }
        if descend && cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                continue 'walk;
            }
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
}

// ------------------------------------------------------- other languages (regex)

struct DefRe {
    re: Regex,
    kind: SymKind,
}

fn def(re: &str, kind: SymKind) -> DefRe {
    DefRe {
        re: Regex::new(re).expect("definition regex"),
        kind,
    }
}

static DEFS_GO: LazyLock<Vec<DefRe>> = LazyLock::new(|| {
    vec![
        def(
            r"(?m)^func\s+(?:\([^)\n]*\)\s*)?([A-Za-z_]\w*)\s*[\[(]",
            SymKind::Function,
        ),
        def(r"(?m)^type\s+([A-Za-z_]\w*)\s", SymKind::Typedef),
    ]
});
static DEFS_RUST: LazyLock<Vec<DefRe>> = LazyLock::new(|| {
    vec![
        def(
            r#"(?m)^\s*(?:pub(?:\([^)\n]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"\n]*"\s+)?fn\s+([A-Za-z_]\w*)"#,
            SymKind::Function,
        ),
        def(
            r"(?m)^\s*(?:pub(?:\([^)\n]*\))?\s+)?(?:struct|enum|trait|type|union)\s+([A-Za-z_]\w*)",
            SymKind::Struct,
        ),
        def(
            r"(?m)^\s*(?:#\[macro_export\]\s*)?macro_rules!\s*([A-Za-z_]\w*)",
            SymKind::Macro,
        ),
    ]
});
static DEFS_PY: LazyLock<Vec<DefRe>> = LazyLock::new(|| {
    vec![
        def(
            r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(",
            SymKind::Function,
        ),
        def(r"(?m)^\s*class\s+([A-Za-z_]\w*)", SymKind::Struct),
    ]
});
static DEFS_JS: LazyLock<Vec<DefRe>> = LazyLock::new(|| {
    vec![
        def(
            r"(?m)\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(",
            SymKind::Function,
        ),
        def(r"(?m)\bclass\s+([A-Za-z_$][\w$]*)", SymKind::Struct),
        def(
            r"(?m)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)\n]*\)|[A-Za-z_$][\w$]*)\s*=>",
            SymKind::Function,
        ),
    ]
});
static DEFS_CPP: LazyLock<Vec<DefRe>> = LazyLock::new(|| {
    vec![
        def(
            r"(?m)^\s*(?:class|struct|enum(?:\s+class)?|namespace)\s+([A-Za-z_]\w*)",
            SymKind::Struct,
        ),
        def(r"(?m)^\s*#\s*define\s+([A-Za-z_]\w*)", SymKind::Macro),
        // `Type name(` / `Type Class::name(` at line start, not ending in ';'.
        def(
            r"(?m)^[A-Za-z_][\w:<>,*& \t]*?\b(?:\w+::)*([A-Za-z_]\w*)\s*\([^;\n]*$",
            SymKind::Function,
        ),
    ]
});

fn regex_symbols(lang: Lang, src: &str, file: u32, out: &mut Vec<Symbol>) {
    let defs: &[DefRe] = match lang {
        Lang::Go => &DEFS_GO,
        Lang::Rust => &DEFS_RUST,
        Lang::Python => &DEFS_PY,
        Lang::Js => &DEFS_JS,
        Lang::Cpp => &DEFS_CPP,
        _ => return,
    };
    // Byte offset -> line, computed lazily per match.
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(src.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    for d in defs {
        for cap in d.re.captures_iter(src) {
            let Some(m) = cap.get(1) else { continue };
            let line_idx = match line_starts.binary_search(&m.start()) {
                Ok(i) => i,
                Err(i) => i - 1,
            };
            let ls = line_starts[line_idx];
            let le = src[ls..].find('\n').map(|e| ls + e).unwrap_or(src.len());
            out.push(Symbol {
                name: m.as_str().to_string(),
                kind: d.kind,
                file,
                line: line_idx as u32 + 1,
                signature: collapse_ws(&src[ls..le]),
                params: -1,
            });
        }
    }
}

// ---------------------------------------------------------------------- driver

struct Partial {
    symbols: Vec<Symbol>,
    idents: HashSet<String>,
    lines: Vec<(u32, u32)>,
    skipped_large: u32,
}

/// Build an index for the worktree at `root` (must already be canonical).
pub fn build(
    root: &Path,
    repo_key: &str,
    commit: &str,
    opt: &BuildOptions,
) -> io::Result<IndexData> {
    let t0 = Instant::now();
    let walked = walk(root, opt)?;
    let files = walked.files;
    let next = AtomicUsize::new(0);
    let threads = opt.threads.clamp(1, 16);

    let partials: Vec<Partial> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut parser = Parser::new();
                    let c_ok = parser.set_language(&tree_sitter_c::LANGUAGE.into()).is_ok();
                    let mut p = Partial {
                        symbols: Vec::new(),
                        idents: HashSet::new(),
                        lines: Vec::new(),
                        skipped_large: 0,
                    };
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= files.len() {
                            break;
                        }
                        let f = &files[i];
                        if f.bytes > opt.max_read_bytes {
                            p.skipped_large += 1;
                            continue;
                        }
                        let Ok(content) = fs::read(root.join(&f.path)) else {
                            continue;
                        };
                        p.lines.push((i as u32, count_lines(&content)));
                        let head = &content[..content.len().min(8000)];
                        if !f.lang.is_source() || head.contains(&0) {
                            continue;
                        }
                        if f.bytes > opt.max_parse_bytes {
                            p.skipped_large += 1;
                            continue;
                        }
                        scan_idents(&content, &mut p.idents);
                        match f.lang {
                            Lang::C if c_ok => {
                                c_symbols(&mut parser, &content, i as u32, &mut p.symbols)
                            }
                            lang => {
                                if let Ok(s) = std::str::from_utf8(&content) {
                                    regex_symbols(lang, s, i as u32, &mut p.symbols);
                                }
                            }
                        }
                    }
                    p
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("index worker panicked"))
            .collect()
    });

    let mut files = files;
    let mut symbols = Vec::new();
    let mut idents = HashSet::new();
    let mut skipped_large = 0;
    for p in partials {
        for (i, n) in p.lines {
            files[i as usize].lines = n;
        }
        symbols.extend(p.symbols);
        idents.extend(p.idents);
        skipped_large += p.skipped_large;
    }
    symbols.sort_by(|a, b| (a.file, a.line, &a.name).cmp(&(b.file, b.line, &b.name)));
    let mut idents: Vec<String> = idents.into_iter().collect();
    idents.sort_unstable();

    Ok(IndexData {
        version: INDEX_VERSION,
        repo_key: repo_key.to_string(),
        commit: commit.to_string(),
        files,
        symbols,
        idents,
        skipped_symlinks: walked.skipped_symlinks,
        skipped_large,
        build_ms: t0.elapsed().as_millis().min(u32::MAX as u128) as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c_syms(src: &str) -> Vec<Symbol> {
        let mut p = Parser::new();
        p.set_language(&tree_sitter_c::LANGUAGE.into()).unwrap();
        let mut out = Vec::new();
        c_symbols(&mut p, src.as_bytes(), 0, &mut out);
        out
    }

    #[test]
    fn c_definitions() {
        let src = "#include <x.h>\n#define MAX_LEN 10\n#define CALL(a, b) f(a, b)\n\
                   struct Curl_easy { int x; };\nenum state { ST_A, ST_B };\n\
                   typedef struct foo foo_t;\nCURLcode curl_easy_perform(CURL *data);\n\
                   static CURLcode\nws_decode(struct ws_decoder *dec, const unsigned char *buf, size_t len)\n{\n  return 0;\n}\n\
                   int no_args(void) { return 1; }\nint va(const char *fmt, ...) { return 0; }\n";
        let s = c_syms(src);
        let get = |n: &str| {
            s.iter()
                .find(|x| x.name == n)
                .unwrap_or_else(|| panic!("{n} missing: {s:?}"))
        };
        assert_eq!(get("MAX_LEN").kind, SymKind::Macro);
        assert_eq!(get("CALL").params, 2);
        assert_eq!(get("Curl_easy").kind, SymKind::Struct);
        assert_eq!(get("ST_B").kind, SymKind::Enumerator);
        assert_eq!(get("foo_t").kind, SymKind::Typedef);
        assert_eq!(get("curl_easy_perform").kind, SymKind::Prototype);
        let ws = get("ws_decode");
        assert_eq!(ws.kind, SymKind::Function);
        assert_eq!(ws.line, 9, "line of the name, not the return type");
        assert_eq!(ws.params, 3);
        assert!(
            ws.signature
                .starts_with("static CURLcode ws_decode(struct ws_decoder *dec")
        );
        assert_eq!(get("no_args").params, 0);
        assert_eq!(get("va").params, 2);
    }

    #[test]
    fn idents_skip_numbers_and_short() {
        let mut set = HashSet::new();
        scan_idents(b"int ab = 0x1fabc; Curl_foo(bar_baz); x2", &mut set);
        assert!(set.contains("Curl_foo") && set.contains("bar_baz") && set.contains("int"));
        assert!(!set.contains("ab") && !set.contains("fabc") && !set.contains("x2"));
    }

    #[test]
    fn regex_langs() {
        let mut out = Vec::new();
        regex_symbols(
            Lang::Go,
            "package x\nfunc (s *S) Handle(w int) {}\nfunc New() *S {}\ntype S struct{}\n",
            0,
            &mut out,
        );
        regex_symbols(
            Lang::Python,
            "class A:\n    def run(self):\n        pass\n",
            0,
            &mut out,
        );
        regex_symbols(
            Lang::Rust,
            "pub(crate) async fn go_now() {}\nstruct Q;\n",
            0,
            &mut out,
        );
        let names: Vec<_> = out.iter().map(|s| s.name.as_str()).collect();
        for n in ["Handle", "New", "S", "A", "run", "go_now", "Q"] {
            assert!(names.contains(&n), "{n} missing: {names:?}");
        }
    }

    #[test]
    fn lines() {
        assert_eq!(count_lines(b""), 0);
        assert_eq!(count_lines(b"a"), 1);
        assert_eq!(count_lines(b"a\n"), 1);
        assert_eq!(count_lines(b"a\nb"), 2);
    }
}
