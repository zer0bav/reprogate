//! Resolving report claims against an [`Index`].
//!
//! A claimed path is only ever looked up in the index maps; it is never joined
//! onto the filesystem. Snippets are read from paths that came from the walk.

use std::fs;

use crate::{Index, SymKind, Symbol};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimKind {
    File,
    Symbol,
    Line,
    Signature,
    /// CVE / CWE / version: not checkable against source.
    Other,
}

#[derive(Debug, Clone, Copy)]
pub struct Claim<'a> {
    pub kind: ClaimKind,
    pub raw: &'a str,
    /// Repo-relative path (File) or bare symbol name (Symbol, Signature).
    pub normalized: &'a str,
    /// For Line: the file.
    pub file: &'a str,
    pub line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Found,
    NotFound,
    Mismatch,
    Fuzzy,
    Uncheckable,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub status: Status,
    pub matched_path: String,
    pub matched_line: u32,
    pub snippet: String,
    pub note: String,
    pub candidates: Vec<String>,
}

impl Resolution {
    fn new(status: Status) -> Self {
        Resolution {
            status,
            matched_path: String::new(),
            matched_line: 0,
            snippet: String::new(),
            note: String::new(),
            candidates: Vec::new(),
        }
    }

    fn note(mut self, n: impl Into<String>) -> Self {
        self.note = n.into();
        self
    }
}

use crate::names::MAX_CANDIDATES;
const MAX_SNIPPET: usize = 160;
const MAX_CLAIM_LEN: usize = 512;

/// Reject claims that could mean anything other than "a path inside the repo".
fn unsafe_path(p: &str) -> Option<&'static str> {
    if p.len() > MAX_CLAIM_LEN {
        return Some("path too long");
    }
    if p.chars().any(|c| c.is_control()) {
        return Some("control character in path");
    }
    if p.contains('\\') {
        return Some("backslash in path");
    }
    if p.split('/').any(|c| c == "..") {
        return Some("parent-directory component in path");
    }
    if p.starts_with('~') {
        return Some("home-relative path");
    }
    None
}

/// Number of trailing `/`-separated components of `path` equal to the
/// trailing components of `comps`.
fn trailing_match(path: &str, comps: &[&str]) -> usize {
    let mut n = 0;
    let mut it = path.rsplit('/');
    for c in comps.iter().rev() {
        match it.next() {
            Some(p) if p == *c => n += 1,
            _ => break,
        }
    }
    n
}

fn kind_rank(k: SymKind) -> u8 {
    match k {
        SymKind::Function => 0,
        SymKind::Macro => 1,
        SymKind::Struct | SymKind::Enum | SymKind::Typedef => 2,
        SymKind::Prototype => 3,
        SymKind::Enumerator => 4,
        SymKind::Other => 5,
    }
}

/// Claimed parameter count from `type name(a, b, ...)`; None if unparsable.
fn claimed_params(raw: &str) -> Option<i16> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    if close < open {
        return None;
    }
    let inner = raw[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some(0);
    }
    let mut depth = 0i32;
    let mut n = 1i16;
    for c in inner.chars() {
        match c {
            '(' | '[' | '<' => depth += 1,
            ')' | ']' | '>' => depth -= 1,
            ',' if depth == 0 => n = n.saturating_add(1),
            _ => {}
        }
    }
    Some(n)
}

fn clean_snippet(s: &str) -> String {
    let t: String = s
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut end = t.len().min(MAX_SNIPPET);
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    t[..end].to_string()
}

impl Index {
    pub fn resolve(&self, c: &Claim) -> Resolution {
        match c.kind {
            ClaimKind::File => self.resolve_file(c.normalized),
            ClaimKind::Line => self.resolve_line(
                if c.file.is_empty() {
                    c.normalized
                } else {
                    c.file
                },
                c.line,
            ),
            ClaimKind::Symbol => self.resolve_symbol(c.normalized),
            ClaimKind::Signature => self.resolve_signature(c.normalized, c.raw),
            ClaimKind::Other => {
                Resolution::new(Status::Uncheckable).note("not checkable against source")
            }
        }
    }

    fn path_of(&self, file: u32) -> &str {
        &self.data.files[file as usize].path
    }

    fn resolve_file(&self, claim: &str) -> Resolution {
        if let Some(why) = unsafe_path(claim) {
            return Resolution::new(Status::Rejected).note(why);
        }
        let p = claim.trim_start_matches("./").trim_start_matches('/');
        if p.is_empty() {
            return Resolution::new(Status::Rejected).note("empty path");
        }
        if let Some(&i) = self.by_path.get(p) {
            let mut r = Resolution::new(Status::Found);
            r.matched_path = self.path_of(i).to_string();
            return r;
        }
        let comps: Vec<&str> = p
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        let Some(base) = comps.last() else {
            return Resolution::new(Status::Rejected).note("empty path");
        };
        let same_base: &[u32] = self
            .by_basename
            .get(*base)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        // Longest suffix of the claimed path that matches real files, in one
        // pass: count the trailing components each same-named file shares
        // with the claim (O(files x shared depth), no allocation per file).
        let mut best = 0usize;
        let mut hits: Vec<&str> = Vec::new();
        for &i in same_base {
            let path = self.path_of(i);
            let m = trailing_match(path, &comps);
            if m > best {
                best = m;
                hits.clear();
            }
            if m == best && m > 0 {
                hits.push(path);
            }
        }
        if best > 0 {
            let k = comps.len() - best;
            let suffix = comps[k..].join("/");
            let dirs_claimed = comps.len() > 1;
            let whole = k == 0;
            let status = if whole || best >= 2 || !dirs_claimed {
                Status::Found
            } else {
                Status::Fuzzy
            };
            let mut r = Resolution::new(status);
            r.matched_path = hits[0].to_string();
            if hits.len() > 1 {
                r.candidates = hits
                    .iter()
                    .take(MAX_CANDIDATES)
                    .map(|s| s.to_string())
                    .collect();
                r.note = format!("{} files match", hits.len());
            } else if status == Status::Fuzzy {
                r.note = format!("no {p}; a file with that name exists at {}", hits[0]);
            } else if !whole {
                r.note = format!("matched by path suffix {suffix}");
            }
            return r;
        }
        let mut r = Resolution::new(Status::NotFound)
            .note(format!("no file named {base} in the repository"));
        let near = self.base_names().nearest(base);
        r.candidates = near
            .iter()
            .filter_map(|b| self.by_basename.get(b).and_then(|v| v.first()))
            .map(|&i| self.path_of(i).to_string())
            .collect();
        r
    }

    fn resolve_line(&self, file: &str, line: u32) -> Resolution {
        let mut r = self.resolve_file(file);
        if !matches!(r.status, Status::Found | Status::Fuzzy) || line == 0 {
            return r;
        }
        let Some(&fi) = self.by_path.get(&r.matched_path) else {
            return r;
        };
        let total = self.data.files[fi as usize].lines;
        if line > total {
            r.status = Status::Mismatch;
            r.note = format!("{} has {total} lines; claimed line {line}", r.matched_path);
            return r;
        }
        r.matched_line = line;
        match self.read_line(&r.matched_path, line) {
            Some(s) if s.trim().is_empty() => {
                r.note = "claimed line is blank".into();
            }
            Some(s) => r.snippet = clean_snippet(&s),
            None => {}
        }
        r
    }

    /// Read one line of an indexed file, refusing anything that resolves outside the root.
    fn read_line(&self, rel: &str, line: u32) -> Option<String> {
        let p = self.root.join(rel);
        let meta = fs::symlink_metadata(&p).ok()?;
        if !meta.file_type().is_file() || meta.len() > 16 << 20 {
            return None;
        }
        let canon = fs::canonicalize(&p).ok()?;
        if !canon.starts_with(&self.root) {
            return None;
        }
        let bytes = fs::read(&canon).ok()?;
        let s = String::from_utf8_lossy(&bytes);
        s.lines().nth(line as usize - 1).map(str::to_string)
    }

    fn best_def(&self, ids: &[u32]) -> Option<&Symbol> {
        ids.iter()
            .map(|&i| &self.data.symbols[i as usize])
            .min_by_key(|s| kind_rank(s.kind))
    }

    fn found_symbol(&self, s: &Symbol) -> Resolution {
        let mut r = Resolution::new(Status::Found);
        r.matched_path = self.path_of(s.file).to_string();
        r.matched_line = s.line;
        r.snippet = clean_snippet(&s.signature);
        r
    }

    fn resolve_symbol(&self, name: &str) -> Resolution {
        let name = name.trim().trim_end_matches("()");
        let name = name
            .strip_prefix("struct ")
            .or_else(|| name.strip_prefix("enum "))
            .or_else(|| name.strip_prefix("union "))
            .unwrap_or(name)
            .trim();
        if name.is_empty() || name.len() > 128 {
            return Resolution::new(Status::Uncheckable).note("not a symbol");
        }
        if let Some(s) = self
            .sym_by_name
            .get(name)
            .and_then(|ids| self.best_def(ids))
        {
            return self.found_symbol(s);
        }
        if self.idents.contains(name) {
            return Resolution::new(Status::Found).note(
                "identifier occurs in source; no definition indexed (macro-generated or external)",
            );
        }
        if let Some(ids) = self.sym_by_lower.get(&name.to_ascii_lowercase()) {
            let mut r = Resolution::new(Status::Fuzzy).note("exists with different case");
            if let Some(s) = self.best_def(ids) {
                r.matched_path = self.path_of(s.file).to_string();
                r.matched_line = s.line;
                r.candidates = vec![s.name.clone()];
            }
            return r;
        }
        let mut r = Resolution::new(Status::NotFound).note(format!(
            "{name} is not defined or used anywhere in the repository"
        ));
        r.candidates = self.sym_names().nearest(name);
        r
    }

    fn resolve_signature(&self, name: &str, raw: &str) -> Resolution {
        let mut r = self.resolve_symbol(name);
        if r.status != Status::Found {
            return r;
        }
        let Some(claimed) = claimed_params(raw) else {
            return r;
        };
        let Some(ids) = self.sym_by_name.get(name.trim()) else {
            r.note = "signature not verifiable: no indexed definition".into();
            return r;
        };
        let defs: Vec<&Symbol> = ids
            .iter()
            .map(|&i| &self.data.symbols[i as usize])
            .filter(|s| s.params >= 0)
            .collect();
        if defs.is_empty() || defs.iter().any(|s| s.params == claimed) {
            return r;
        }
        let d = defs[0];
        r.status = Status::Mismatch;
        r.matched_path = self.path_of(d.file).to_string();
        r.matched_line = d.line;
        r.snippet = clean_snippet(&d.signature);
        r.note = format!(
            "claimed {claimed} parameter{}; defined with {}",
            if claimed == 1 { "" } else { "s" },
            d.params
        );
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params() {
        assert_eq!(claimed_params("int f(void)"), Some(0));
        assert_eq!(claimed_params("int f()"), Some(0));
        assert_eq!(
            claimed_params("int f(int a, void (*cb)(int, int), char *b)"),
            Some(3)
        );
        assert_eq!(claimed_params("int f(const char *fmt, ...)"), Some(2));
        assert_eq!(claimed_params("nothing"), None);
    }

    #[test]
    fn unsafe_paths() {
        assert!(unsafe_path("../../etc/passwd").is_some());
        assert!(unsafe_path("lib/../../x.c").is_some());
        assert!(unsafe_path("lib\\x.c").is_some());
        assert!(unsafe_path("~/x.c").is_some());
        assert!(unsafe_path("lib/x\u{0}.c").is_some());
        assert!(unsafe_path("lib/x.c").is_none());
    }
}
