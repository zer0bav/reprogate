//! indexer: per-(repo, commit) source index for T1 grounding.
//!
//! The index holds the file set, line counts, symbol definitions (C via
//! tree-sitter, other languages via a definition regex) and the set of every
//! identifier that occurs anywhere in source. Report claims are resolved
//! against it with [`Index::resolve`].
//!
//! Trust model:
//! - Report text is hostile. A claimed path is never joined onto the
//!   filesystem: it is only looked up in the index map. Absolute paths, `..`,
//!   backslashes and control characters are REJECTED.
//! - The repository is hostile too (anyone can host a repo). The walk never
//!   follows symlinks, skips `.git`, caps file count, file size and depth, and
//!   snippet reads re-check that the canonical path stays inside the root.

mod build;
mod cache;
mod names;
mod resolve;

pub use build::{BuildOptions, build};
pub use cache::{CacheError, load_or_build, valid_commit, valid_repo_key};
pub use resolve::{Claim, ClaimKind, Resolution, Status};

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Bumped whenever the on-disk format or indexing logic changes.
pub const INDEX_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lang {
    C,
    Cpp,
    Go,
    Rust,
    Python,
    Js,
    Other,
}

impl Lang {
    pub fn from_path(p: &str) -> Lang {
        let ext = p.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        match ext {
            "c" | "h" => Lang::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Lang::Cpp,
            "go" => Lang::Go,
            "rs" => Lang::Rust,
            "py" => Lang::Python,
            "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" => Lang::Js,
            _ => Lang::Other,
        }
    }

    pub fn is_source(self) -> bool {
        self != Lang::Other
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SymKind {
    Function,
    Prototype,
    Macro,
    Struct,
    Enum,
    Enumerator,
    Typedef,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Path relative to the worktree root, `/`-separated.
    pub path: String,
    pub lines: u32,
    pub bytes: u64,
    pub lang: Lang,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub kind: SymKind,
    /// Index into `Index::files`.
    pub file: u32,
    pub line: u32,
    /// Declaration text up to the body, whitespace collapsed, capped.
    pub signature: String,
    /// Parameter count for functions; -1 when unknown.
    pub params: i16,
}

/// Serialized part of the index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexData {
    pub version: u32,
    pub repo_key: String,
    pub commit: String,
    pub files: Vec<FileEntry>,
    pub symbols: Vec<Symbol>,
    /// Every identifier seen in source files (sorted, deduplicated).
    pub idents: Vec<String>,
    pub skipped_symlinks: u32,
    pub skipped_large: u32,
    pub build_ms: u32,
}

/// A loaded index with lookup tables.
#[derive(Debug)]
pub struct Index {
    pub data: IndexData,
    /// Canonical worktree root; snippet reads stay inside it.
    pub root: PathBuf,
    by_path: HashMap<String, u32>,
    by_basename: HashMap<String, Vec<u32>>,
    sym_by_name: HashMap<String, Vec<u32>>,
    sym_by_lower: HashMap<String, Vec<u32>>,
    idents: HashSet<String>,
    /// Built on the first NOT_FOUND lookup: most reports never need it.
    sym_names: std::sync::OnceLock<names::NameIndex>,
    base_names: std::sync::OnceLock<names::NameIndex>,
}

impl Index {
    pub fn new(data: IndexData, root: PathBuf) -> Index {
        let mut by_path = HashMap::with_capacity(data.files.len());
        let mut by_basename: HashMap<String, Vec<u32>> = HashMap::new();
        for (i, f) in data.files.iter().enumerate() {
            by_path.insert(f.path.clone(), i as u32);
            let base = f.path.rsplit('/').next().unwrap_or(&f.path).to_string();
            by_basename.entry(base).or_default().push(i as u32);
        }
        let mut sym_by_name: HashMap<String, Vec<u32>> = HashMap::new();
        let mut sym_by_lower: HashMap<String, Vec<u32>> = HashMap::new();
        for (i, s) in data.symbols.iter().enumerate() {
            sym_by_name
                .entry(s.name.clone())
                .or_default()
                .push(i as u32);
            sym_by_lower
                .entry(s.name.to_ascii_lowercase())
                .or_default()
                .push(i as u32);
        }
        let idents = data.idents.iter().cloned().collect();
        Index {
            data,
            root,
            by_path,
            by_basename,
            sym_by_name,
            sym_by_lower,
            idents,
            sym_names: std::sync::OnceLock::new(),
            base_names: std::sync::OnceLock::new(),
        }
    }

    pub(crate) fn sym_names(&self) -> &names::NameIndex {
        self.sym_names.get_or_init(|| {
            names::NameIndex::new(self.data.symbols.iter().map(|s| s.name.as_str()))
        })
    }

    pub(crate) fn base_names(&self) -> &names::NameIndex {
        self.base_names
            .get_or_init(|| names::NameIndex::new(self.by_basename.keys().map(String::as_str)))
    }

    pub fn id(&self) -> String {
        format!("{}@{}", self.data.repo_key, self.data.commit)
    }

    pub fn file_count(&self) -> usize {
        self.data.files.len()
    }

    pub fn symbol_count(&self) -> usize {
        self.data.symbols.len()
    }
}
