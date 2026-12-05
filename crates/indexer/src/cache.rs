//! On-disk index cache: `<dir>/<repo_key>@<commit>.idx` (magic + postcard).

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::{BuildOptions, INDEX_VERSION, Index, IndexData, build};

const MAGIC: &[u8; 4] = b"RGIX";

#[derive(Debug)]
pub enum CacheError {
    /// repo_key / commit / worktree failed validation.
    Invalid(String),
    Io(io::Error),
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CacheError::Invalid(s) => write!(f, "invalid index request: {s}"),
            CacheError::Io(e) => write!(f, "index io: {e}"),
        }
    }
}

impl std::error::Error for CacheError {}

impl From<io::Error> for CacheError {
    fn from(e: io::Error) -> Self {
        CacheError::Io(e)
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// repo_key: 1..64 lowercase hex chars (the Go side sends a sha256 prefix).
pub fn valid_repo_key(s: &str) -> bool {
    (1..=64).contains(&s.len()) && is_lower_hex(s)
}

/// commit: a full SHA-1 (40) or SHA-256 (64) in lowercase hex.
pub fn valid_commit(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && is_lower_hex(s)
}

/// Canonicalize `worktree` and check it is a directory under `allow_root` (if set).
fn check_worktree(worktree: &str, allow_root: Option<&Path>) -> Result<PathBuf, CacheError> {
    let p = Path::new(worktree);
    if !p.is_absolute() {
        return Err(CacheError::Invalid("worktree_path must be absolute".into()));
    }
    let canon =
        fs::canonicalize(p).map_err(|e| CacheError::Invalid(format!("worktree_path: {e}")))?;
    if !canon.is_dir() {
        return Err(CacheError::Invalid(
            "worktree_path is not a directory".into(),
        ));
    }
    if let Some(root) = allow_root {
        let root = fs::canonicalize(root)?;
        if !canon.starts_with(&root) {
            return Err(CacheError::Invalid(
                "worktree_path is outside the allowed repo cache root".into(),
            ));
        }
    }
    Ok(canon)
}

fn read(path: &Path) -> Option<IndexData> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 8 || &bytes[..4] != MAGIC {
        return None;
    }
    let v = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    if v != INDEX_VERSION {
        return None;
    }
    postcard::from_bytes(&bytes[8..]).ok()
}

fn write_atomic(path: &Path, data: &IndexData) -> io::Result<()> {
    let body = postcard::to_stdvec(data).map_err(io::Error::other)?;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(MAGIC)?;
        f.write_all(&INDEX_VERSION.to_le_bytes())?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Load the index for (repo_key, commit) from `cache_dir`, or build and store it.
/// Returns the index and whether it came from cache.
pub fn load_or_build(
    cache_dir: Option<&Path>,
    allow_root: Option<&Path>,
    repo_key: &str,
    commit: &str,
    worktree: &str,
    opt: &BuildOptions,
) -> Result<(Index, bool), CacheError> {
    if !valid_repo_key(repo_key) {
        return Err(CacheError::Invalid("repo_key must be lowercase hex".into()));
    }
    if !valid_commit(commit) {
        return Err(CacheError::Invalid(
            "commit must be a full lowercase hex SHA".into(),
        ));
    }
    let root = check_worktree(worktree, allow_root)?;
    let file = cache_dir.map(|d| d.join(format!("{repo_key}@{commit}.idx")));
    if let Some(f) = &file
        && let Some(data) = read(f)
        && data.repo_key == repo_key
        && data.commit == commit
    {
        return Ok((Index::new(data, root), true));
    }
    let data = build(&root, repo_key, commit, opt)?;
    if let (Some(dir), Some(f)) = (cache_dir, &file) {
        fs::create_dir_all(dir)?;
        // A failed cache write is not fatal: the index is still usable.
        if let Err(e) = write_atomic(f, &data) {
            eprintln!("reprogate-engine: index cache write failed: {e}");
        }
    }
    Ok((Index::new(data, root), false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        assert!(valid_repo_key("0123abcd"));
        assert!(!valid_repo_key("../etc"));
        assert!(!valid_repo_key("ABCD"));
        assert!(!valid_repo_key(""));
        assert!(valid_commit(&"a".repeat(40)));
        assert!(!valid_commit(&"a".repeat(39)));
        assert!(!valid_commit(&format!("{}/", "a".repeat(39))));
    }
}
