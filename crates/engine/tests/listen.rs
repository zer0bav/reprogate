//! Adversarial test (agent F): network mode must confine EnsureIndex.
//!
//! Without --allow-root, any peer that reaches a `--listen` port can call
//! EnsureIndex{worktree_path: "/"} and then Lookup{LINE "etc/passwd:1"}: the
//! snippet field returns the line. That is an unauthenticated file-read oracle
//! (and a whole-filesystem walk). The engine must refuse to start that way.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn run_until_exit(args: &[&str]) -> Option<i32> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_reprogate-engine"))
        .args(args)
        .env_remove("RG_INDEX_CACHE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn engine");
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(5) {
        if let Some(st) = child.try_wait().expect("wait") {
            return st.code();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

#[test]
fn listen_without_allow_root_is_refused() {
    let code = run_until_exit(&["--listen", "127.0.0.1:0"]);
    assert_eq!(
        code,
        Some(2),
        "engine served TCP without --allow-root (None = still running)"
    );
}

#[test]
fn listen_with_allow_root_starts() {
    let root = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("engine-allow-root");
    std::fs::create_dir_all(&root).unwrap();
    let code = run_until_exit(&[
        "--listen",
        "127.0.0.1:0",
        "--allow-root",
        root.to_str().unwrap(),
    ]);
    assert_eq!(code, None, "engine should keep serving");
}
