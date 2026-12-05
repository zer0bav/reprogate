//! reprogate-engine: serves Extractor, TextFeatures, Indexer and Classifier over gRPC.
//!
//! All-in-one mode: `reprogate-engine --uds <path>` (spawned by the Go CLI).
//! Compose mode: `reprogate-engine --listen 0.0.0.0:7070`.
//! Logs go to stderr only.

mod convert;
mod service;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use common::pb::classifier_server::ClassifierServer;
use common::pb::extractor_server::ExtractorServer;
use common::pb::indexer_server::IndexerServer;
use common::pb::text_features_server::TextFeaturesServer;
use tonic::transport::Server;

use crate::service::{Engine, Options};

const USAGE: &str = "usage: reprogate-engine (--uds <path> | --listen <addr>) [--index-cache <dir>] \
[--allow-root <dir>] [--threads <n>] [--index-threads <n>] [--max-indexes <n>]";

struct Args {
    uds: Option<PathBuf>,
    listen: Option<String>,
    threads: usize,
    opts: Options,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        uds: None,
        listen: None,
        threads: 2,
        opts: Options::default(),
    };
    if let Ok(dir) = std::env::var("RG_INDEX_CACHE") {
        a.opts.index_cache = Some(PathBuf::from(dir));
    }
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--uds" => a.uds = Some(PathBuf::from(val()?)),
            "--listen" => a.listen = Some(val()?),
            "--index-cache" => a.opts.index_cache = Some(PathBuf::from(val()?)),
            "--allow-root" => a.opts.allow_root = Some(PathBuf::from(val()?)),
            "--threads" => a.threads = val()?.parse().map_err(|_| "--threads: not a number")?,
            "--index-threads" => {
                a.opts.build.threads = val()?
                    .parse()
                    .map_err(|_| "--index-threads: not a number")?
            }
            "--max-indexes" => {
                a.opts.max_indexes = val()?.parse().map_err(|_| "--max-indexes: not a number")?
            }
            "-h" | "--help" => return Err(USAGE.into()),
            "--version" => {
                println!("reprogate-engine {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
    }
    if a.uds.is_some() == a.listen.is_some() {
        return Err(format!(
            "exactly one of --uds or --listen is required\n{USAGE}"
        ));
    }
    // Over TCP any peer that reaches the port can call EnsureIndex: without a
    // root it could index "/" and read file lines back through Lookup snippets.
    if a.listen.is_some() && a.opts.allow_root.is_none() {
        return Err(format!(
            "--listen requires --allow-root <repo cache dir>\n{USAGE}"
        ));
    }
    Ok(a)
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

async fn serve(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let engine = Arc::new(Engine::new(args.opts));
    let router = Server::builder()
        .timeout(Duration::from_secs(300))
        .add_service(ExtractorServer::from_arc(engine.clone()))
        .add_service(TextFeaturesServer::from_arc(engine.clone()))
        .add_service(IndexerServer::from_arc(engine.clone()))
        .add_service(ClassifierServer::from_arc(engine));

    if let Some(path) = args.uds {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            let listener = tokio::net::UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            eprintln!("reprogate-engine: serving on unix:{}", path.display());
            let res = router
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::UnixListenerStream::new(listener),
                    shutdown_signal(),
                )
                .await;
            let _ = std::fs::remove_file(&path);
            res?;
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err("--uds is only supported on unix".into());
        }
    } else if let Some(addr) = args.listen {
        let addr = addr.parse()?;
        eprintln!("reprogate-engine: serving on {addr}");
        router.serve_with_shutdown(addr, shutdown_signal()).await?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.threads.clamp(1, 64))
        .max_blocking_threads(16)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("reprogate-engine: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(serve(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("reprogate-engine: {e}");
            ExitCode::FAILURE
        }
    }
}
