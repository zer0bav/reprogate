//! gRPC service implementations.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use common::pb;
use indexer::{BuildOptions, CacheError, Index};
use tokio::sync::{Mutex, OnceCell};
use tonic::{Request, Response, Status};

use crate::convert;

/// Most references accepted in one BatchVerify (the extractor caps at 512 too).
const MAX_BATCH: usize = 512;

#[derive(Debug, Clone)]
pub struct Options {
    pub index_cache: Option<PathBuf>,
    /// If set, worktrees must live under this directory.
    pub allow_root: Option<PathBuf>,
    pub build: BuildOptions,
    /// Indexes kept in memory (LRU).
    pub max_indexes: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            index_cache: None,
            allow_root: None,
            build: BuildOptions::default(),
            max_indexes: 16,
        }
    }
}

type Cell = Arc<OnceCell<(Arc<Index>, bool)>>;

#[derive(Default)]
struct Slots {
    map: HashMap<String, Cell>,
    order: VecDeque<String>,
}

pub struct Engine {
    opts: Options,
    slots: Mutex<Slots>,
}

impl Engine {
    pub fn new(opts: Options) -> Engine {
        Engine {
            opts,
            slots: Mutex::new(Slots::default()),
        }
    }

    /// The cell for `id`, created if needed; marks it most recently used.
    async fn cell(&self, id: &str) -> Cell {
        let mut s = self.slots.lock().await;
        let cell = s.map.entry(id.to_string()).or_default().clone();
        s.order.retain(|k| k != id);
        s.order.push_back(id.to_string());
        while s.order.len() > self.opts.max_indexes.max(1) {
            if let Some(old) = s.order.pop_front() {
                s.map.remove(&old);
            }
        }
        cell
    }

    async fn loaded(&self, id: &str) -> Result<Arc<Index>, Status> {
        let s = self.slots.lock().await;
        s.map
            .get(id)
            .and_then(|c| c.get())
            .map(|(idx, _)| idx.clone())
            .ok_or_else(|| Status::failed_precondition("unknown index_id: call EnsureIndex first"))
    }
}

fn cache_err(e: CacheError) -> Status {
    match e {
        CacheError::Invalid(m) => Status::invalid_argument(m),
        CacheError::Io(e) => Status::internal(format!("index build failed: {e}")),
    }
}

#[tonic::async_trait]
impl pb::extractor_server::Extractor for Engine {
    async fn extract(
        &self,
        req: Request<pb::ExtractRequest>,
    ) -> Result<Response<pb::ExtractResponse>, Status> {
        let t = Instant::now();
        let r = req.into_inner();
        let ex = extractor::extract(&r.title, &r.body);
        Ok(Response::new(pb::ExtractResponse {
            references: ex.references.into_iter().map(convert::reference).collect(),
            code_blocks: ex
                .code_blocks
                .into_iter()
                .map(convert::code_block)
                .collect(),
            truncated: ex.truncated,
            duration_us: convert::micros(t.elapsed()),
        }))
    }
}

#[tonic::async_trait]
impl pb::text_features_server::TextFeatures for Engine {
    async fn simhash(
        &self,
        req: Request<pb::SimhashRequest>,
    ) -> Result<Response<pb::SimhashResponse>, Status> {
        let t = Instant::now();
        let h = extractor::simhash(&req.into_inner().text);
        Ok(Response::new(pb::SimhashResponse {
            simhash: h,
            duration_us: convert::micros(t.elapsed()),
        }))
    }

    async fn slop_rules(
        &self,
        req: Request<pb::SlopRulesRequest>,
    ) -> Result<Response<pb::SlopRulesResponse>, Status> {
        let t = Instant::now();
        let r = req.into_inner();
        let hits = extractor::slop_rules(&r.title, &r.body);
        Ok(Response::new(pb::SlopRulesResponse {
            hits: hits.into_iter().map(convert::rule_hit).collect(),
            // The Go pipeline turns hits into weighted signals.
            signals: Vec::new(),
            duration_us: convert::micros(t.elapsed()),
        }))
    }
}

#[tonic::async_trait]
impl pb::indexer_server::Indexer for Engine {
    async fn ensure_index(
        &self,
        req: Request<pb::EnsureIndexRequest>,
    ) -> Result<Response<pb::EnsureIndexResponse>, Status> {
        let t = Instant::now();
        let r = req.into_inner();
        if !indexer::valid_repo_key(&r.repo_key) || !indexer::valid_commit(&r.commit) {
            return Err(Status::invalid_argument(
                "repo_key must be lowercase hex and commit a full lowercase hex SHA",
            ));
        }
        let id = format!("{}@{}", r.repo_key, r.commit);
        let cell = self.cell(&id).await;
        let initialized_here = AtomicBool::new(false);
        let (idx, from_disk) = cell
            .get_or_try_init(|| async {
                initialized_here.store(true, Ordering::Relaxed);
                let opts = self.opts.clone();
                tokio::task::spawn_blocking(move || {
                    indexer::load_or_build(
                        opts.index_cache.as_deref(),
                        opts.allow_root.as_deref(),
                        &r.repo_key,
                        &r.commit,
                        &r.worktree_path,
                        &opts.build,
                    )
                    .map(|(idx, hit)| (Arc::new(idx), hit))
                })
                .await
                .map_err(|e| Status::internal(format!("index task: {e}")))?
                .map_err(cache_err)
            })
            .await?
            .clone();
        let cache_hit = !initialized_here.load(Ordering::Relaxed) || from_disk;
        Ok(Response::new(pb::EnsureIndexResponse {
            index_id: idx.id(),
            cache_hit,
            files: idx.file_count() as u32,
            symbols: idx.symbol_count() as u32,
            duration_ms: t.elapsed().as_millis().min(u32::MAX as u128) as u32,
        }))
    }

    async fn lookup(
        &self,
        req: Request<pb::LookupRequest>,
    ) -> Result<Response<pb::LookupResponse>, Status> {
        let t = Instant::now();
        let r = req.into_inner();
        let idx = self.loaded(&r.index_id).await?;
        let reference = r
            .reference
            .ok_or_else(|| Status::invalid_argument("reference is required"))?;
        let res = tokio::task::spawn_blocking(move || convert::resolve(&idx, &reference))
            .await
            .map_err(|e| Status::internal(format!("lookup task: {e}")))?;
        Ok(Response::new(pb::LookupResponse {
            resolution: Some(res),
            duration_us: convert::micros(t.elapsed()),
        }))
    }

    async fn batch_verify(
        &self,
        req: Request<pb::BatchVerifyRequest>,
    ) -> Result<Response<pb::BatchVerifyResponse>, Status> {
        let t = Instant::now();
        let r = req.into_inner();
        if r.references.len() > MAX_BATCH {
            return Err(Status::invalid_argument(format!(
                "at most {MAX_BATCH} references per batch"
            )));
        }
        let idx = self.loaded(&r.index_id).await?;
        let refs = tokio::task::spawn_blocking(move || {
            r.references
                .into_iter()
                .map(|mut reference| {
                    reference.resolution = Some(convert::resolve(&idx, &reference));
                    reference
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|e| Status::internal(format!("verify task: {e}")))?;
        Ok(Response::new(pb::BatchVerifyResponse {
            references: refs,
            // The Go pipeline aggregates resolutions into T1 signals.
            signals: Vec::new(),
            duration_us: convert::micros(t.elapsed()),
        }))
    }
}

#[tonic::async_trait]
impl pb::classifier_server::Classifier for Engine {
    async fn score(
        &self,
        req: Request<pb::ScoreRequest>,
    ) -> Result<Response<pb::ScoreResponse>, Status> {
        let t = Instant::now();
        let r = req.into_inner();
        let s = classifier::score(&r.title, &r.body);
        Ok(Response::new(pb::ScoreResponse {
            slop_probability: s.slop_probability,
            model: s.model.to_string(),
            signals: Vec::new(),
            duration_us: convert::micros(t.elapsed()),
        }))
    }

    async fn embed(
        &self,
        _req: Request<pb::EmbedRequest>,
    ) -> Result<Response<pb::EmbedResponse>, Status> {
        Err(Status::unimplemented(
            "embeddings arrive with the ONNX classifier (M5)",
        ))
    }
}
