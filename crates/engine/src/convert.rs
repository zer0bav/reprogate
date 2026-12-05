//! Conversions between crate types and generated protobuf types.

use common::pb;
use indexer::{ClaimKind, Status};

pub fn ref_kind(k: extractor::RefKind) -> pb::ReferenceKind {
    use extractor::RefKind as K;
    match k {
        K::File => pb::ReferenceKind::File,
        K::Symbol => pb::ReferenceKind::Symbol,
        K::Line => pb::ReferenceKind::Line,
        K::Version => pb::ReferenceKind::Version,
        K::Cve => pb::ReferenceKind::Cve,
        K::Cwe => pb::ReferenceKind::Cwe,
        K::Signature => pb::ReferenceKind::Signature,
    }
}

pub fn reference(r: extractor::Reference) -> pb::Reference {
    pb::Reference {
        kind: ref_kind(r.kind) as i32,
        raw: r.raw,
        normalized: r.normalized,
        file: r.file,
        line: r.line,
        span_start: r.span_start,
        span_end: r.span_end,
        resolution: None,
    }
}

pub fn code_block(b: extractor::CodeBlock) -> pb::CodeBlock {
    pb::CodeBlock {
        lang: b.lang,
        content: b.content,
        span_start: b.span_start,
        span_end: b.span_end,
    }
}

pub fn rule_hit(h: extractor::RuleHit) -> pb::RuleHit {
    pb::RuleHit {
        rule: h.rule.to_string(),
        description: h.description.to_string(),
        weight: h.weight,
        span_start: h.span_start,
        span_end: h.span_end,
    }
}

pub fn claim_kind(k: i32) -> ClaimKind {
    match pb::ReferenceKind::try_from(k) {
        Ok(pb::ReferenceKind::File) => ClaimKind::File,
        Ok(pb::ReferenceKind::Symbol) => ClaimKind::Symbol,
        Ok(pb::ReferenceKind::Line) => ClaimKind::Line,
        Ok(pb::ReferenceKind::Signature) => ClaimKind::Signature,
        _ => ClaimKind::Other,
    }
}

pub fn status(s: Status) -> pb::ResolutionStatus {
    match s {
        Status::Found => pb::ResolutionStatus::Found,
        Status::NotFound => pb::ResolutionStatus::NotFound,
        Status::Mismatch => pb::ResolutionStatus::Mismatch,
        Status::Fuzzy => pb::ResolutionStatus::Fuzzy,
        Status::Uncheckable => pb::ResolutionStatus::Uncheckable,
        Status::Rejected => pb::ResolutionStatus::Rejected,
    }
}

pub fn resolution(r: indexer::Resolution) -> pb::Resolution {
    pb::Resolution {
        status: status(r.status) as i32,
        matched_path: r.matched_path,
        matched_line: r.matched_line,
        snippet: r.snippet,
        note: r.note,
        candidates: r.candidates,
    }
}

/// Resolve one wire reference against an index.
pub fn resolve(idx: &indexer::Index, r: &pb::Reference) -> pb::Resolution {
    let claim = indexer::Claim {
        kind: claim_kind(r.kind),
        raw: &r.raw,
        normalized: &r.normalized,
        file: &r.file,
        line: r.line,
    };
    resolution(idx.resolve(&claim))
}

pub fn micros(d: std::time::Duration) -> u32 {
    d.as_micros().min(u32::MAX as u128) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_roundtrip() {
        for (k, c) in [
            (extractor::RefKind::File, ClaimKind::File),
            (extractor::RefKind::Symbol, ClaimKind::Symbol),
            (extractor::RefKind::Line, ClaimKind::Line),
            (extractor::RefKind::Signature, ClaimKind::Signature),
            (extractor::RefKind::Cve, ClaimKind::Other),
            (extractor::RefKind::Version, ClaimKind::Other),
        ] {
            assert_eq!(claim_kind(ref_kind(k) as i32), c);
        }
        assert_eq!(claim_kind(999), ClaimKind::Other);
    }
}
