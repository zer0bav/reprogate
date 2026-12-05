package engineclient

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "github.com/reprogate/reprogate/gen/go/reprogate/v1"
)

// grpcEngine talks to reprogate-engine over gRPC (Unix socket or TCP).
type grpcEngine struct {
	conn *grpc.ClientConn
	ex   pb.ExtractorClient
	tf   pb.TextFeaturesClient
	ix   pb.IndexerClient
	cl   pb.ClassifierClient
}

// maxMsg bounds engine responses (references, snippets) to keep memory flat.
const maxMsg = 16 << 20

// Dial connects to an engine at target: "unix:///abs/path.sock" or "host:port".
// The engine is local (UDS) or on the compose network; transport security is
// the network's job (M4 adds mTLS for remote engines).
func Dial(target string) (Engine, error) {
	conn, err := grpc.NewClient(target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.WaitForReady(true), grpc.MaxCallRecvMsgSize(maxMsg)),
	)
	if err != nil {
		return nil, fmt.Errorf("engine dial %s: %w", target, err)
	}
	return &grpcEngine{
		conn: conn,
		ex:   pb.NewExtractorClient(conn),
		tf:   pb.NewTextFeaturesClient(conn),
		ix:   pb.NewIndexerClient(conn),
		cl:   pb.NewClassifierClient(conn),
	}, nil
}

func (g *grpcEngine) Close() error { return g.conn.Close() }

func (g *grpcEngine) Extract(ctx context.Context, title, body string) (Extraction, error) {
	r, err := g.ex.Extract(ctx, &pb.ExtractRequest{Title: title, Body: body})
	if err != nil {
		return Extraction{}, err
	}
	out := Extraction{Truncated: r.GetTruncated()}
	for _, ref := range r.GetReferences() {
		out.References = append(out.References, fromPBRef(ref))
	}
	for _, b := range r.GetCodeBlocks() {
		out.CodeBlocks = append(out.CodeBlocks, CodeBlock{Lang: b.GetLang(), Content: b.GetContent(),
			SpanStart: b.GetSpanStart(), SpanEnd: b.GetSpanEnd()})
	}
	return out, nil
}

func (g *grpcEngine) Simhash(ctx context.Context, text string) (uint64, error) {
	r, err := g.tf.Simhash(ctx, &pb.SimhashRequest{Text: text})
	if err != nil {
		return 0, err
	}
	return r.GetSimhash(), nil
}

func (g *grpcEngine) SlopRules(ctx context.Context, title, body string) ([]RuleHit, error) {
	r, err := g.tf.SlopRules(ctx, &pb.SlopRulesRequest{Title: title, Body: body})
	if err != nil {
		return nil, err
	}
	hits := make([]RuleHit, 0, len(r.GetHits()))
	for _, h := range r.GetHits() {
		hits = append(hits, RuleHit{Rule: h.GetRule(), Description: h.GetDescription(), Weight: h.GetWeight(),
			SpanStart: h.GetSpanStart(), SpanEnd: h.GetSpanEnd()})
	}
	return hits, nil
}

func (g *grpcEngine) EnsureIndex(ctx context.Context, repoKey, commit, worktree string) (IndexInfo, error) {
	r, err := g.ix.EnsureIndex(ctx, &pb.EnsureIndexRequest{RepoKey: repoKey, Commit: commit, WorktreePath: worktree})
	if err != nil {
		return IndexInfo{}, err
	}
	return IndexInfo{IndexID: r.GetIndexId(), CacheHit: r.GetCacheHit(), Files: r.GetFiles(),
		Symbols: r.GetSymbols(), DurationMS: r.GetDurationMs()}, nil
}

func (g *grpcEngine) BatchVerify(ctx context.Context, indexID string, refs []Reference) ([]Reference, error) {
	req := &pb.BatchVerifyRequest{IndexId: indexID, References: make([]*pb.Reference, 0, len(refs))}
	for _, r := range refs {
		req.References = append(req.References, toPBRef(r))
	}
	resp, err := g.ix.BatchVerify(ctx, req)
	if err != nil {
		return nil, err
	}
	out := make([]Reference, 0, len(resp.GetReferences()))
	for _, r := range resp.GetReferences() {
		out = append(out, fromPBRef(r))
	}
	return out, nil
}

func (g *grpcEngine) Score(ctx context.Context, title, body string, refs []Reference) (Score, error) {
	req := &pb.ScoreRequest{Title: title, Body: body}
	for _, r := range refs {
		req.References = append(req.References, toPBRef(r))
	}
	r, err := g.cl.Score(ctx, req)
	if err != nil {
		return Score{}, err
	}
	return Score{SlopProbability: r.GetSlopProbability(), Model: r.GetModel()}, nil
}

// ---------------------------------------------------------------- conversions

const (
	kindPrefix   = "REFERENCE_KIND_"
	statusPrefix = "RESOLUTION_STATUS_"
)

func fromPBRef(r *pb.Reference) Reference {
	out := Reference{
		Kind:       strings.TrimPrefix(r.GetKind().String(), kindPrefix),
		Raw:        r.GetRaw(),
		Normalized: r.GetNormalized(),
		File:       r.GetFile(),
		Line:       r.GetLine(),
		SpanStart:  r.GetSpanStart(),
		SpanEnd:    r.GetSpanEnd(),
	}
	if res := r.GetResolution(); res != nil {
		out.Resolution = &Resolution{
			Status:      strings.TrimPrefix(res.GetStatus().String(), statusPrefix),
			MatchedPath: res.GetMatchedPath(),
			MatchedLine: res.GetMatchedLine(),
			Snippet:     res.GetSnippet(),
			Note:        res.GetNote(),
			Candidates:  res.GetCandidates(),
		}
	}
	return out
}

func toPBRef(r Reference) *pb.Reference {
	out := &pb.Reference{
		Kind:       pb.ReferenceKind(pb.ReferenceKind_value[kindPrefix+r.Kind]),
		Raw:        r.Raw,
		Normalized: r.Normalized,
		File:       r.File,
		Line:       r.Line,
		SpanStart:  r.SpanStart,
		SpanEnd:    r.SpanEnd,
	}
	if res := r.Resolution; res != nil {
		out.Resolution = &pb.Resolution{
			Status:      pb.ResolutionStatus(pb.ResolutionStatus_value[statusPrefix+res.Status]),
			MatchedPath: res.MatchedPath,
			MatchedLine: res.MatchedLine,
			Snippet:     res.Snippet,
			Note:        res.Note,
			Candidates:  res.Candidates,
		}
	}
	return out
}
