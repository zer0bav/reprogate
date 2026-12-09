// Package sandbox runs untrusted builds and PoCs in isolation and turns what
// happened into evidence (sanitizer reports, signal, exit code, output tails).
//
// Runtime is the isolation backend: hardened Docker first, gVisor (runsc) and
// Firecracker later behind the same interface. Nothing that runs here gets
// network access, secrets, or a writable view of anything but its workdir.
package sandbox

import (
	"context"
	"errors"
	"time"
)

// Limits caps one sandboxed process tree.
type Limits struct {
	MemoryMB int           // hard memory limit (also swap)
	CPUs     float64       // CPU quota
	Pids     int           // max processes/threads
	Wall     time.Duration // wall-clock timeout
	TmpMB    int           // size of the in-container /tmp tmpfs
}

// DefaultLimits suits one PoC run against an ASan build.
var DefaultLimits = Limits{MemoryMB: 2048, CPUs: 2, Pids: 256, Wall: 60 * time.Second, TmpMB: 256}

// Mount binds a host directory into the sandbox.
type Mount struct {
	Host      string // absolute host path
	Container string // absolute container path
	Writable  bool
}

// Spec is one sandboxed command.
type Spec struct {
	Image   string
	Cmd     []string
	Workdir string // container working directory
	Mounts  []Mount
	Env     map[string]string // only what the build/PoC needs; never secrets
	Limits  Limits
	Label   string // for logs and container names, [a-z0-9-] only
	// Files are written under /work before the command runs. Only a Pool
	// supports them (the cold path has no private writable directory).
	Files map[string][]byte
}

// Result is what happened.
type Result struct {
	ExitCode   int           `json:"exit_code"`
	Signal     int           `json:"signal,omitempty"` // when killed by a signal (exit code 128+n)
	TimedOut   bool          `json:"timed_out"`
	OOMKilled  bool          `json:"oom_killed"`
	Stdout     string        `json:"-"` // tail, untrusted
	Stderr     string        `json:"-"` // tail, untrusted
	Duration   time.Duration `json:"duration"`
	StartDelay time.Duration `json:"start_delay"` // runtime overhead before the command ran (when known)
}

// Runtime is an isolation backend.
type Runtime interface {
	Name() string
	Run(ctx context.Context, s Spec) (Result, error)
}

// ErrUnsafeSpec is returned for specs the runtime refuses to run.
var ErrUnsafeSpec = errors.New("sandbox: unsafe spec")
