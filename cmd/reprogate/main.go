// Command reprogate is the CLI and all-in-one binary.
//
//	reprogate triage report.md --repo <url> --commit <sha>
//
// All-in-one mode spawns reprogate-engine (Rust) as a child process on a Unix
// socket, checks out the repo via repo-cache, runs the TriageAgent (T0-T2)
// and prints a JSON verdict with per-tier latency. Implementation: Agent G (M1).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "reprogate: not implemented yet (M1)")
	os.Exit(2)
}
