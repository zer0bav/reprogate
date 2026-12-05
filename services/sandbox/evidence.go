package sandbox

import (
	"regexp"
	"strconv"
	"strings"
)

// Frame is one symbolized stack frame.
type Frame struct {
	Func string `json:"func"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// SanitizerReport is one parsed sanitizer finding.
type SanitizerReport struct {
	Sanitizer string  `json:"sanitizer"` // asan, lsan, ubsan, msan, tsan
	BugType   string  `json:"bug_type"`  // heap-buffer-overflow, SEGV, signed-integer-overflow, ...
	Access    string  `json:"access,omitempty"`
	Size      int     `json:"size,omitempty"`
	Frames    []Frame `json:"frames"`
	Summary   string  `json:"summary,omitempty"`
}

const (
	maxReports = 8
	maxFrames  = 16
)

var (
	sanHeader = regexp.MustCompile(`==\d+==\s*(?:ERROR|WARNING): (AddressSanitizer|LeakSanitizer|MemorySanitizer|ThreadSanitizer|HWAddressSanitizer): ([A-Za-z0-9_-]+(?: [a-z-]+)?)`)
	ubsanLine = regexp.MustCompile(`(?m)^(\S+?):(\d+):\d+: runtime error: ([^\n]{1,200})`)
	access    = regexp.MustCompile(`^(READ|WRITE) of size (\d+)`)
	frameNum  = regexp.MustCompile(`^\s*#(\d+) 0x[0-9a-fA-F]+`)
	frameRe   = regexp.MustCompile(`^\s*#\d+ 0x[0-9a-fA-F]+ in (\S+)(?: (\S+?):(\d+)(?::\d+)?)?`)
	summaryRe = regexp.MustCompile(`^SUMMARY: (\w+): ([^\n]{1,300})`)
)

var sanShort = map[string]string{
	"AddressSanitizer":   "asan",
	"HWAddressSanitizer": "hwasan",
	"LeakSanitizer":      "lsan",
	"MemorySanitizer":    "msan",
	"ThreadSanitizer":    "tsan",
}

// ParseSanitizers extracts sanitizer reports from (untrusted) program output.
func ParseSanitizers(out string) []SanitizerReport {
	var reps []SanitizerReport
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines) && len(reps) < maxReports; i++ {
		m := sanHeader.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		bug := m[2]
		// "SEGV on unknown address" -> "SEGV"; "detected memory leaks" -> "memory-leak".
		switch {
		case strings.HasPrefix(bug, "detected"):
			bug = "memory-leak"
		default:
			bug = strings.Fields(bug)[0]
		}
		r := SanitizerReport{Sanitizer: sanShort[m[1]], BugType: bug}
		// Frames of the first stack only (the faulting access); the
		// "allocated by" / "freed by" stacks that follow restart at #0.
		firstDone := false
		for j := i + 1; j < len(lines); j++ {
			l := lines[j]
			if sanHeader.MatchString(l) {
				i = j - 1
				break
			}
			if a := access.FindStringSubmatch(strings.TrimSpace(l)); a != nil && r.Access == "" {
				r.Access = a[1]
				r.Size, _ = strconv.Atoi(a[2])
				continue
			}
			if n := frameNum.FindStringSubmatch(l); n != nil {
				if n[1] == "0" && len(r.Frames) > 0 {
					firstDone = true
				}
				if f := frameRe.FindStringSubmatch(l); f != nil && !firstDone && len(r.Frames) < maxFrames {
					fr := Frame{Func: f[1]}
					if f[2] != "" && !strings.HasPrefix(f[2], "(") {
						fr.File = f[2]
						fr.Line, _ = strconv.Atoi(f[3])
					}
					r.Frames = append(r.Frames, fr)
				}
				continue
			}
			if sm := summaryRe.FindStringSubmatch(l); sm != nil {
				r.Summary = sm[2]
				i = j
				break
			}
		}
		reps = append(reps, r)
	}
	// UBSan in non-fatal mode prints one line per finding, no header.
	for _, m := range ubsanLine.FindAllStringSubmatch(out, maxReports) {
		if len(reps) >= maxReports {
			break
		}
		line, _ := strconv.Atoi(m[2])
		reps = append(reps, SanitizerReport{Sanitizer: "ubsan", BugType: ubsanKind(m[3]),
			Frames: []Frame{{File: m[1], Line: line}}, Summary: m[3]})
	}
	return reps
}

func ubsanKind(msg string) string {
	for _, k := range []struct{ needle, kind string }{
		{"signed integer overflow", "signed-integer-overflow"},
		{"unsigned integer overflow", "unsigned-integer-overflow"},
		{"shift exponent", "shift-exponent"},
		{"left shift", "shift-base"},
		{"null pointer", "null-pointer-use"},
		{"misaligned address", "misaligned-access"},
		{"index", "out-of-bounds-index"},
		{"division by zero", "division-by-zero"},
		{"load of value", "invalid-load"},
	} {
		if strings.Contains(msg, k.needle) {
			return k.kind
		}
	}
	return "undefined-behavior"
}

// Status values mirror reprogate.v1.ReproStatus.
const (
	StatusCrashed     = "CRASHED"
	StatusNoCrash     = "NO_CRASH"
	StatusBuildFailed = "BUILD_FAILED"
	StatusTimeout     = "TIMEOUT"
	StatusUnsupported = "UNSUPPORTED"
)

// crashSignals are signals that mean the program crashed (not that it was stopped).
var crashSignals = map[int]bool{4: true, 6: true, 7: true, 8: true, 11: true}

// Classify turns a run result into a repro status plus parsed reports.
func Classify(r Result) (string, []SanitizerReport) {
	reps := ParseSanitizers(r.Stderr + "\n" + r.Stdout)
	switch {
	case len(reps) > 0:
		return StatusCrashed, reps
	case r.TimedOut:
		return StatusTimeout, nil
	case r.Signal != 0 && crashSignals[r.Signal] && !r.OOMKilled:
		return StatusCrashed, nil
	default:
		return StatusNoCrash, nil
	}
}
