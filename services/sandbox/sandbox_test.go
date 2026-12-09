package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

const asanOut = `some program output
=================================================================
==4021==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000015 at pc 0x55d1c2a1b3f4 bp 0x7ffc sp 0x7ffc
WRITE of size 4 at 0x602000000015 thread T0
    #0 0x55d1c2a1b3f4 in ws_decode /src/curl/lib/ws.c:412:9
    #1 0x55d1c2a1b000 in Curl_ws_recv /src/curl/lib/ws.c:880:5
    #2 0x55d1c2a1a000 in main /work/poc.c:10:3
    #3 0x7f00 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d90)

0x602000000015 is located 0 bytes after 5-byte region [0x602000000010,0x602000000015)
allocated by thread T0 here:
    #0 0x4a1b in malloc (/work/poc+0x4a1b)
    #1 0x55d1 in ws_init /src/curl/lib/ws.c:100:7

SUMMARY: AddressSanitizer: heap-buffer-overflow /src/curl/lib/ws.c:412:9 in ws_decode
==4021==ABORTING
`

func TestParseASan(t *testing.T) {
	reps := ParseSanitizers(asanOut)
	if len(reps) != 1 {
		t.Fatalf("%+v", reps)
	}
	r := reps[0]
	if r.Sanitizer != "asan" || r.BugType != "heap-buffer-overflow" || r.Access != "WRITE" || r.Size != 4 {
		t.Fatalf("%+v", r)
	}
	if len(r.Frames) != 4 || r.Frames[0] != (Frame{Func: "ws_decode", File: "/src/curl/lib/ws.c", Line: 412}) {
		t.Fatalf("frames %+v", r.Frames)
	}
	for _, f := range r.Frames {
		if f.Func == "ws_init" || f.Func == "malloc" {
			t.Fatalf("allocation stack leaked into frames: %+v", r.Frames)
		}
	}
	if !strings.Contains(r.Summary, "ws.c:412") {
		t.Fatalf("summary %q", r.Summary)
	}
}

func TestParseOtherSanitizers(t *testing.T) {
	out := "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n" +
		"    #0 0x1 in Curl_parse lib/url.c:77:3\nSUMMARY: AddressSanitizer: SEGV lib/url.c:77:3 in Curl_parse\n" +
		"==8==ERROR: LeakSanitizer: detected memory leaks\n    #0 0x1 in malloc\nSUMMARY: AddressSanitizer: 24 byte(s) leaked\n" +
		"lib/cookie.c:607:15: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n"
	reps := ParseSanitizers(out)
	kinds := []string{}
	for _, r := range reps {
		kinds = append(kinds, r.Sanitizer+":"+r.BugType)
	}
	want := "asan:SEGV lsan:memory-leak ubsan:signed-integer-overflow"
	if strings.Join(kinds, " ") != want {
		t.Fatalf("got %v want %s", kinds, want)
	}
}

func TestParseBoundedOnHostileOutput(t *testing.T) {
	big := strings.Repeat("==1==ERROR: AddressSanitizer: x\n"+strings.Repeat("    #1 0x1 in f a.c:1\n", 100), 500)
	start := time.Now()
	reps := ParseSanitizers(big)
	if len(reps) > maxReports || time.Since(start) > 2*time.Second {
		t.Fatalf("%d reports in %v", len(reps), time.Since(start))
	}
	for _, r := range reps {
		if len(r.Frames) > maxFrames {
			t.Fatal("frames not capped")
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		r    Result
		want string
	}{
		{Result{Stderr: asanOut, ExitCode: 1}, StatusCrashed},
		{Result{ExitCode: 139, Signal: 11}, StatusCrashed},
		{Result{ExitCode: 137, Signal: 9, OOMKilled: true}, StatusNoCrash},
		{Result{TimedOut: true, ExitCode: 137, Signal: 9}, StatusTimeout},
		{Result{ExitCode: 0, Stdout: "all good"}, StatusNoCrash},
	}
	for i, c := range cases {
		if got, _ := Classify(c.r); got != c.want {
			t.Errorf("case %d: %s want %s", i, got, c.want)
		}
	}
}

func TestDockerArgsAreHardened(t *testing.T) {
	d := &Docker{}
	a, err := d.args(Spec{Image: "reprogate/sandbox:dev", Cmd: []string{"/work/poc"}, Workdir: "/work",
		Mounts: []Mount{{Host: "/home/u/.cache/rg/sb/1", Container: "/work", Writable: true},
			{Host: "/home/u/.cache/rg/repos/wt", Container: "/src"}},
		Env: map[string]string{"ASAN_OPTIONS": "abort_on_error=1"}, Label: "t"}, "rg-t-1")
	if err != nil {
		t.Fatal(err)
	}
	j := strings.Join(a, " ")
	for _, want := range []string{"--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--user 65534:65534", "--pids-limit", "--memory 2048m", "--memory-swap 2048m", "--ulimit core=0",
		"dst=/src,bind-propagation=rprivate,readonly", "dst=/work,bind-propagation=rprivate --mount"} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q in %s", want, j)
		}
	}
	if strings.Contains(j, "--privileged") || strings.Contains(j, "docker.sock") {
		t.Fatal(j)
	}
	if a[len(a)-2] != "reprogate/sandbox:dev" || a[len(a)-3] != "--" {
		t.Fatalf("image/command boundary: %v", a[len(a)-3:])
	}
}

func TestDockerRefusesUnsafeSpecs(t *testing.T) {
	d := &Docker{}
	ok := Spec{Image: "img", Cmd: []string{"x"}}
	bad := []Spec{
		{Image: "--privileged", Cmd: []string{"x"}},
		{Image: "img"},
		{Image: "img", Cmd: []string{"x"}, Mounts: []Mount{{Host: "/var/run/docker.sock", Container: "/s"}}},
		{Image: "img", Cmd: []string{"x"}, Mounts: []Mount{{Host: "/", Container: "/host"}}},
		{Image: "img", Cmd: []string{"x"}, Mounts: []Mount{{Host: "/a/../etc", Container: "/w"}}},
		{Image: "img", Cmd: []string{"x"}, Mounts: []Mount{{Host: "/a", Container: "/etc"}}},
		{Image: "img", Cmd: []string{"x"}, Mounts: []Mount{{Host: "/a,dst=/etc", Container: "/w"}}},
		{Image: "img", Cmd: []string{"x"}, Env: map[string]string{"bad key": "v"}},
		{Image: "img", Cmd: []string{"x"}, Label: "Bad Label"},
	}
	if _, err := d.args(ok, "n"); err != nil {
		t.Fatal(err)
	}
	for i, s := range bad {
		if _, err := d.args(s, "n"); err == nil {
			t.Errorf("unsafe spec %d accepted", i)
		}
	}
	if _, err := (&Docker{User: "0"}).args(ok, "n"); err == nil {
		t.Error("root user accepted")
	}
}

// TestDockerASanSmoke compiles and runs a tiny overflow inside the hardened
// sandbox. Needs docker and the sandbox image: RG_SANDBOX_IMAGE=reprogate/sandbox:dev.
func TestDockerASanSmoke(t *testing.T) {
	img := os.Getenv("RG_SANDBOX_IMAGE")
	if img == "" {
		t.Skip("set RG_SANDBOX_IMAGE to run the docker smoke test")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	work := t.TempDir()
	if err := os.Chmod(work, 0o777); err != nil { // container runs as nobody
		t.Fatal(err)
	}
	src := "#include <stdlib.h>\n#include <string.h>\nint main(void){char *p=malloc(5);memcpy(p,\"overflow\",8);return p[0];}\n"
	if err := os.WriteFile(filepath.Join(work, "poc.c"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Docker{}
	ctx := context.Background()
	res, err := d.Run(ctx, Spec{Image: img, Label: "smoke", Workdir: "/work",
		Cmd:    []string{"sh", "-c", "clang -g -fsanitize=address -o /work/poc /work/poc.c && /work/poc"},
		Mounts: []Mount{{Host: work, Container: "/work", Writable: true}},
		Env:    map[string]string{"ASAN_OPTIONS": "detect_leaks=0"}, Limits: Limits{Wall: 60 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	status, reps := Classify(res)
	if status != StatusCrashed || len(reps) == 0 || reps[0].BugType != "heap-buffer-overflow" {
		t.Fatalf("status %s reps %+v\nstderr: %s", status, reps, res.Stderr)
	}
	if reps[0].Frames[0].Func != "__asan_memcpy" && reps[0].Frames[len(reps[0].Frames)-1].Func == "" {
		t.Logf("frames: %+v", reps[0].Frames)
	}

	// Network really is off.
	net, err := d.Run(ctx, Spec{Image: img, Label: "net", Cmd: []string{"sh", "-c", "cat /proc/net/route | wc -l; ls /sys/class/net"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(net.Stdout, "eth0") {
		t.Fatalf("network interface present: %s", net.Stdout)
	}

	// Timeouts kill the container.
	slow, err := d.Run(ctx, Spec{Image: img, Label: "slow", Cmd: []string{"sleep", "30"}, Limits: Limits{Wall: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	if !slow.TimedOut || slow.Duration > 10*time.Second {
		t.Fatalf("timeout not enforced: %+v", slow)
	}
}

// TestDockerStartLatency measures create+start+inspect+rm of a no-op
// container (the per-run overhead). Gated like the smoke test.
func TestDockerStartLatency(t *testing.T) {
	img := os.Getenv("RG_SANDBOX_IMAGE")
	if img == "" || os.Getenv("RG_SANDBOX_BENCH") == "" {
		t.Skip("set RG_SANDBOX_IMAGE and RG_SANDBOX_BENCH=1")
	}
	d := &Docker{}
	var ds []time.Duration
	for i := 0; i < 20; i++ {
		start := time.Now()
		if _, err := d.Run(context.Background(), Spec{Image: img, Label: "lat", Cmd: []string{"true"}}); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(start))
	}
	for i := 1; i < len(ds); i++ {
		for j := i; j > 0 && ds[j] < ds[j-1]; j-- {
			ds[j], ds[j-1] = ds[j-1], ds[j]
		}
	}
	t.Logf("docker no-op run (n=%d): p50 %v p95 %v max %v", len(ds), ds[len(ds)/2], ds[len(ds)*95/100], ds[len(ds)-1])
}

func TestPoolRefusesUnsafeConfig(t *testing.T) {
	d := &Docker{}
	root := t.TempDir()
	cases := []PoolConfig{
		{Image: "debian:bookworm-slim", Root: "relative"},
		{Image: "debian:bookworm-slim", Root: root, Mounts: []Mount{{Host: "/srv/x", Container: "/src", Writable: true}}},
		{Image: "debian:bookworm-slim", Root: root, Mounts: []Mount{{Host: "/srv/x", Container: "/work/x"}}},
		{Image: "Bad Image", Root: root},
	}
	for i, c := range cases {
		if p, err := NewPool(d, c); err == nil {
			p.Close()
			t.Errorf("case %d: accepted %+v", i, c)
		}
	}
}

func TestPoolFileNames(t *testing.T) {
	for _, bad := range []string{"/etc/passwd", "../x", "a/../../x", "", "a\\b", "./a", "a//b"} {
		if err := checkFiles(map[string][]byte{bad: nil}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := checkFiles(map[string][]byte{"poc.c": []byte("x"), "in/data.bin": nil}); err != nil {
		t.Fatal(err)
	}
	if err := checkFiles(map[string][]byte{"big": make([]byte, MaxFilesBytes+1)}); err == nil {
		t.Error("accepted oversized files")
	}
	if _, err := (&Docker{}).Run(context.Background(), Spec{Image: "x", Cmd: []string{"true"}, Files: map[string][]byte{"a": nil}}); err == nil {
		t.Error("cold path accepted Files")
	}
}

// TestPoolSmoke needs docker and an image with sh, sleep and find:
// RG_SANDBOX_IMAGE=debian:bookworm-slim (or reprogate/sandbox:dev).
func TestPoolSmoke(t *testing.T) {
	img := os.Getenv("RG_SANDBOX_IMAGE")
	if img == "" {
		t.Skip("set RG_SANDBOX_IMAGE to run the pool smoke test")
	}
	p, err := NewPool(&Docker{}, PoolConfig{Image: img, Size: 1, Root: filepath.Join(t.TempDir(), "pool"),
		Limits: Limits{MemoryMB: 256, CPUs: 1, Pids: 64, TmpMB: 16}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		p.Close()
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "name=rg-pool-").Output()
		if strings.TrimSpace(string(out)) != "" {
			t.Errorf("leftover pool containers: %s", out)
		}
	}()
	ctx := context.Background()

	// Files are visible, the user is nobody, there is no network, writes stay private.
	r, err := p.Run(ctx, Spec{Cmd: []string{"sh", "-c", "cat in.txt; id -u; ls /sys/class/net; echo secret > mine.txt"},
		Files: map[string][]byte{"in.txt": []byte("hello\n")}, Env: map[string]string{"X": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.ExitCode != 0 || !strings.Contains(r.Stdout, "hello") || !strings.Contains(r.Stdout, "65534") {
		t.Fatalf("unexpected result %+v stdout=%q stderr=%q", r, r.Stdout, r.Stderr)
	}
	if strings.Contains(r.Stdout, "eth0") {
		t.Fatalf("network interface present: %q", r.Stdout)
	}
	// The next run gets a fresh container: nothing from the previous run.
	r, err = p.Run(ctx, Spec{Cmd: []string{"sh", "-c", "ls -A /work; test ! -e /work/mine.txt"}})
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("state leaked between runs: %+v %v stdout=%q", r, err, r.Stdout)
	}
	// Exit codes and timeouts.
	r, _ = p.Run(ctx, Spec{Cmd: []string{"sh", "-c", "exit 7"}})
	if r.ExitCode != 7 {
		t.Fatalf("exit code %d, want 7", r.ExitCode)
	}
	r, _ = p.Run(ctx, Spec{Cmd: []string{"sleep", "30"}, Limits: Limits{Wall: 500 * time.Millisecond}})
	if !r.TimedOut || r.Duration > 10*time.Second {
		t.Fatalf("timeout not enforced: %+v", r)
	}
}

func TestPoolStartLatency(t *testing.T) {
	img := os.Getenv("RG_SANDBOX_IMAGE")
	if img == "" || os.Getenv("RG_SANDBOX_BENCH") == "" {
		t.Skip("set RG_SANDBOX_IMAGE and RG_SANDBOX_BENCH=1")
	}
	p, err := NewPool(&Docker{}, PoolConfig{Image: img, Size: 2, Root: filepath.Join(t.TempDir(), "pool")})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var ds []time.Duration
	for i := 0; i < 20; i++ {
		// Steady state: wait until the pool has refilled, as a server between reports would.
		for w := 0; p.Ready() < 2 && w < 200; w++ {
			time.Sleep(50 * time.Millisecond)
		}
		start := time.Now()
		if _, err := p.Run(context.Background(), Spec{Label: "lat", Cmd: []string{"true"}}); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(start))
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	t.Logf("pooled no-op run (n=%d): p50 %v p95 %v max %v", len(ds), ds[len(ds)/2], ds[len(ds)*95/100], ds[len(ds)-1])
}
