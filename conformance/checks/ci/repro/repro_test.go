// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package repro_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/repro"
)

const testdata = "../../../testdata/repro"

var wantImages = []repro.Image{
	{Name: "officina-bootloader", Containerfile: "bootloader/Containerfile"},
	{Name: "officina-handshake", Containerfile: "cmd/officina-handshake/Containerfile"},
	{Name: "officina-sweeper", Containerfile: "cmd/officina-sweeper/Containerfile"},
}

// fakeBuilder derives the digest from the Containerfile and the epoch; a
// Containerfile that runs `date` gets a digest that changes on every build,
// like a real build that writes the current time.
type fakeBuilder struct {
	mu   sync.Mutex
	n    int
	reqs []repro.BuildRequest
	err  error
}

func (f *fakeBuilder) Build(_ context.Context, req repro.BuildRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return "", f.err
	}
	data, err := os.ReadFile(filepath.Join(req.ContextDir, req.Containerfile))
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(data)
	_, _ = fmt.Fprint(h, req.SourceDateEpoch)
	if strings.Contains(string(data), "date") {
		f.n++
		_, _ = fmt.Fprint(h, time.Now().UnixNano(), f.n)
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// repo builds a temporary repository whose project Containerfiles are copies
// of fixtures; overrides maps an image name to another fixture.
func repo(t *testing.T, overrides map[string]string, skip ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, img := range wantImages {
		if slices.Contains(skip, img.Name) {
			continue
		}
		fixture := "deterministic"
		if o, ok := overrides[img.Name]; ok {
			fixture = o
		}
		copyFile(t, filepath.Join(testdata, fixture, "Containerfile"), filepath.Join(root, filepath.FromSlash(img.Containerfile)))
	}
	return root
}

func observationsContain(rep checks.Report, s string) bool {
	return slices.ContainsFunc(rep.Observations, func(o string) bool { return strings.Contains(o, s) })
}

func TestProjectImages(t *testing.T) {
	if got := repro.Images(); !slices.Equal(got, wantImages) {
		t.Fatalf("images: got %v, want %v", got, wantImages)
	}
}

func TestDeterministicBuildsPass(t *testing.T) {
	root := repo(t, nil)
	b := &fakeBuilder{}
	rep, err := repro.Check(context.Background(), repro.Options{RepoRoot: root, Builder: b, SourceDateEpoch: 1761800000})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(b.reqs) != 2*len(wantImages) {
		t.Fatalf("builds: got %d, want two per image", len(b.reqs))
	}
	for _, r := range b.reqs {
		if r.SourceDateEpoch != 1761800000 {
			t.Errorf("SOURCE_DATE_EPOCH %d, want the commit time", r.SourceDateEpoch)
		}
		if r.ContextDir != root {
			t.Errorf("build context %s, want the repository root", r.ContextDir)
		}
	}
}

func TestTimeWritingBuildFails(t *testing.T) {
	root := repo(t, map[string]string{"officina-sweeper": "time"})
	rep, err := repro.Check(context.Background(), repro.Options{RepoRoot: root, Builder: &fakeBuilder{}, SourceDateEpoch: 1761800000})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "officina-sweeper") {
		t.Fatalf("verdict %s, observations %v: want fail naming officina-sweeper", rep.Verdict, rep.Observations)
	}
	if observationsContain(rep, "officina-handshake") {
		t.Errorf("reproducible image reported: %v", rep.Observations)
	}
}

func TestMissingContainerfileFails(t *testing.T) {
	root := repo(t, nil, "officina-bootloader")
	rep, err := repro.Check(context.Background(), repro.Options{RepoRoot: root, Builder: &fakeBuilder{}, SourceDateEpoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "bootloader/Containerfile") {
		t.Fatalf("verdict %s, observations %v: want fail naming the missing Containerfile", rep.Verdict, rep.Observations)
	}
}

func TestBuildFailureFails(t *testing.T) {
	root := repo(t, nil)
	rep, err := repro.Check(context.Background(), repro.Options{RepoRoot: root, Builder: &fakeBuilder{err: fmt.Errorf("failed to solve")}, SourceDateEpoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "failed to solve") {
		t.Fatalf("verdict %s, observations %v: want fail with the build error", rep.Verdict, rep.Observations)
	}
}

func TestBuildOnlyBuildsEachImageOnce(t *testing.T) {
	root := repo(t, map[string]string{"officina-sweeper": "time"})
	b := &fakeBuilder{}
	rep, err := repro.Check(context.Background(), repro.Options{RepoRoot: root, Builder: b, SourceDateEpoch: 1, BuildOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(b.reqs) != len(wantImages) {
		t.Fatalf("builds: got %d, want one per image", len(b.reqs))
	}
}

func TestCommitTime(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.org",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.org",
			"GIT_AUTHOR_DATE=2026-10-30T10:00:00Z", "GIT_COMMITTER_DATE=2026-10-30T10:00:00Z",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	run("commit", "-q", "--allow-empty", "-m", "first")
	got, err := repro.CommitTime(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC).Unix()
	if got != want {
		t.Fatalf("commit time %d, want %d", got, want)
	}
}

func TestRegisteredRunFailsWithoutContainerfiles(t *testing.T) {
	c, ok := checks.Default.Lookup(repro.Name)
	if !ok {
		t.Fatal("ci.repro is not registered")
	}
	env := &checks.Env{RepoRoot: t.TempDir()}
	r := checks.Execute(context.Background(), c, env)
	if r.Verdict != checks.Fail || !slices.ContainsFunc(r.Observations, func(o string) bool { return strings.Contains(o, "Containerfile") }) {
		t.Fatalf("verdict %s, observations %v: want fail naming the missing Containerfiles", r.Verdict, r.Observations)
	}
}

// buildxAvailable reports whether the integration tests may use docker buildx.
// They create BuildKit builders, which pulls the BuildKit image, so they run
// only when OFFICINA_REPRO_DOCKER=1.
func buildxAvailable(t *testing.T) {
	t.Helper()
	if os.Getenv("OFFICINA_REPRO_DOCKER") != "1" {
		t.Skip("set OFFICINA_REPRO_DOCKER=1 to build with docker buildx")
	}
	if err := exec.Command("docker", "buildx", "version").Run(); err != nil {
		t.Skip("docker buildx not available")
	}
}

func buildTwice(t *testing.T, fixture string) (string, string) {
	t.Helper()
	ctxDir, err := filepath.Abs(filepath.Join(testdata, fixture))
	if err != nil {
		t.Fatal(err)
	}
	b := repro.NewBuildxBuilder()
	req := repro.BuildRequest{ContextDir: ctxDir, Containerfile: "Containerfile", SourceDateEpoch: 1761800000}
	d1, err := b.Build(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := b.Build(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return d1, d2
}

func TestBuildxDeterministicFixture(t *testing.T) {
	buildxAvailable(t)
	d1, d2 := buildTwice(t, "deterministic")
	if d1 != d2 {
		t.Fatalf("digests differ: %s %s", d1, d2)
	}
}

func TestBuildxTimeFixture(t *testing.T) {
	buildxAvailable(t)
	d1, d2 := buildTwice(t, "time")
	if d1 == d2 {
		t.Fatalf("digests equal for a build that writes the time: %s", d1)
	}
}
