// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package signoff_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/signoff"
)

// This test exercises the command form documented in docs/contributing.md:
//
//officina:docs-command ci.signoff git commit -s

const (
	authorName  = "Ada Contributor"
	authorEmail = "ada@example.org"
)

type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{
		"-c", "user.name=" + authorName, "-c", "user.email=" + authorEmail,
		"-c", "commit.gpgsign=false",
	}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *repo) change(name string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	old, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append(old, 'x', '\n'), 0o644); err != nil {
		r.t.Fatal(err)
	}
	r.git("add", "-A")
}

// base creates a first commit outside the checked range and returns it.
func (r *repo) base() string {
	r.change("base.txt")
	r.git("commit", "-q", "-s", "-m", "Base")
	return r.git("rev-parse", "HEAD")
}

func problems(t *testing.T, dir, rng string) []signoff.Problem {
	t.Helper()
	p, err := signoff.Verify(context.Background(), dir, rng)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return p
}

func TestSignedCommitPasses(t *testing.T) {
	r := newRepo(t)
	base := r.base()
	r.change("a.txt")
	r.git("commit", "-s", "-q", "-m", "Add a")
	if got := problems(t, r.dir, base+"..HEAD"); len(got) != 0 {
		t.Fatalf("signed commit refused: %+v", got)
	}
	msg := r.git("log", "-1", "--format=%B")
	if !strings.Contains(msg, "Signed-off-by: "+authorName+" <"+authorEmail+">") {
		t.Fatalf("git commit -s did not add the expected line: %q", msg)
	}
}

func TestMissingSignOffFails(t *testing.T) {
	r := newRepo(t)
	base := r.base()
	r.change("a.txt")
	r.git("commit", "-q", "-m", "Add a")
	sha := r.git("rev-parse", "HEAD")
	got := problems(t, r.dir, base+"..HEAD")
	if len(got) != 1 || got[0].Commit != sha {
		t.Fatalf("got %+v, want one problem for %s", got, sha)
	}
}

func TestSignOffOfAnotherPersonFails(t *testing.T) {
	r := newRepo(t)
	base := r.base()
	r.change("a.txt")
	r.git("commit", "-q", "-m", "Add a\n\nSigned-off-by: Someone Else <else@example.org>")
	if got := problems(t, r.dir, base+"..HEAD"); len(got) != 1 {
		t.Fatalf("got %+v, want one problem", got)
	}
}

func TestMergeCommitsAreChecked(t *testing.T) {
	r := newRepo(t)
	base := r.base()
	r.git("checkout", "-q", "-b", "feature")
	r.change("f.txt")
	r.git("commit", "-q", "-s", "-m", "Feature")
	r.git("checkout", "-q", "main")
	r.change("m.txt")
	r.git("commit", "-q", "-s", "-m", "Main")
	r.git("merge", "-q", "--no-ff", "--no-edit", "feature")
	merge := r.git("rev-parse", "HEAD")
	got := problems(t, r.dir, base+"..HEAD")
	if len(got) != 1 || got[0].Commit != merge {
		t.Fatalf("unsigned merge: got %+v, want one problem for %s", got, merge)
	}

	r2 := newRepo(t)
	base2 := r2.base()
	r2.git("checkout", "-q", "-b", "feature")
	r2.change("f.txt")
	r2.git("commit", "-q", "-s", "-m", "Feature")
	r2.git("checkout", "-q", "main")
	r2.change("m.txt")
	r2.git("commit", "-q", "-s", "-m", "Main")
	r2.git("merge", "-q", "--no-ff", "--no-edit", "--signoff", "feature")
	if got := problems(t, r2.dir, base2+"..HEAD"); len(got) != 0 {
		t.Fatalf("signed merge refused: %+v", got)
	}
}

func TestCheckRegistered(t *testing.T) {
	c, ok := checks.Default.Lookup("ci.signoff")
	if !ok {
		t.Fatal("ci.signoff not registered")
	}
	r := newRepo(t)
	base := r.base()
	r.change("a.txt")
	r.git("commit", "-q", "-s", "-m", "Add a")
	env := &checks.Env{RepoRoot: r.dir, Options: map[string]string{"range": base + "..HEAD"}}
	if res := checks.Execute(context.Background(), c, env); res.Verdict != checks.Pass {
		t.Fatalf("signed range: got %s %v", res.Verdict, res.Observations)
	}
	r.change("b.txt")
	r.git("commit", "-q", "-m", "Add b")
	if res := checks.Execute(context.Background(), c, env); res.Verdict != checks.Fail {
		t.Fatalf("unsigned commit: got %s", res.Verdict)
	}
}
