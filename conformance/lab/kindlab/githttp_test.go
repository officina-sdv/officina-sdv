// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...) //nolint:gosec // the test's own git calls
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// The Git server's handler serves the repository read-only and anonymously:
// a clone and a fetch work, a push is refused (403), and so is every
// receive-pack request and every method other than GET and POST.
func TestGitHandlerServesReadOnly(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	src := t.TempDir()
	git(t, src, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(src, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, src, "add", "f")
	git(t, src, "commit", "-q", "-m", "c")
	head := git(t, src, "rev-parse", "HEAD")
	root := t.TempDir()
	// The served name is that of the mounted Git directory.
	git(t, root, "clone", "-q", "--bare", src, "officina-sdv.git")

	srv := httptest.NewServer(GitHandler(root))
	defer srv.Close()
	url := srv.URL + "/officina-sdv.git"

	if refs := git(t, root, "ls-remote", url); !strings.Contains(refs, head) {
		t.Errorf("ls-remote %q lacks %s", refs, head)
	}
	dst := t.TempDir()
	git(t, dst, "clone", "-q", url, "c")
	if got := git(t, filepath.Join(dst, "c"), "rev-parse", "HEAD"); got != head {
		t.Errorf("cloned HEAD %s, want %s", got, head)
	}

	work := filepath.Join(dst, "c")
	if err := os.WriteFile(filepath.Join(work, "g"), []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, work, "add", "g")
	git(t, work, "commit", "-q", "-m", "d")
	push := exec.Command("git", "push", "-q", "origin", "main") //nolint:gosec // the test's own git call
	push.Dir = work
	push.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := push.CombinedOutput(); err == nil {
		t.Errorf("push accepted:\n%s", out)
	}
	if got := git(t, filepath.Join(root, "officina-sdv.git"), "rev-parse", "main"); got != head {
		t.Errorf("served main is %s after a push, want %s", got, head)
	}

	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/officina-sdv.git/info/refs?service=git-receive-pack", http.StatusForbidden},
		{http.MethodPost, "/officina-sdv.git/git-receive-pack", http.StatusForbidden},
		{http.MethodPut, "/officina-sdv.git/HEAD", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/officina-sdv.git/HEAD", http.StatusMethodNotAllowed},
	} {
		req, err := http.NewRequest(c.method, srv.URL+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, resp.StatusCode, c.want)
		}
	}
}
