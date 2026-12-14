// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"net/http"
	"net/http/cgi" //nolint:gosec // G504 concerns Go before 1.6.3 (httpoxy); the handler drops the Proxy header
	"os/exec"
	"strings"
	"time"
)

// GitHandler serves the Git repositories below root read-only and
// anonymously over Git's smart HTTP protocol (git http-backend): clones and
// fetches only. Every receive-pack request (a push) is refused with 403, and
// every method other than GET and POST with 405.
func GitHandler(root string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "read-only Git server", http.StatusMethodNotAllowed)
			return
		}
		if strings.Contains(r.URL.Path, "git-receive-pack") || r.URL.Query().Get("service") == "git-receive-pack" ||
			(r.Method == http.MethodPost && !strings.HasSuffix(r.URL.Path, "/git-upload-pack")) {
			http.Error(w, "read-only Git server: pushes are refused", http.StatusForbidden)
			return
		}
		gitPath, err := exec.LookPath("git")
		if err != nil {
			http.Error(w, "git is not installed", http.StatusInternalServerError)
			return
		}
		backend := &cgi.Handler{
			Path:       gitPath,
			Args:       []string{"http-backend"},
			Env:        []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"},
			InheritEnv: []string{"PATH", "HOME"},
		}
		backend.ServeHTTP(w, r)
	})
}

// GitServe serves root read-only over HTTPS until the server fails.
func GitServe(listen, root, certFile, keyFile string) error {
	srv := &http.Server{Addr: listen, Handler: GitHandler(root), ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServeTLS(certFile, keyFile)
}
