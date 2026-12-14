// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// OptionHarborCredentials names a file holding "<user>:<password>" of a
// read-only Harbor robot account for the run.
const OptionHarborCredentials = "harbor-credentials" //nolint:gosec // an option name, not a credential

// Harbor reads the lab registry's API.
type Harbor struct {
	URL      string
	User     string
	Password string
	HTTP     *http.Client
}

// NewHarbor builds the registry client of a lab run.
func NewHarbor(env *checks.Env) (*Harbor, error) {
	if env.Lab.DNSZone == "" {
		return nil, checks.Unreachable("lab registry", fmt.Errorf("no lab DNS zone for this run"))
	}
	cred, err := ReadTextFile(env, OptionHarborCredentials)
	if err != nil {
		return nil, err
	}
	user, pass, _ := strings.Cut(cred, ":")
	return &Harbor{URL: "https://harbor." + env.Lab.DNSZone, User: user, Password: pass, HTTP: env.HTTPClient()}, nil
}

// Get reads one API path into out.
func (h *Harbor) Get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(h.URL, "/")+"/api/v2.0"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if h.User != "" {
		req.SetBasicAuth(h.User, h.Password)
	}
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return checks.Unreachable("lab registry", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry %s: %s", path, resp.Status)
	}
	return json.Unmarshal(body, out)
}

// artefacts is the registry API's collection of a repository's artefacts.
const artefacts = "/artifacts" //nolint:misspell // registry API path

// ArtefactsPath returns the API path of a repository's artefacts, or of one
// artefact when a digest is given.
func ArtefactsPath(project, repository, digest string) string {
	p := RepoPath(project, repository) + artefacts
	if digest != "" {
		p += "/" + digest
	}
	return p
}

// RepoPath escapes a repository name inside a project for the API path.
func RepoPath(project, repository string) string {
	return "/projects/" + url.PathEscape(project) + "/repositories/" + url.PathEscape(url.PathEscape(repository))
}
