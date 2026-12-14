// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package argocdsso is the conformance scenario conf.argocd-sso: the Argo CD
// command-line sign-in of the lab user pages, argocd login with single
// sign-on, works as documented for a user holding officina-viewer; the token
// it stores lists the platform's applications and is handed to later checks
// of the run.
package argocdsso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.argocd-sso"

// Check is the registration of conf.argocd-sso.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// FormLogin is the documented Argo CD sign-in.
const FormLogin = "argocd login argocd.<zone> --sso --grpc-web"

// RootApplication must be visible to a viewer.
const RootApplication = "officina-sdv"

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormLogin}

// Source drives the lab.
type Source interface {
	// LoginInput is the input of the login: a home directory of its own,
	// where the CLI stores its token; done removes it.
	LoginInput() (in confkit.DocsInput, done func(), err error)
	// RunDocumented runs the documented login; the browser sign-in is
	// completed as the input's user.
	confkit.Documented
	// Token reads the token the CLI stored for the login of in.
	Token(in confkit.DocsInput) (string, error)
	// Applications lists the applications the token may see.
	Applications(ctx context.Context, token string) ([]string, error)
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, env.Share)
}

// Evaluate runs the login and applies the pass rules; the token of a
// successful sign-in goes to the run share.
func Evaluate(ctx context.Context, src Source, share *checks.Share) (checks.Report, error) {
	var p labkit.Problems
	docs := &confkit.Docs{}
	d := map[string]any{}
	report := func() checks.Report {
		docs.Into(d)
		return p.Report(d)
	}
	in, done, err := src.LoginInput()
	if err != nil {
		return checks.Report{}, err
	}
	defer done()
	in.User = confkit.UserViewer
	res, err := src.RunDocumented(ctx, FormLogin, in)
	if err != nil {
		return checks.Report{}, err
	}
	d["loginExit"] = res.ExitCode
	if res.ExitCode != 0 {
		p.Addf("%s exited %d", FormLogin, res.ExitCode)
		return report(), nil
	}
	token, err := src.Token(in)
	if err != nil {
		return checks.Report{}, err
	}
	if token == "" {
		p.Addf("the login stored no token")
		return report(), nil
	}
	apps, err := src.Applications(ctx, token)
	if err != nil {
		return checks.Report{}, err
	}
	d["applications"] = len(apps)
	if !slices.Contains(apps, RootApplication) {
		p.Addf("the viewer's token does not list the Application %s", RootApplication)
		return report(), nil
	}
	docs.Ran(FormLogin)
	share.Put(checks.ShareArgoCDToken, []byte(token))
	return report(), nil
}

// LabSource drives a lab.
type LabSource struct {
	Lab *confkit.Lab
	// HTTP calls the Argo CD API; the run's client when nil.
	HTTP *http.Client
}

// LoginInput implements Source.
func (s *LabSource) LoginInput() (confkit.DocsInput, func(), error) {
	home, err := os.MkdirTemp("", "officina-conf-argocd-")
	if err != nil {
		return confkit.DocsInput{}, nil, err
	}
	return confkit.DocsInput{Env: []string{"HOME=" + home}}, func() { _ = os.RemoveAll(home) }, nil
}

// RunDocumented implements Source.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

func homeOf(in confkit.DocsInput) string {
	for _, kv := range in.Env {
		if len(kv) > 5 && kv[:5] == "HOME=" {
			return kv[5:]
		}
	}
	return ""
}

// Token implements Source: the auth token of the CLI's configuration file.
func (s *LabSource) Token(in confkit.DocsInput) (string, error) {
	home := homeOf(in)
	if home == "" {
		return "", errors.New("the login has no home directory")
	}
	data, err := os.ReadFile(filepath.Join(home, ".config", "argocd", "config")) //nolint:gosec // written by the login
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var cfg struct {
		Users []struct {
			AuthToken string `json:"auth-token"`
		} `json:"users"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return "", fmt.Errorf("argocd configuration: %w", err)
	}
	for _, u := range cfg.Users {
		if u.AuthToken != "" {
			return u.AuthToken, nil
		}
	}
	return "", nil
}

// Applications implements Source through the Argo CD API.
func (s *LabSource) Applications(ctx context.Context, token string) ([]string, error) {
	hc := s.HTTP
	if hc == nil {
		hc = s.Lab.Env.HTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://argocd."+s.Lab.Env.Lab.DNSZone+"/api/v1/applications", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, checks.Unreachable("Argo CD", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("application list of Argo CD: %w", err)
	}
	out := make([]string, 0, len(list.Items))
	for _, it := range list.Items {
		out = append(out, it.Metadata.Name)
	}
	return out, nil
}
