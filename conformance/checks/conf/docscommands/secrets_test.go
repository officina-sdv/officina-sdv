// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/docscommands"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

func fullShare() *checks.Share {
	s := checks.NewShare()
	s.Put(checks.ShareSmokeToken("officina-auditor"), []byte("auditor-token"))
	s.Put(checks.ShareSmokeUsername("officina-integrator"), []byte("smoke-officina-integrator-01run"))
	s.Put(checks.ShareHarborCLISecret, []byte("harbor-cli-secret-value"))
	s.Put(checks.ShareArgoCDToken, []byte("argocd-token-value"))
	return s
}

type secretsFakes struct {
	assumedWith string
	keyDir      string
	password    string
}

func (f *secretsFakes) assume(_ context.Context, token string) (labkit.Credentials, error) {
	f.assumedWith = token
	return labkit.Credentials{AccessKeyID: "AKID", SecretAccessKey: "sts-secret-value", SessionToken: "sts-session-value", Expiration: time.Now().Add(time.Hour)}, nil
}

func (f *secretsFakes) keyPair(_ context.Context, dir, password string) error {
	f.keyDir, f.password = dir, password
	if err := os.WriteFile(filepath.Join(dir, "cosign.key"), []byte("ENCRYPTED SIGSTORE PRIVATE KEY"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "cosign.pub"), []byte("PUBLIC KEY"), 0o600)
}

func prepareSecrets(t *testing.T, share *checks.Share, f *secretsFakes) (string, docscommands.Prepared) {
	t.Helper()
	dir := t.TempDir()
	r := newRepo(t)
	p, err := docscommands.Prepare(context.Background(), docscommands.PrepareInput{Root: r.root, Dir: dir, Share: share,
		Zone: "lab1.example.org", AssumeRole: f.assume, KeyPair: f.keyPair})
	if err != nil {
		t.Fatal(err)
	}
	return dir, p
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

// The preparation turns the run share into the run entries' environment:
// the registry CLI secret, auditor-read credentials from the auditor's
// token, the Argo CD token with its server, and a throwaway cosign key pair
// with its password; secrets never reach prepared.json.
func TestPrepareSecretInputs(t *testing.T) {
	f := &secretsFakes{}
	dir, p := prepareSecrets(t, fullShare(), f)
	if f.assumedWith != "auditor-token" {
		t.Errorf("auditor-read assumed with %q", f.assumedWith)
	}
	for key, want := range map[string]string{
		"HARBOR_CLI_SECRET":     "harbor-cli-secret-value",
		"AWS_ACCESS_KEY_ID":     "AKID",
		"AWS_SECRET_ACCESS_KEY": "sts-secret-value",
		"AWS_SESSION_TOKEN":     "sts-session-value",
		"ARGOCD_AUTH_TOKEN":     "argocd-token-value",
		"ARGOCD_SERVER":         "argocd.lab1.example.org",
		"ARGOCD_OPTS":           "--grpc-web",
	} {
		if got := envValue(p.Env, key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if pw := envValue(p.Env, "COSIGN_PASSWORD"); pw == "" || pw != f.password {
		t.Errorf("COSIGN_PASSWORD %q, key pair made with %q", pw, f.password)
	}
	for _, name := range []string{"cosign.key", "cosign.pub"} {
		if !slices.Contains(p.Files, name) {
			t.Errorf("prepared files %v lack %s", p.Files, name)
		}
	}
	if p.Values["run smoke integrator username"] != "smoke-officina-integrator-01run" {
		t.Errorf("integrator username %q", p.Values["run smoke integrator username"])
	}
	data, err := os.ReadFile(filepath.Join(dir, "prepared.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"harbor-cli-secret-value", "sts-secret-value", "sts-session-value", "argocd-token-value", "auditor-token", f.password} {
		if strings.Contains(string(data), secret) {
			t.Errorf("prepared.json holds a secret")
		}
	}
	for _, key := range []string{"HARBOR_CLI_SECRET", "STS credentials", "ARGOCD_AUTH_TOKEN", "cosign key pair", "run smoke integrator username"} {
		if why, ok := p.Missing[key]; ok {
			t.Errorf("%s missing: %s", key, why)
		}
	}
}

// What the run share lacks is named with the check that should have put it.
func TestPrepareNamesMissingSecretInputs(t *testing.T) {
	_, p := prepareSecrets(t, checks.NewShare(), &secretsFakes{})
	for key, want := range map[string]string{
		"HARBOR_CLI_SECRET":             "smoke.sso",
		"STS credentials":               "smoke.sso",
		"ARGOCD_AUTH_TOKEN":             "conf.argocd-sso",
		"run smoke integrator username": "smoke.sso",
	} {
		if !strings.Contains(p.Missing[key], want) {
			t.Errorf("missing[%q] = %q, want it to name %s", key, p.Missing[key], want)
		}
	}
	if envValue(p.Env, "COSIGN_PASSWORD") == "" {
		t.Error("the throwaway key pair needs no earlier check")
	}
	f := &secretsFakes{}
	dir := t.TempDir()
	r := newRepo(t)
	p, err := docscommands.Prepare(context.Background(), docscommands.PrepareInput{Root: r.root, Dir: dir, Share: fullShare(),
		Zone: "lab1.example.org", KeyPair: f.keyPair,
		AssumeRole: func(context.Context, string) (labkit.Credentials, error) {
			return labkit.Credentials{}, errors.New("AccessDenied")
		}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Missing["STS credentials"], "AccessDenied") {
		t.Errorf("missing STS credentials reason %q", p.Missing["STS credentials"])
	}
}

// envShell records the environment of every script.
type envShell struct{ envs [][]string }

func (e *envShell) Run(_ context.Context, _ string, _ string, env []string) (docscommands.Output, error) {
	e.envs = append(e.envs, env)
	return docscommands.Output{}, nil
}

// Run entries run with the prepared environment.
func TestRunEntriesGetThePreparedEnvironment(t *testing.T) {
	r := newRepo(t)
	login := `printf '%s' "$HARBOR_CLI_SECRET" | podman login --username "<harbor username>" --password-stdin harbor.<zone>`
	r.page("docs/user/using-the-lab.md", login)
	r.registry(entry(login, "docs/user/using-the-lab.md", "conf.docs-commands", "none", false,
		`subst:{"<harbor username>": "run smoke integrator username", "<zone>": "lab configuration lab.dnsZone"}`))
	sh := &envShell{}
	in := r.in(sh)
	in.Env = []string{"HARBOR_CLI_SECRET=harbor-cli-secret-value"}
	in.Options = map[string]string{"docs.<harbor username>": "smoke-officina-integrator-01run"}
	if rep := evaluate(t, in); rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(sh.envs) != 1 || envValue(sh.envs[0], "HARBOR_CLI_SECRET") != "harbor-cli-secret-value" {
		t.Errorf("environments %v", sh.envs)
	}
}
