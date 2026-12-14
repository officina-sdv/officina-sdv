// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package configinvalid is the conformance scenario conf.config-invalid:
// for every broken configuration, a missing secret file and a CA key that
// does not match the certificate, plan exits 2, names each bad field and
// reason, prints no file content and changes nothing.
package configinvalid

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.config-invalid"

// Check is the registration of conf.config-invalid.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// CasesDir holds the broken configurations and their expected results.
const CasesDir = "conformance/testdata/config/invalid"

// Case is one broken configuration.
type Case struct {
	Name   string
	Field  string
	Reason string
	Exit   int
	// Contents are the files whose content must never be printed.
	Contents [][]byte
}

// Source prepares and runs each case.
type Source interface {
	Cases() ([]Case, error)
	// Plan runs plan with the configuration of the case.
	Plan(ctx context.Context, c Case) (labkit.DeployerResult, error)
	// StateFiles lists the deployer's state directory.
	StateFiles() ([]string, error)
	// RunDocumented runs the documented chmod of the secret files.
	confkit.Documented
}

// FormChmod is the documented command that makes the secret files readable
// by their owner only.
const FormChmod = "chmod 0600 secrets/lab-ca.key secrets/ssh-key"

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormChmod}

// documentedChmod runs the documented chmod in a working directory with a
// CA key and an SSH key readable by everyone, and checks it leaves both
// readable by their owner only.
func documentedChmod(ctx context.Context, src Source, docs *confkit.Docs, p *labkit.Problems) error {
	dir, err := os.MkdirTemp("", "officina-conf-chmod-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	names := []string{"secrets/lab-ca.key", "secrets/ssh-key"}
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o700); err != nil {
		return err
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("placeholder key\n"), 0o600); err != nil {
			return err
		}
		if err := os.Chmod(filepath.Join(dir, n), 0o644); err != nil { //nolint:gosec // the state the documented chmod corrects
			return err
		}
	}
	res, err := src.RunDocumented(ctx, FormChmod, confkit.DocsInput{Dir: dir})
	if err != nil {
		return err
	}
	ok := res.ExitCode == confkit.ExitOK
	if !ok {
		p.Addf("the documented chmod exited %d", res.ExitCode)
	}
	for _, n := range names {
		fi, err := os.Stat(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		if fi.Mode().Perm() != 0o600 {
			ok = false
			p.Addf("the documented chmod left %s with mode %04o", n, fi.Mode().Perm())
		}
	}
	if ok {
		docs.Ran(FormChmod)
	}
	return nil
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab, RepoRoot: env.RepoRoot}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

// Result is the result of one case.
type Result struct {
	Case        string `json:"case"`
	ExitCode    int    `json:"exitCode"`
	FieldNamed  bool   `json:"fieldNamed"`
	ReasonNamed bool   `json:"reasonNamed"`
	Leak        bool   `json:"contentPrinted"`
	Changed     bool   `json:"changed"`
}

// Leaks reports whether output contains a line of any content (trimmed
// lines of at least 16 characters) or PEM material.
func Leaks(output []byte, contents [][]byte) bool {
	if bytes.Contains(output, []byte("-----BEGIN")) {
		return true
	}
	for _, c := range contents {
		for _, line := range strings.Split(string(c), "\n") {
			line = strings.TrimSpace(line)
			if len(line) >= 16 && !strings.HasPrefix(line, "#") && bytes.Contains(output, []byte(line)) {
				return true
			}
		}
	}
	return false
}

// Evaluate runs every case and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	cases, err := src.Cases()
	if err != nil {
		return checks.Report{}, err
	}
	results := []Result{}
	for _, c := range cases {
		before, err := src.StateFiles()
		if err != nil {
			return checks.Report{}, err
		}
		res, err := src.Plan(ctx, c)
		if err != nil {
			return checks.Report{}, err
		}
		after, err := src.StateFiles()
		if err != nil {
			return checks.Report{}, err
		}
		out := append(append([]byte{}, res.Stdout...), res.Stderr...)
		r := Result{
			Case: c.Name, ExitCode: res.ExitCode,
			FieldNamed:  bytes.Contains(out, []byte(c.Field)),
			ReasonNamed: bytes.Contains(out, []byte(c.Reason)),
			Leak:        Leaks(out, c.Contents),
			Changed:     !reflect.DeepEqual(before, after),
		}
		if r.ExitCode != c.Exit {
			p.Addf("%s: plan exited %d, want %d", c.Name, r.ExitCode, c.Exit)
		}
		if !r.FieldNamed || !r.ReasonNamed {
			p.Addf("%s: the output does not name %s with %q", c.Name, c.Field, c.Reason)
		}
		if r.Leak {
			p.Addf("%s: the output contains file content", c.Name)
		}
		if r.Changed {
			p.Addf("%s: plan changed the deployer's state directory", c.Name)
		}
		results = append(results, r)
	}
	if len(cases) == 0 {
		p.Addf("no case to run")
	}
	docs := &confkit.Docs{}
	if err := documentedChmod(ctx, src, docs, &p); err != nil {
		return checks.Report{}, err
	}
	d := map[string]any{"cases": results}
	docs.Into(d)
	return p.Report(d), nil
}

// RunDocumented implements Source.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

// LabSource builds each case's configuration directory from the lab's own:
// the broken lab.yaml, or a missing or mismatched CA key.
type LabSource struct {
	Lab      *confkit.Lab
	RepoRoot string
}

// Missing-secret and key-mismatch cases.
const (
	MissingSecret = "missing-secret-file"
	KeyMismatch   = "ca-key-mismatch"
)

// Cases reads the broken configurations and adds the two secret-file cases.
func (s *LabSource) Cases() ([]Case, error) {
	data, err := os.ReadFile(filepath.Join(s.RepoRoot, CasesDir, "expected.yaml")) //nolint:gosec // inside the checkout
	if err != nil {
		return nil, err
	}
	var exp struct {
		Cases map[string]struct {
			Field  string `json:"field"`
			Reason string `json:"reason"`
			Exit   int    `json:"exit"`
		} `json:"cases"`
	}
	if err := yaml.Unmarshal(data, &exp); err != nil {
		return nil, fmt.Errorf("expected.yaml: %w", err)
	}
	secrets := s.secretContents()
	var out []Case
	for name, e := range exp.Cases {
		body, err := os.ReadFile(filepath.Join(s.RepoRoot, CasesDir, name+".yaml")) //nolint:gosec // inside the checkout
		if err != nil {
			return nil, err
		}
		out = append(out, Case{Name: name, Field: e.Field, Reason: e.Reason, Exit: e.Exit, Contents: append([][]byte{body}, secrets...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	out = append(out,
		Case{Name: MissingSecret, Field: "certificateAuthority.privateKey", Reason: "does not exist", Exit: confkit.ExitConfig, Contents: secrets},
		Case{Name: KeyMismatch, Field: "certificateAuthority.privateKey", Reason: "does not match", Exit: confkit.ExitConfig, Contents: secrets},
	)
	return out, nil
}

func (s *LabSource) secretContents() [][]byte {
	var out [][]byte
	dir := filepath.Join(s.Lab.ConfigDir(), "secrets")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil { //nolint:gosec // the lab's secrets directory
			out = append(out, b)
		}
	}
	return out
}

// copyDir copies the lab's configuration directory into a new temporary one.
func copyDir(src string) (string, error) {
	dst, err := os.MkdirTemp("", "officina-conf-config-")
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		b, err := os.ReadFile(p) //nolint:gosec // the lab's configuration directory
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
	return dst, err
}

func otherKey() ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// Plan prepares the case's configuration directory and runs plan with it.
func (s *LabSource) Plan(ctx context.Context, c Case) (labkit.DeployerResult, error) {
	dir, err := copyDir(s.Lab.ConfigDir())
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	key := filepath.Join(dir, "secrets", "ca.key")
	switch c.Name {
	case MissingSecret:
		if err := os.Remove(key); err != nil {
			return labkit.DeployerResult{}, err
		}
	case KeyMismatch:
		b, err := otherKey()
		if err != nil {
			return labkit.DeployerResult{}, err
		}
		if err := os.WriteFile(key, b, 0o600); err != nil {
			return labkit.DeployerResult{}, err
		}
	default:
		b, err := os.ReadFile(filepath.Join(s.RepoRoot, CasesDir, c.Name+".yaml")) //nolint:gosec // inside the checkout
		if err != nil {
			return labkit.DeployerResult{}, err
		}
		if err := os.WriteFile(filepath.Join(dir, "lab.yaml"), b, 0o600); err != nil {
			return labkit.DeployerResult{}, err
		}
	}
	return s.Lab.WithConfigDir(dir).Run(ctx, nil, "plan")
}

// StateFiles lists the deployer's state directory.
func (s *LabSource) StateFiles() ([]string, error) { return confkit.StateFiles(s.Lab.StateDir()) }
