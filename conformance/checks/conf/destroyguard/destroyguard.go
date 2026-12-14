// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package destroyguard is the conformance scenario conf.destroy-guard:
// destroy refuses without an export, with a failing export target and with
// the wrong lab name, and wipes nothing; with a valid export it exports
// every version of the installation records, the conformance run records
// and the audit log, the export checks with sha256sum -c, the servers are
// back to their pre-install file lists, the installation record is gone
// from the state volume and the next plan starts a new install cycle.
package destroyguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.destroy-guard"

// Check is the registration of conf.destroy-guard.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// ExitRefused is destroy's exit status for a refusal.
const ExitRefused = 4

// Prefixes that the export must hold.
var Prefixes = []string{"evidence/records/", "evidence/conformance/", "audit/"}

// Source drives the lab.
type Source interface {
	// Destroy runs destroy with the given arguments.
	Destroy(ctx context.Context, args ...string) (labkit.DeployerResult, error)
	LabName() string
	// ExportDir is a fresh directory on the deployer host mounted for the
	// export, and its path inside the container.
	ExportDir() (host, container string, err error)
	// ServersChanged lists the differences between the servers and their
	// pre-install snapshot.
	ServersChanged(ctx context.Context) ([]string, error)
	// Wiped reports whether the lab's cluster or data is gone from any server.
	Wiped(ctx context.Context) (bool, error)
	InstallStatePresent() (bool, error)
	// FirstPlanAt runs plan and returns the firstPlanAt of the installation
	// record it writes.
	FirstPlanAt(ctx context.Context) (string, error)
	// ExportS3 is the S3-compatible export store of the run, if it has one.
	ExportS3() (S3Export, bool)
	// FetchExport downloads the export from that store and returns the
	// directory holding MANIFEST.sha256.
	FetchExport(ctx context.Context) (string, error)
	// RunDocumented runs the documented destroy and the documented check of
	// the export.
	confkit.Documented
}

// S3Export is an S3-compatible export store: bucket, prefix and the name of
// its credentials file in the lab's secrets directory.
type S3Export struct {
	Bucket, Prefix, CredentialsFile string
}

// The documented destroy, to a directory or to an S3-compatible store, and
// the documented check of an export.
const (
	FormDestroyDir  = "officina-bootloader destroy --confirm-lab <lab name> --export-to <path>"
	FormDestroyS3   = "officina-bootloader destroy --confirm-lab <lab name> --export-to s3://<bucket>/<prefix> --export-credentials /run/secrets/officina/<credentials file>"
	FormCheckExport = "sha256sum -c MANIFEST.sha256"
)

// DocsCommands are the documented command forms the scenario runs; one run
// confirms the destroy form of its export target.
var DocsCommands = []string{FormDestroyDir, FormDestroyS3, FormCheckExport}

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
	return Evaluate(ctx, src)
}

// CheckManifest checks every line of MANIFEST.sha256 below root, as
// sha256sum -c does, and returns the export's files by prefix.
func CheckManifest(root string) (map[string]int, []string, error) {
	data, err := os.ReadFile(filepath.Join(root, "MANIFEST.sha256")) //nolint:gosec // the export under test
	if err != nil {
		return nil, nil, err
	}
	counts := map[string]int{}
	var bad []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		sum, rel, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			bad = append(bad, "malformed line "+sc.Text())
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // listed in the manifest
		got := sha256.Sum256(b)
		if err != nil || hex.EncodeToString(got[:]) != sum {
			bad = append(bad, rel)
		}
		for _, p := range Prefixes {
			if strings.HasPrefix(rel, p) && strings.HasSuffix(rel, "/object") {
				counts[p]++
			}
		}
	}
	return counts, bad, nil
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	host, container, err := src.ExportDir()
	if err != nil {
		return checks.Report{}, err
	}
	refusals := map[string][]string{
		"without an export":       {"--confirm-lab", src.LabName()},
		"with a failing target":   {"--confirm-lab", src.LabName(), "--export-to", "/nonexistent/officina-export"},
		"with the wrong lab name": {"--confirm-lab", src.LabName() + "-other", "--export-to", container},
	}
	for what, args := range refusals {
		res, err := src.Destroy(ctx, args...)
		if err != nil {
			return checks.Report{}, err
		}
		wiped, err := src.Wiped(ctx)
		if err != nil {
			return checks.Report{}, err
		}
		if res.ExitCode == 0 || wiped {
			p.Addf("destroy %s exited %d (wiped: %v); want a refusal that wipes nothing", what, res.ExitCode, wiped)
		}
	}
	docs := &confkit.Docs{}
	report := func() checks.Report {
		docs.Into(d)
		return p.Report(d)
	}
	form, values := FormDestroyDir, map[string]string{"<lab name>": src.LabName(), "<path>": container}
	s3, toS3 := src.ExportS3()
	if toS3 {
		form, values = FormDestroyS3, map[string]string{"<lab name>": src.LabName(), "<bucket>": s3.Bucket, "<prefix>": s3.Prefix,
			"<credentials file>": s3.CredentialsFile}
	}
	res, ok, err := docs.Run(ctx, src, form, confkit.DocsInput{Values: values, User: confkit.UserAdmin})
	if err != nil {
		return checks.Report{}, err
	}
	d["destroyExit"] = res.ExitCode
	if !ok {
		p.Addf("destroy with a valid export exited %d", res.ExitCode)
		return report(), nil
	}
	var root string
	if toS3 {
		if root, err = src.FetchExport(ctx); err != nil {
			return checks.Report{}, err
		}
	} else {
		roots, _ := filepath.Glob(filepath.Join(host, "officina-export-"+src.LabName()+"-*"))
		if len(roots) != 1 {
			p.Addf("%d export directories, want one", len(roots))
			return report(), nil
		}
		root = roots[0]
	}
	counts, bad, err := CheckManifest(root)
	if err != nil {
		return checks.Report{}, err
	}
	d["exported"] = counts
	if len(bad) > 0 {
		p.Addf("sha256sum -c fails for %s", strings.Join(bad, ", "))
	}
	if res, ok, err := docs.Run(ctx, src, FormCheckExport, confkit.DocsInput{Dir: root}); err != nil {
		return checks.Report{}, err
	} else if !ok {
		p.Addf("the documented %s in the export exited %d", FormCheckExport, res.ExitCode)
	}
	for _, pre := range Prefixes {
		if counts[pre] == 0 {
			p.Addf("the export holds no object under %s", pre)
		}
	}
	changed, err := src.ServersChanged(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if len(changed) > 0 {
		p.Addf("servers differ from their pre-install snapshot: %s", strings.Join(changed, "; "))
	}
	present, err := src.InstallStatePresent()
	if err != nil {
		return checks.Report{}, err
	}
	if present {
		p.Addf("install-state.json is still on the state volume")
	}
	first, err := src.FirstPlanAt(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if first == "" {
		p.Addf("the next plan set no firstPlanAt")
	}
	return report(), nil
}
