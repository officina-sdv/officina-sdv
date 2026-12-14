// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/docscommands"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/evidenceworm"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/signatures"
)

const (
	deployerHex = "1111111111111111111111111111111111111111111111111111111111111111"
	mirrorHex   = "2222222222222222222222222222222222222222222222222222222222222222"
	releasePub  = "-----BEGIN PUBLIC KEY-----\nthrowaway\n-----END PUBLIC KEY-----\n"
)

func earlierChecks() []checks.Result {
	return []checks.Result{
		{Name: "smoke.signatures", Verdict: checks.Pass, Details: map[string]any{
			"verification": signatures.Verification{Image: "harbor.lab1.example.org/officina-mirror/kyverno/kyverno@sha256:" + mirrorHex, Verified: true}}},
		{Name: "smoke.evidence-worm", Verdict: checks.Pass, Details: map[string]any{
			"record": evidenceworm.RecordDetail{Key: "records/lab1/2026/11/01RUN.json", VersionID: "v7"}}},
	}
}

type readRecord struct{ key, version string }

func (r *readRecord) read(_ context.Context, key, version string) ([]byte, error) {
	r.key, r.version = key, version
	return []byte(`{"header":{"signingPublicKey":"pem"}}`), nil
}

func prepare(t *testing.T, root string, earlier []checks.Result, rr *readRecord) (string, docscommands.Prepared) {
	t.Helper()
	dir := t.TempDir()
	p, err := docscommands.Prepare(context.Background(), docscommands.PrepareInput{
		Root: root, Earlier: earlier, DeployerImage: "ghcr.io/officina-sdv/officina-bootloader@sha256:" + deployerHex,
		ReadRecord: rr.read, Dir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir, p
}

// The preparation writes the files and values of the run entries from the
// earlier checks of the run and from the checkout.
func TestPrepareFromEarlierChecks(t *testing.T) {
	r := newRepo(t)
	r.write("officina-release.pub", releasePub)
	rr := &readRecord{}
	dir, p := prepare(t, r.root, earlierChecks(), rr)
	if rr.key != "records/lab1/2026/11/01RUN.json" || rr.version != "v7" {
		t.Errorf("record read %q version %q, want the record smoke.evidence-worm attacked", rr.key, rr.version)
	}
	for name, want := range map[string]string{"record.json": `{"header":{"signingPublicKey":"pem"}}`, "officina-release.pub": releasePub} {
		got, err := os.ReadFile(filepath.Join(dir, "files", name))
		if err != nil || string(got) != want {
			t.Errorf("prepared %s = %q, %v", name, got, err)
		}
	}
	for desc, want := range map[string]string{
		"run deployer image digest":     deployerHex,
		"run mirrored image repository": "kyverno/kyverno",
		"run mirrored image digest":     mirrorHex,
	} {
		if p.Values[desc] != want {
			t.Errorf("value %q = %q, want %q", desc, p.Values[desc], want)
		}
	}
	for _, key := range []string{docscommands.FileRecord, docscommands.FileReleaseKey, docscommands.DescDeployerDigest,
		docscommands.DescMirrorRepository, docscommands.DescMirrorDigest} {
		if why, ok := p.Missing[key]; ok {
			t.Errorf("%s missing: %s", key, why)
		}
	}
	loaded, err := docscommands.LoadPrepared(dir)
	if err != nil || loaded.Values["run mirrored image digest"] != mirrorHex {
		t.Errorf("loaded %+v, %v", loaded, err)
	}
}

// What an earlier check did not provide is named as missing.
func TestPrepareNamesWhatIsMissing(t *testing.T) {
	r := newRepo(t)
	_, p := prepare(t, r.root, nil, &readRecord{})
	for key, want := range map[string]string{
		"officina-release.pub":          "repository root",
		"record.json":                   "smoke.evidence-worm",
		"run mirrored image repository": "smoke.signatures",
		"run mirrored image digest":     "smoke.signatures",
	} {
		if !strings.Contains(p.Missing[key], want) {
			t.Errorf("missing[%q] = %q, want it to name %s", key, p.Missing[key], want)
		}
	}
	if p.Values["run deployer image digest"] != deployerHex {
		t.Errorf("deployer digest %q", p.Values["run deployer image digest"])
	}
}

// A record that cannot be read is missing too, with the reason.
func TestPrepareUnreadableRecord(t *testing.T) {
	r := newRepo(t)
	dir := t.TempDir()
	p, err := docscommands.Prepare(context.Background(), docscommands.PrepareInput{Root: r.root, Earlier: earlierChecks(), Dir: dir,
		ReadRecord: func(context.Context, string, string) ([]byte, error) { return nil, errors.New("access denied") }})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Missing["record.json"], "access denied") {
		t.Errorf("missing record reason %q", p.Missing["record.json"])
	}
}

// dirShell records, for every script, whether the prepared files were in
// its working directory.
type dirShell struct {
	fakeShell
	hadRecord []bool
}

func (d *dirShell) Run(ctx context.Context, dir, script string, env []string) (docscommands.Output, error) {
	_, err := os.Stat(filepath.Join(dir, "record.json"))
	d.hadRecord = append(d.hadRecord, err == nil)
	return d.fakeShell.Run(ctx, dir, script, env)
}

// conf.docs-commands copies the prepared files into each page's working
// directory and takes a placeholder's value by its substitution description.
func TestPreparedFilesAndValues(t *testing.T) {
	jq := "jq -r .header.signingPublicKey record.json > platform.pub"
	verify := "cosign verify --key platform.pub --insecure-ignore-tlog=true harbor.<zone>/officina-mirror/<repository>@sha256:<digest>"
	deployer := "export OFFICINA_DEPLOYER_IMAGE=ghcr.io/officina-sdv/officina-bootloader@sha256:<digest>"
	r := newRepo(t)
	r.write("officina-release.pub", releasePub)
	r.page("docs/deployment_guide.md", deployer, jq, verify)
	r.registry(
		entry(deployer, "docs/deployment_guide.md", "conf.docs-commands", "none", false, `subst:{"<digest>": "run deployer image digest"}`),
		entry(jq, "docs/deployment_guide.md", "conf.docs-commands", "none", false),
		entry(verify, "docs/deployment_guide.md", "conf.docs-commands", "none", false,
			`subst:{"<zone>": "lab configuration lab.dnsZone", "<repository>": "run mirrored image repository", "<digest>": "run mirrored image digest"}`),
	)
	dir, _ := prepare(t, r.root, earlierChecks(), &readRecord{})
	sh := &dirShell{}
	in := r.in(sh)
	in.Options = map[string]string{docscommands.OptionPrepared: dir}
	rep := evaluate(t, in)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(sh.scripts) != 3 || !sh.hadRecord[0] {
		t.Fatalf("scripts %q, record.json present %v", sh.scripts, sh.hadRecord)
	}
	if !strings.Contains(sh.scripts[0], "@sha256:"+deployerHex) {
		t.Errorf("deployer digest not substituted: %q", sh.scripts[0])
	}
	if !strings.Contains(sh.scripts[2], "harbor.lab1.example.org/officina-mirror/kyverno/kyverno@sha256:"+mirrorHex) {
		t.Errorf("mirrored image not substituted: %q", sh.scripts[2])
	}
}

// An entry whose prepared value is missing fails, naming what is missing.
func TestMissingPreparedValue(t *testing.T) {
	verify := "cosign verify --key platform.pub --insecure-ignore-tlog=true harbor.<zone>/officina-mirror/<repository>@sha256:<digest>"
	r := newRepo(t)
	r.page("docs/deployment_guide.md", verify)
	r.registry(entry(verify, "docs/deployment_guide.md", "conf.docs-commands", "none", false,
		`subst:{"<zone>": "lab configuration lab.dnsZone", "<repository>": "run mirrored image repository", "<digest>": "run mirrored image digest"}`))
	dir, _ := prepare(t, r.root, nil, &readRecord{})
	in := r.in(&fakeShell{})
	in.Options = map[string]string{docscommands.OptionPrepared: dir}
	rep := evaluate(t, in)
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	requireObservation(t, rep, "no value for <repository> (run mirrored image repository: smoke.signatures")
}

// The preparation is registered for conf.docs-commands.
func TestPreparationIsRegistered(t *testing.T) {
	if _, ok := checks.Default.Preparation(docscommands.Name); !ok {
		t.Error("conf.docs-commands has no preparation")
	}
}
