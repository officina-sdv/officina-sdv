// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Use the shipped classifications, but synthetic OCI content and local fakes.
// No locked upstream image is fetched or changed by these tests.
func TestPromoteAllIncludesRuntimeHelpers(t *testing.T) {
	inventory, err := lock.Load("../../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range []string{"debian-13-slim", stages.PrePullRunnerComponent} {
		t.Run(component, func(t *testing.T) {
			f := newFixture(t, noExceptions)
			helper, ok := inventory.Component(component)
			if !ok {
				t.Fatal("runtime helper missing from inventory")
			}
			helper.Source, helper.Digest = f.comp.Source, f.comp.Digest
			f.opts.Lock = &lock.Lock{Components: []lock.Component{helper}}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			res, err := mirror.PromoteAll(ctx, f.opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(res) != 1 || res[0].Component != component || !res[0].Copied || !res[0].Signed {
				t.Fatalf("runtime helper must be copied and signed: %+v", res)
			}
			want, err := stages.MirrorImageRef(f.opts.Lock, component, f.opts.MirrorHost)
			if err != nil {
				t.Fatal(err)
			}
			if component == "debian-13-slim" {
				vars, err := stages.Stage2Variables(f.opts.Lock, f.opts.MirrorHost)
				if err != nil {
					t.Fatal(err)
				}
				want = vars[stages.LocalPathHelperVariable]
			}
			if res[0].MirrorRef != want || len(f.scan.scans) != 1 || len(f.signer.calls) != 1 || f.signer.calls[0] != want || f.signer.reportsSeen[0] == 0 {
				t.Fatalf("helper reference must have completed scan before signing: result=%+v scans=%v signatures=%v reports=%v", res, f.scan.scans, f.signer.calls, f.signer.reportsSeen)
			}
		})
	}
}

func TestPromoteAllStillExcludesBuildOnlyImages(t *testing.T) {
	inventory, err := lock.Load("../../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var images []lock.Component
	for _, c := range inventory.Images() {
		if c.Stage == lock.StageDeployer && c.Name != "debian-13-slim" {
			images = append(images, c)
		}
	}
	if len(images) == 0 {
		t.Fatal("no build-only images exercised")
	}
	// Nil external clients ensure that even an attempted promotion is a failure.
	res, err := mirror.PromoteAll(context.Background(), mirror.Options{Lock: &lock.Lock{Components: images}})
	if err != nil || len(res) != 0 {
		t.Fatalf("build-only images selected: %+v, %v", res, err)
	}
}

type failingHelperSigner struct{ *fakeSigner }

func (s failingHelperSigner) Sign(context.Context, string, mirror.SignOptions) error {
	return errors.New("helper signing refused")
}

func TestPromoteAllRuntimeHelperFailureStopsLaterImages(t *testing.T) {
	for _, failure := range []string{"copy", "scan", "sign"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t, noExceptions)
			helper := f.comp
			helper.Name, helper.Stage = "debian-13-slim", lock.StageDeployer
			later := f.comp
			later.Name, later.Source = "later-image", "invalid source"
			switch failure {
			case "copy":
				helper.Source += "-missing"
			case "scan":
				f.scan.findings[f.digest] = []mirror.Vulnerability{{ID: "CVE-2026-20001", Severity: "Critical", Package: "libexample"}}
			case "sign":
				f.opts.Signer = failingHelperSigner{f.signer}
			}
			f.opts.Lock = &lock.Lock{Components: []lock.Component{helper, later}}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			res, err := mirror.PromoteAll(ctx, f.opts)
			var artefact *mirror.Error
			if !errors.As(err, &artefact) || artefact.Component != helper.Name || exitCode(t, err) != 8 {
				t.Fatalf("expected helper promotion refusal, got %v", err)
			}
			if len(res) != 1 || res[0].Component != helper.Name || res[0].Signed || len(f.signer.calls) != 0 {
				t.Fatalf("must stop at unsigned helper before later image: %+v", res)
			}
		})
	}
}
