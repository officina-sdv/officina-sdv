// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// The smoke Application's probe pods run the locked curl image from the
// mirror, where admission accepts only signed images: the promotion copies,
// scans and signs it like every other workload image. The lock's
// classification of the entry decides that; the image content is synthetic.
func TestPromoteAllPromotesTheSmokeProbeImage(t *testing.T) {
	inventory, err := lock.Load("../../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	probe, ok := inventory.Component("curl")
	if !ok || probe.Kind != lock.KindImage || probe.Digest == "" {
		t.Fatalf("the lock has no curl image pinned by digest: %+v", probe)
	}
	f := newFixture(t, noExceptions)
	c := f.comp
	c.Name, c.Stage = probe.Name, probe.Stage
	for _, conformance := range []bool{false, true} {
		f.opts.Lock = &lock.Lock{Components: []lock.Component{c}}
		f.opts.Conformance = conformance
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		res, err := mirror.PromoteAll(ctx, f.opts)
		cancel()
		if err != nil || len(res) != 1 || res[0].Component != "curl" {
			t.Fatalf("conformance %t: the probe image (lock stage %s) is not promoted: %+v, %v", conformance, probe.Stage, res, err)
		}
		if signed, _ := f.signer.Signed(context.Background(), res[0].MirrorRef); !signed {
			t.Errorf("conformance %t: %s is not signed", conformance, res[0].MirrorRef)
		}
	}
}
