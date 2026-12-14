// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// Images of the stage conformance reach only test labs: PromoteAll skips
// them unless the options ask for them, like the deployer's own image.
func TestPromoteAllMirrorsConformanceImagesOnlyWhenAsked(t *testing.T) {
	f := newFixture(t, noExceptions)
	test := f.comp
	test.Name, test.Stage = "conformance-test-image", lock.StageConformance
	f.opts.Lock = &lock.Lock{Components: []lock.Component{test}}

	res, err := mirror.PromoteAll(context.Background(), f.opts)
	if err != nil || len(res) != 0 {
		t.Fatalf("without conformance: %v, %+v", err, res)
	}
	f.opts.Conformance = true
	res, err = mirror.PromoteAll(context.Background(), f.opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Component != "conformance-test-image" || !res[0].Signed {
		t.Errorf("with conformance: %+v", res)
	}
}
