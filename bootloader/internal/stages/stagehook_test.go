// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// The registry announces each stage before it runs it, so that fault
// points can stop a run inside any stage.
func TestRegistryAnnouncesEachStage(t *testing.T) {
	reg, err := stages.NewRegistry(nopStage{1}, nopStage{2})
	if err != nil {
		t.Fatal(err)
	}
	var started []int
	reg.OnStage = func(n int) { started = append(started, n) }
	_, _ = reg.Run(context.Background(), planWith())
	if !slices.Equal(started, []int{1, 2}) {
		t.Errorf("announced %v, want [1 2]", started)
	}
}
