// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// recoveryShareLines counts the recovery shares in the hand-over files.
func recoveryShareLines(t *testing.T, state string) int {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(state, "handover", "*"))
	n := 0
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // test hand-over file
		if err != nil {
			t.Fatal(err)
		}
		n += strings.Count(string(data), string(openbao.RecoverySet)+":")
	}
	return n
}

// The fault points of a first install come in order: after-init before the
// recovery shares are in the hand-over file, during-configuration after.
func TestSetupFaultPoints(t *testing.T) {
	e := newSetupEnv(t)
	s := e.setup("run1")
	var points []string
	shares := map[string]int{}
	s.Fault = func(point string) {
		points = append(points, point)
		shares[point] = recoveryShareLines(t, e.state)
	}
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{openbao.FaultAfterInit, openbao.FaultDuringConfiguration}; !slices.Equal(points, want) {
		t.Fatalf("points %v, want %v", points, want)
	}
	if shares[openbao.FaultAfterInit] != 0 || shares[openbao.FaultDuringConfiguration] == 0 {
		t.Errorf("recovery shares on the volume at each point: %v", shares)
	}
}

// A configured secret store reaches no fault point.
func TestSetupFaultPointsOnAConfiguredStore(t *testing.T) {
	e := newSetupEnv(t)
	runSetup(t, e, "run1")
	s := e.setup("run2")
	s.Fault = func(point string) { t.Errorf("fault point %s reached on a configured store", point) }
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
}
