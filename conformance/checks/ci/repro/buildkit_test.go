// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package repro_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/repro"
)

// TestLockedBuildKit: the builders of ci.repro run the BuildKit image of the
// component lock, by digest.
func TestLockedBuildKit(t *testing.T) {
	img, err := repro.LockedBuildKit(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^docker\.io/moby/buildkit@sha256:[0-9a-f]{64}$`).MatchString(img) {
		t.Fatalf("BuildKit image %q is not the locked buildkit entry by digest", img)
	}

	// A lock without a buildkit entry is an error, never a fallback to the
	// builder's default image.
	root := t.TempDir()
	lock := filepath.Join(root, "charts", "officina-sdv", "components.lock.yaml")
	if err := os.MkdirAll(filepath.Dir(lock), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte("apiVersion: platform.officina-sdv.github.io/v1alpha1\nkind: ComponentLock\ncomponents: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := repro.LockedBuildKit(root); err == nil {
		t.Fatal("a lock without buildkit was accepted")
	}
}

func TestBuilderCreateArgs(t *testing.T) {
	const img = "docker.io/moby/buildkit@sha256:99368f3e46177c6405b9740e4461d91cee004128daeecca78d4ceac50ec1da5c"
	args := repro.BuilderCreateArgs("officina-repro-x", "host", img)
	for _, want := range [][]string{
		{"--driver", "docker-container"},
		{"--driver-opt", "image=" + img},
		{"--driver-opt", "network=host"},
	} {
		if i := slices.Index(args, want[0]); i < 0 || !slices.Contains(args[i:], want[1]) {
			t.Errorf("create arguments %v lack %v", args, want)
		}
	}
	for _, a := range repro.BuilderCreateArgs("officina-repro-x", "", img) {
		if a == "network=" || regexp.MustCompile(`^network=`).MatchString(a) {
			t.Errorf("network option set without a network: %v", a)
		}
	}
}
