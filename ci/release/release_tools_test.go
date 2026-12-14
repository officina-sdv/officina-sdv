// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// releaseToDeployer runs release-images, pin-images and release-deployer and
// returns the pinning commit.
func releaseToDeployer(t *testing.T, e *env) string {
	t.Helper()
	for _, s := range []string{"release-images.sh", "pin-images.sh"} {
		if code, out := e.run(s); code != 0 {
			t.Fatalf("%s: exit %d\n%s", s, code, out)
		}
	}
	pinning := e.git("rev-parse", "HEAD")
	if code, out := e.run("release-deployer.sh"); code != 0 {
		t.Fatalf("release-deployer: exit %d\n%s", code, out)
	}
	return pinning
}

// TestDeployerBinaryHashFromTheContainerfile: the binary hash comes from the
// Containerfile's binary-hash stage (the build with the all-zero placeholder)
// at the pinning commit, never from a build on the maintainer's host.
func TestDeployerBinaryHashFromTheContainerfile(t *testing.T) {
	e := newEnv(t)
	pinning := releaseToDeployer(t, e)
	log, err := os.ReadFile(filepath.Join(e.state, "buildx.log"))
	if err != nil {
		t.Fatal(err)
	}
	var hashBuild, imageBuild bool
	for _, line := range strings.Split(string(log), "\n") {
		if !strings.Contains(line, "bootloader/Containerfile") {
			continue
		}
		switch {
		case strings.Contains(line, "--target binary-hash"):
			hashBuild = strings.Contains(line, "--build-arg VCS_REVISION="+pinning) && strings.Contains(line, "type=local")
		case strings.Contains(line, "push=true"):
			imageBuild = strings.Contains(line, "--build-arg BINARY_SHA256="+binarySHA)
		}
	}
	if !hashBuild || !imageBuild {
		t.Fatalf("binary-hash stage %v, image build with its hash %v\n%s", hashBuild, imageBuild, log)
	}
}

// TestReleaseSignsWithTheOfflineSigningConfig: cosign 3 signs and attests
// with the key and the offline signing configuration of the production
// signer (no certificate authority, transparency log or timestamp authority).
func TestReleaseSignsWithTheOfflineSigningConfig(t *testing.T) {
	e := newEnv(t)
	releaseToDeployer(t, e)
	calls := 0
	for _, line := range strings.Split(e.cosignLog(), "\n") {
		if !strings.HasPrefix(line, "sign ") && !strings.HasPrefix(line, "attest ") {
			continue
		}
		calls++
		if !strings.Contains(line, "--signing-config ") || strings.Contains(line, "tlog-upload") {
			t.Errorf("signer call without the offline signing configuration: %s", line)
		}
	}
	if calls == 0 {
		t.Fatal("no signer call")
	}
	data, err := os.ReadFile(filepath.Join(e.state, "signing-config.json"))
	if err != nil {
		t.Fatalf("signing configuration not passed: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("signing configuration: %v", err)
	}
	if cfg["mediaType"] != "application/vnd.dev.sigstore.signingconfig.v0.2+json" {
		t.Errorf("media type %v", cfg["mediaType"])
	}
	for _, k := range []string{"caUrls", "oidcUrls", "rekorTlogUrls", "tsaUrls"} {
		if v, ok := cfg[k].([]any); !ok || len(v) != 0 {
			t.Errorf("%s = %v, want an empty list", k, cfg[k])
		}
	}
}

// TestReleaseSBOMFromTheLockedTrivy: SBOMs come from the locked Trivy, and a
// Trivy of another version is refused before anything is built.
func TestReleaseSBOMFromTheLockedTrivy(t *testing.T) {
	e := newEnv(t)
	if code, out := e.run("release-images.sh"); code != 0 {
		t.Fatalf("release-images: exit %d\n%s", code, out)
	}
	tlog, err := os.ReadFile(filepath.Join(e.state, "trivy.log"))
	if err != nil || strings.Count(string(tlog), "image ") != 2 || !strings.Contains(string(tlog), "--format spdx-json") {
		t.Fatalf("SBOMs not generated with trivy: %v\n%s", err, tlog)
	}

	other := newEnv(t)
	code, out := other.run("release-images.sh", "TRIVY_STUB_VERSION=0.74.0")
	if code == 0 || !strings.Contains(out, "trivy") || !strings.Contains(out, "0.75.0") {
		t.Fatalf("release-images accepted a trivy of another version (exit %d)\n%s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(other.state, "buildx.log")); len(b) != 0 {
		t.Errorf("images built with an unlocked trivy:\n%s", b)
	}
}

// TestPinDeployerRecordsBaseImageAndSnapshots: the deployer's lock entry names
// the locked base image debian-13-slim and both pinned snapshots, taken from
// the Containerfile the image was built with.
func TestPinDeployerRecordsBaseImageAndSnapshots(t *testing.T) {
	e := newEnv(t)
	releaseToDeployer(t, e)
	if code, out := e.run("pin-deployer.sh"); code != 0 {
		t.Fatalf("pin-deployer: exit %d\n%s", code, out)
	}
	ent := e.entry("officina-bootloader")
	if ent == nil || ent["baseImage"] != "debian-13-slim" {
		t.Fatalf("deployer lock entry: %v", ent)
	}
	ds, _ := ent["distributionSnapshot"].(map[string]any)
	pl, _ := ds["packageList"].(map[string]any)
	if ds["url"] != mainSnapshot || ds["securityUrl"] != securitySnapshot || pl["path"] != "bootloader/distribution-packages.txt" {
		t.Errorf("distributionSnapshot: %v", ds)
	}
}
