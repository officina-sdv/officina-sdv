// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const identityCRDs = "../../charts/platform/identity/crds"

type lockEntry struct {
	Name    string `yaml:"name"`
	Kind    string `yaml:"kind"`
	Version string `yaml:"version"`
	Source  string `yaml:"source"`
	Digest  string `yaml:"digest"`
}

func lockEntries(t *testing.T) map[string]lockEntry {
	t.Helper()
	data, err := os.ReadFile("../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []lockEntry `yaml:"components"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]lockEntry{}
	for _, c := range doc.Components {
		out[c.Name] = c
	}
	return out
}

var entryLine = regexp.MustCompile(`(?m)^# Upstream file, unchanged below this header \(lock entry ([a-z0-9-]+)\):$`)

// Every committed CRD of the identity provider is its upstream file
// unchanged below a header that names its lock entry, and every locked CRD
// of the operator is committed: the operator watches the resources of all
// of them.
func TestIdentityCRDsMatchTheLock(t *testing.T) {
	lock := lockEntries(t)
	files, err := filepath.Glob(filepath.Join(identityCRDs, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	committed := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := entryLine.FindSubmatch(data)
		if m == nil {
			t.Errorf("%s names no lock entry", f)
			continue
		}
		name := string(m[1])
		committed[name] = true
		e, ok := lock[name]
		if !ok {
			t.Errorf("%s: lock entry %s missing", f, name)
			continue
		}
		lines := bytes.SplitAfter(data, []byte("\n"))
		if len(lines) < 8 || !strings.Contains(string(lines[6]), e.Digest) || !strings.Contains(string(lines[5]), e.Source) {
			t.Errorf("%s: the header does not name the source and digest of %s", f, name)
			continue
		}
		sum := sha256.Sum256(bytes.Join(lines[7:], nil))
		if "sha256:"+hex.EncodeToString(sum[:]) != e.Digest {
			t.Errorf("%s: the body below the header is not the locked upstream file", f)
		}
	}
	for _, want := range []string{"keycloak-crd", "keycloak-realm-import-crd", "keycloak-oidc-client-crd", "keycloak-saml-client-crd"} {
		e, ok := lock[want]
		if !ok {
			t.Errorf("lock entry %s missing", want)
			continue
		}
		if e.Kind != "binary" || e.Version != lock["keycloak-operator-manifest"].Version || !strings.HasPrefix(e.Source, "https://raw.githubusercontent.com/keycloak/keycloak-k8s-resources/") {
			t.Errorf("lock entry %s: %+v", want, e)
		}
		if !committed[want] {
			t.Errorf("the CRD of lock entry %s is not committed in %s", want, identityCRDs)
		}
	}
	if d := lock["keycloak-operator-manifest"].Digest; d != "sha256:18d4f940294bd9b2f73fe7a52c84d6b21e8fc6e5be771dce5453304c6923b28c" {
		t.Errorf("keycloak-operator-manifest is pinned to %s, not the reviewed manifest", d)
	}
}
