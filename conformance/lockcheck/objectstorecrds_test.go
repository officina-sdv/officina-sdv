// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	objectStoreCRDs = "../../charts/platform/object-store/crds"
	rookArchive     = "../../charts/platform/object-store/charts/rook-ceph-v1.21.1.tgz"
	// The CSI operator's chart inside the locked Rook chart.
	csiTemplates = "rook-ceph/charts/ceph-csi-operator/templates/"
	// The only templated lines of its CRDs; a crds/ file is not templated.
	csiTemplatedLabels = "  labels:\n  {{- include \"ceph-csi-operator.labels\" . | nindent 4 }}\n"
)

// csiKinds are the kinds of the CSI operator that the Rook operator uses on
// a cluster without CSI drivers: it watches ClientProfile from two of its
// controllers whatever its settings, and deletes its CephConnection and
// ClientProfile when it creates no CSI operator resources.
var csiKinds = map[string]string{
	"clientprofiles.csi.ceph.io.yaml":  "clientprofile-crd.yaml",
	"cephconnections.csi.ceph.io.yaml": "cephconnection-crd.yaml",
}

// archiveMembers reads the named members of a gzipped tar archive.
func archiveMembers(t *testing.T, data []byte, names ...string) map[string][]byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(names, h.Name) {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = b
	}
}

// The object store installs the CSI operator's kinds that the Rook operator
// uses, and only those: each committed CRD is the file of the locked Rook
// chart without its templated labels, and serves the one version the
// operator's client uses. Without them the operator never finishes starting.
func TestObjectStoreCSIKindsComeFromTheLockedChart(t *testing.T) {
	archive, err := os.ReadFile(rookArchive)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive)
	if e := lockEntries(t)["rook-ceph"]; e.Digest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("%s is not the chart of lock entry rook-ceph (%s)", rookArchive, e.Digest)
	}
	var members []string
	for _, m := range csiKinds {
		members = append(members, csiTemplates+m)
	}
	upstream := archiveMembers(t, archive, members...)

	files, err := filepath.Glob(filepath.Join(objectStoreCRDs, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var committed []string
	for _, f := range files {
		committed = append(committed, filepath.Base(f))
	}
	var want []string
	for name := range csiKinds {
		want = append(want, name)
	}
	slices.Sort(want)
	if !slices.Equal(committed, want) {
		t.Fatalf("%s holds %v, want exactly %v", objectStoreCRDs, committed, want)
	}

	for name, member := range csiKinds {
		data, err := os.ReadFile(filepath.Join(objectStoreCRDs, name))
		if err != nil {
			t.Fatal(err)
		}
		up := string(upstream[csiTemplates+member])
		if strings.Count(up, csiTemplatedLabels) != 1 {
			t.Fatalf("%s of the locked chart: the templated labels are not where they were reviewed", member)
		}
		up = strings.Replace(up, csiTemplatedLabels, "", 1)
		if strings.Contains(up, "{{") {
			t.Fatalf("%s of the locked chart has more templated lines", member)
		}
		body := string(data)
		for strings.HasPrefix(body, "#") {
			_, body, _ = strings.Cut(body, "\n")
		}
		if !strings.Contains(string(data), "(lock entry rook-ceph)") || !strings.Contains(string(data), "charts/ceph-csi-operator/templates/"+member) {
			t.Errorf("%s: the header does not name lock entry rook-ceph and the chart's file %s", name, member)
		}
		if body != up {
			t.Errorf("%s: the body below the header is not %s of the locked chart without its templated labels", name, member)
		}

		var crd struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				Group    string `yaml:"group"`
				Versions []struct {
					Name    string `yaml:"name"`
					Served  bool   `yaml:"served"`
					Storage bool   `yaml:"storage"`
				} `yaml:"versions"`
			} `yaml:"spec"`
		}
		if err := yaml.Unmarshal(data, &crd); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if crd.Kind != "CustomResourceDefinition" || crd.Metadata.Name+".yaml" != name || crd.Spec.Group != "csi.ceph.io" {
			t.Errorf("%s: %s %s of group %s", name, crd.Kind, crd.Metadata.Name, crd.Spec.Group)
		}
		// The operator's client uses csi.ceph.io/v1.
		if v := crd.Spec.Versions; len(v) != 1 || v[0].Name != "v1" || !v[0].Served || !v[0].Storage {
			t.Errorf("%s: versions %+v, want v1 alone, served and stored", name, v)
		}
	}
}
