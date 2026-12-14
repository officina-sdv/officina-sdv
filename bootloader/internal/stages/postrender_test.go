// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const openBaoRendered = `---
# Source: openbao/templates/server-service.yaml
apiVersion: v1
kind: Service
metadata:
  name: openbao
spec:
  ports:
    - port: 8200
---
# Source: openbao/templates/server-statefulset.yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: openbao
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: openbao
          image: quay.io/openbao/openbao:2.7.2@sha256:00
          volumeMounts:
            - name: data
              mountPath: /openbao/data
        - name: audit-forwarder
          image: cr.fluentbit.io/fluent/fluent-bit@sha256:11
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: [ReadWriteOnce]
`

func TestOpenBaoUnsealVolume(t *testing.T) {
	out, err := stages.PostRenderers["openbao-unseal"]([]byte(openBaoRendered))
	if err != nil {
		t.Fatal(err)
	}
	docs := strings.Split(string(out), "\n---\n")
	if len(docs) != 2 {
		t.Fatalf("%d documents, want 2:\n%s", len(docs), out)
	}
	var sts struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name         string `json:"name"`
						VolumeMounts []struct {
							Name      string `json:"name"`
							MountPath string `json:"mountPath"`
							ReadOnly  bool   `json:"readOnly"`
						} `json:"volumeMounts"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
			VolumeClaimTemplates []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					StorageClassName string `json:"storageClassName"`
				} `json:"spec"`
			} `json:"volumeClaimTemplates"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal([]byte(docs[1]), &sts); err != nil {
		t.Fatal(err)
	}
	vcts := sts.Spec.VolumeClaimTemplates
	if len(vcts) != 2 || vcts[1].Metadata.Name != "unseal" || vcts[1].Spec.StorageClassName != stages.OpenBaoUnsealStorageClass {
		t.Errorf("volume claim templates %+v", vcts)
	}
	c := sts.Spec.Template.Spec.Containers
	last := c[0].VolumeMounts[len(c[0].VolumeMounts)-1]
	if last.Name != "unseal" || last.MountPath != "/openbao/unseal" || !last.ReadOnly {
		t.Errorf("openbao mounts %+v", c[0].VolumeMounts)
	}
	if len(c[1].VolumeMounts) != 0 {
		t.Error("the sidecar got the unseal key")
	}

	if _, err := stages.OpenBaoUnsealVolume([]byte("apiVersion: v1\nkind: Service\nmetadata: {name: x}\n")); err == nil {
		t.Error("a render without the StatefulSet passed")
	}
	if _, err := stages.OpenBaoUnsealVolume([]byte("kind: StatefulSet\nspec:\n  template:\n    spec:\n      containers: [{name: other}]\n")); err == nil {
		t.Error("a StatefulSet without the openbao container passed")
	}
	if _, err := stages.OpenBaoUnsealVolume([]byte("kind: [")); err == nil {
		t.Error("invalid YAML passed")
	}
}
