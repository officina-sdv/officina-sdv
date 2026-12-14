// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	yamlv3 "go.yaml.in/yaml/v3"
)

// OpenBao's read-only unseal-key volume: one static local volume per node,
// created at stage 1 with this storage class.
const (
	OpenBaoUnsealStorageClass = "officina-openbao-unseal"
	openBaoUnsealVolume       = "unseal"
	openBaoUnsealMountPath    = "/openbao/unseal"
)

// PostRenderers are the Helm post-renderers of the OpenTofu modules, by name.
var PostRenderers = map[string]func([]byte) ([]byte, error){
	"openbao-unseal": OpenBaoUnsealVolume,
}

// OpenBaoUnsealVolume is a Helm post-renderer for the OpenBao chart, which
// has no extra volume claim templates: it adds to the OpenBao StatefulSet a
// claim template for the static unseal-key volume of each node and mounts it
// read-only into the openbao container. Every other document is unchanged.
func OpenBaoUnsealVolume(manifests []byte) ([]byte, error) {
	dec := yamlv3.NewDecoder(bytes.NewReader(manifests))
	var out bytes.Buffer
	enc := yamlv3.NewEncoder(&out)
	enc.SetIndent(2)
	found := false
	for {
		var doc yamlv3.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("post-render: %w", err)
		}
		if len(doc.Content) == 0 {
			continue
		}
		var head struct {
			Kind string `yaml:"kind"`
		}
		if err := doc.Decode(&head); err != nil {
			return nil, fmt.Errorf("post-render: %w", err)
		}
		if head.Kind == "StatefulSet" {
			var sts map[string]any
			if err := doc.Decode(&sts); err != nil {
				return nil, fmt.Errorf("post-render: %w", err)
			}
			if err := addUnsealVolume(sts); err != nil {
				return nil, err
			}
			found = true
			if err := enc.Encode(sts); err != nil {
				return nil, err
			}
			continue
		}
		if err := enc.Encode(&doc); err != nil {
			return nil, err
		}
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("post-render: the OpenBao StatefulSet is missing")
	}
	return out.Bytes(), nil
}

func addUnsealVolume(sts map[string]any) error {
	spec, _ := sts["spec"].(map[string]any)
	tmpl, _ := spec["template"].(map[string]any)
	podSpec, _ := tmpl["spec"].(map[string]any)
	containers, _ := podSpec["containers"].([]any)
	if spec == nil || podSpec == nil {
		return errors.New("post-render: StatefulSet without a pod spec")
	}
	mounted := false
	for _, c := range containers {
		cm, _ := c.(map[string]any)
		if cm["name"] != "openbao" {
			continue
		}
		mounts, _ := cm["volumeMounts"].([]any)
		cm["volumeMounts"] = append(mounts, map[string]any{
			"name": openBaoUnsealVolume, "mountPath": openBaoUnsealMountPath, "readOnly": true,
		})
		mounted = true
	}
	if !mounted {
		return errors.New("post-render: the OpenBao StatefulSet has no openbao container")
	}
	vcts, _ := spec["volumeClaimTemplates"].([]any)
	spec["volumeClaimTemplates"] = append(vcts, map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata":   map[string]any{"name": openBaoUnsealVolume},
		"spec": map[string]any{
			"accessModes":      []any{"ReadWriteOnce"},
			"storageClassName": OpenBaoUnsealStorageClass,
			"resources":        map[string]any{"requests": map[string]any{"storage": "1Mi"}},
		},
	})
	return nil
}
