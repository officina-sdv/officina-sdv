// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
)

// Inventory labels: every workload stages 1–3 install, and the root
// Application, carry them, so that the infrastructure layer's components can
// be listed. Nothing GitOps renders carries LabelInstalledBy.
const (
	LabelInstalledBy = "officina-sdv.github.io/installed-by"
	LabelStage       = "officina-sdv.github.io/stage"
	LabelComponent   = "officina-sdv.github.io/component"
)

// inventoryKinds are the kinds that get the inventory labels.
var inventoryKinds = map[string]bool{"Deployment": true, "DaemonSet": true, "StatefulSet": true, "Application": true}

// inventoryStages are the stages that install components.
var inventoryStages = map[string]bool{"stage1": true, "stage2": true, "stage3": true}

// InventoryLabels adds the inventory labels to the metadata of every
// Deployment, DaemonSet, StatefulSet and Application of a manifest stream;
// pod templates and every other document are unchanged.
func InventoryLabels(manifests []byte, stage, component string) ([]byte, error) {
	if !inventoryStages[stage] || component == "" {
		return nil, fmt.Errorf("inventory labels: stage %q or component %q not valid", stage, component)
	}
	dec := yamlv3.NewDecoder(bytes.NewReader(manifests))
	var out bytes.Buffer
	enc := yamlv3.NewEncoder(&out)
	enc.SetIndent(2)
	for {
		var doc yamlv3.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("inventory labels: %w", err)
		}
		if len(doc.Content) == 0 {
			continue
		}
		root := doc.Content[0]
		if root.Kind == yamlv3.MappingNode && inventoryKinds[scalar(root, "kind")] {
			labels := mapping(mapping(root, "metadata"), "labels")
			setScalar(labels, LabelInstalledBy, FieldManager)
			setScalar(labels, LabelStage, stage)
			setScalar(labels, LabelComponent, component)
		}
		if err := enc.Encode(&doc); err != nil {
			return nil, err
		}
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// scalar returns the value of a scalar key of a mapping node, or "".
func scalar(m *yamlv3.Node, key string) string {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key && m.Content[i+1].Kind == yamlv3.ScalarNode {
			return m.Content[i+1].Value
		}
	}
	return ""
}

// mapping returns the mapping under key, creating it when it is absent or
// empty.
func mapping(m *yamlv3.Node, key string) *yamlv3.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v := m.Content[i+1]
			if v.Kind != yamlv3.MappingNode {
				*v = yamlv3.Node{Kind: yamlv3.MappingNode, Tag: "!!map"}
			}
			return v
		}
	}
	v := &yamlv3.Node{Kind: yamlv3.MappingNode, Tag: "!!map"}
	m.Content = append(m.Content, &yamlv3.Node{Kind: yamlv3.ScalarNode, Tag: "!!str", Value: key}, v)
	return v
}

// setScalar sets a string value in a mapping node.
func setScalar(m *yamlv3.Node, key, value string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = &yamlv3.Node{Kind: yamlv3.ScalarNode, Tag: "!!str", Value: value}
			return
		}
	}
	m.Content = append(m.Content,
		&yamlv3.Node{Kind: yamlv3.ScalarNode, Tag: "!!str", Value: key},
		&yamlv3.Node{Kind: yamlv3.ScalarNode, Tag: "!!str", Value: value})
}

// PostRenderChain returns the Helm post-renderer made of the named steps, in
// order: a name of PostRenderers, or "inventory:<stage>:<component>" for the
// inventory labels.
func PostRenderChain(steps []string) (func([]byte) ([]byte, error), error) {
	if len(steps) == 0 {
		return nil, errors.New("post-render: no step")
	}
	fns := make([]func([]byte) ([]byte, error), 0, len(steps))
	for _, s := range steps {
		if rest, ok := strings.CutPrefix(s, "inventory:"); ok {
			stage, component, ok := strings.Cut(rest, ":")
			if !ok || !inventoryStages[stage] || component == "" || strings.Contains(component, ":") {
				return nil, fmt.Errorf("post-render: %q is not inventory:<stage>:<component>", s)
			}
			fns = append(fns, func(m []byte) ([]byte, error) { return InventoryLabels(m, stage, component) })
			continue
		}
		fn, ok := PostRenderers[s]
		if !ok {
			return nil, fmt.Errorf("post-render: unknown step %q", s)
		}
		fns = append(fns, fn)
	}
	return func(m []byte) ([]byte, error) {
		for _, fn := range fns {
			var err error
			if m, err = fn(m); err != nil {
				return nil, err
			}
		}
		return m, nil
	}, nil
}
