// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit

import (
	"context"
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// PoolLabel is the label and taint key of the node pools.
const PoolLabel = "officina-sdv.github.io/pool"

// Spare returns the first spare server of the lab file (the fourth VM).
func (l *Lab) Spare() (driver.Server, error) {
	if l.File != nil {
		for _, s := range l.File.Servers {
			if s.Spare {
				return s, nil
			}
		}
	}
	return driver.Server{}, MissingOption("a spare server in the lab file")
}

// WithServers returns the lab with the deployer reading its configuration
// changed to keep only the first keep servers and, when pool is not empty,
// to add the spare server in that pool.
func (l *Lab) WithServers(keep int, pool string) (*Lab, func(), error) {
	var spare driver.Server
	if pool != "" {
		var err error
		if spare, err = l.Spare(); err != nil {
			return nil, nil, err
		}
	}
	return l.Variant(func(cfg map[string]any, _ string) error {
		list, _ := cfg["servers"].([]any)
		if keep > len(list) {
			return fmt.Errorf("the lab configuration has %d servers, %d asked for", len(list), keep)
		}
		list = list[:keep]
		if pool != "" {
			list = append(list, map[string]any{"hostname": spare.Name, "address": spare.Address, "pool": pool})
		}
		cfg["servers"] = list
		return nil
	})
}

// PoolNode is a node's pool label and taints.
type PoolNode struct {
	Exists bool
	Label  string
	Taints []string // key=value:effect
}

// NodePool reads a node's pool label and taints; a missing node is not an
// error.
func (l *Lab) NodePool(ctx context.Context, name string) (PoolNode, error) {
	k, err := l.Kube()
	if err != nil {
		return PoolNode{}, err
	}
	n, err := k.Core.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return PoolNode{}, nil
	}
	if err != nil {
		return PoolNode{}, err
	}
	out := PoolNode{Exists: true, Label: n.Labels[PoolLabel]}
	for _, t := range n.Spec.Taints {
		if t.Key == PoolLabel {
			out.Taints = append(out.Taints, taintString(t))
		}
	}
	sort.Strings(out.Taints)
	return out, nil
}

func taintString(t corev1.Taint) string { return t.Key + "=" + t.Value + ":" + string(t.Effect) }
