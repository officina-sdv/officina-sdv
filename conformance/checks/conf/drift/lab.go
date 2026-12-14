// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Objects the scenario changes by hand.
const (
	PoolLabel = "officina-sdv.github.io/pool"
	// GitOpsPolicyNamespace and GitOpsPolicyName are a NetworkPolicy of the
	// namespaces Application.
	GitOpsPolicyNamespace = "officina-smoke"
	GitOpsPolicyName      = "default-deny-ingress"
	// otherPool is the pool label value set by hand.
	otherPool = "sim"
)

// The Helm value the scenario changes by hand: cert-manager's replica
// count, which stage 2 sets.
const (
	HelmChart     = "cert-manager"
	HelmRelease   = "cert-manager"
	HelmNamespace = "cert-manager"
	HelmKey       = "replicaCount"
	HelmMatch     = "helm_release.cert_manager"
)

// HelmTool changes and reads a release's values.
type HelmTool interface {
	SetValue(ctx context.Context, r labkit.Release, key, value string) error
	Value(ctx context.Context, r labkit.Release, key string) (string, bool, error)
}

// LabSource drives a lab through the Kubernetes API, Helm and its deployer.
type LabSource struct {
	Lab *confkit.Lab
	// Helm is the runner's Helm client; the locked Helm with the run's
	// kubeconfig when nil.
	Helm HelmTool
	// labels holds the original pool label of each node changed by hand.
	labels map[string]string
	// helmValue is the release's value before the hand-made change.
	helmValue string
	release   labkit.Release
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

func (s *LabSource) helm() (HelmTool, labkit.Release, error) {
	rel := labkit.Release{Name: HelmRelease, Namespace: HelmNamespace}
	if s.Lab.Env.RepoRoot != "" {
		l, err := labkit.LoadLock(s.Lab.Env.RepoRoot)
		if err != nil {
			return nil, rel, err
		}
		if rel, err = labkit.LockedRelease(l, HelmChart, HelmRelease, HelmNamespace); err != nil {
			return nil, rel, err
		}
	}
	if s.Helm != nil {
		return s.Helm, rel, nil
	}
	if s.Lab.Env.Kube.Kubeconfig == "" {
		return nil, rel, needs("the run's kubeconfig for Helm")
	}
	return &labkit.Helm{Kubeconfig: s.Lab.Env.Kube.Kubeconfig}, rel, nil
}

// makeHelmValue changes cert-manager's replica count by hand.
func (s *LabSource) makeHelmValue(ctx context.Context) (Change, error) {
	if err := labkit.RequireTestLab(s.Lab.Env); err != nil {
		return Change{}, err
	}
	h, rel, err := s.helm()
	if err != nil {
		return Change{}, err
	}
	cur, _, err := h.Value(ctx, rel, HelmKey)
	if err != nil {
		return Change{}, err
	}
	n, _ := strconv.Atoi(cur)
	if err := h.SetValue(ctx, rel, HelmKey, strconv.Itoa(n+1)); err != nil {
		return Change{}, err
	}
	s.helmValue, s.release = cur, rel
	return Change{Kind: HelmValue, Object: "Helm value " + HelmKey + " of release " + HelmNamespace + "/" + HelmRelease, Match: HelmMatch}, nil
}

// Make implements Source.
func (s *LabSource) Make(ctx context.Context, k Kind) (Change, error) {
	if k == HelmValue {
		return s.makeHelmValue(ctx)
	}
	kube, err := s.Lab.Kube()
	if err != nil {
		return Change{}, err
	}
	switch k {
	case DeployerPolicy:
		list, err := kube.Core.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{LabelSelector: labkit.LabelInstalledBy + "=" + labkit.InstalledByValue})
		if err != nil {
			return Change{}, err
		}
		if len(list.Items) == 0 {
			return Change{}, fmt.Errorf("no NetworkPolicy installed by the deployer")
		}
		sort.Slice(list.Items, func(i, j int) bool {
			return list.Items[i].Namespace+list.Items[i].Name < list.Items[j].Namespace+list.Items[j].Name
		})
		np := list.Items[0]
		if err := kube.Core.NetworkingV1().NetworkPolicies(np.Namespace).Delete(ctx, np.Name, metav1.DeleteOptions{}); err != nil {
			return Change{}, err
		}
		return Change{Kind: k, Object: "NetworkPolicy " + np.Namespace + "/" + np.Name, Match: np.Name, Namespace: np.Namespace, Name: np.Name}, nil
	case NodeLabel:
		servers := s.Lab.Servers()
		if len(servers) == 0 {
			return Change{}, fmt.Errorf("the lab has no server")
		}
		node, err := kube.Core.CoreV1().Nodes().Get(ctx, servers[0], metav1.GetOptions{})
		if err != nil {
			return Change{}, err
		}
		if s.labels == nil {
			s.labels = map[string]string{}
		}
		s.labels[node.Name] = node.Labels[PoolLabel]
		if err := patchLabel(ctx, kube, node.Name, otherPool); err != nil {
			return Change{}, err
		}
		return Change{Kind: k, Object: "label " + PoolLabel + " of node " + node.Name, Match: node.Name + "/", Name: node.Name}, nil
	case GitOpsNetworkPolicy:
		if err := kube.Core.NetworkingV1().NetworkPolicies(GitOpsPolicyNamespace).Delete(ctx, GitOpsPolicyName, metav1.DeleteOptions{}); err != nil {
			return Change{}, err
		}
		return Change{Kind: k, Object: "NetworkPolicy " + GitOpsPolicyNamespace + "/" + GitOpsPolicyName, Match: GitOpsPolicyName,
			Namespace: GitOpsPolicyNamespace, Name: GitOpsPolicyName}, nil
	}
	return Change{}, fmt.Errorf("unknown change %q", k)
}

func patchLabel(ctx context.Context, kube *labkit.Kube, node, value string) error {
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"labels": map[string]string{PoolLabel: value}}})
	if err != nil {
		return err
	}
	_, err = kube.Core.CoreV1().Nodes().Patch(ctx, node, types.MergePatchType, patch, metav1.PatchOptions{})
	return err
}

// Plan implements Source.
func (s *LabSource) Plan(ctx context.Context) (labkit.DeployerResult, error) {
	return s.Lab.Run(ctx, nil, "plan", "--output", "json")
}

// RunDocumented implements Source.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

// Restored implements Source.
func (s *LabSource) Restored(ctx context.Context, c Change) (bool, error) {
	if c.Kind == HelmValue {
		h, _, err := s.helm()
		if err != nil {
			return false, err
		}
		v, _, err := h.Value(ctx, s.release, HelmKey)
		return v == s.helmValue, err
	}
	kube, err := s.Lab.Kube()
	if err != nil {
		return false, err
	}
	switch c.Kind {
	case DeployerPolicy, GitOpsNetworkPolicy:
		_, err := kube.Core.NetworkingV1().NetworkPolicies(c.Namespace).Get(ctx, c.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return err == nil, err
	case NodeLabel:
		for node, want := range s.labels {
			n, err := kube.Core.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			if n.Labels[PoolLabel] != want {
				return false, nil
			}
		}
		return true, nil
	}
	return false, fmt.Errorf("unknown change %q", c.Kind)
}
