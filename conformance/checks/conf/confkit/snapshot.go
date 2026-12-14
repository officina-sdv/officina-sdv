// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// ServerSnapshot is the file list and package state of one server.
type ServerSnapshot struct {
	Files    map[string]string // path -> "<type> <mode>"
	Packages string
}

// ServerRoots are the file systems listed on every server.
var ServerRoots = []string{"/", "/var/lib/officina"}

var packageQuery = []string{"sh", "-c", `dpkg-query -W -f '${Package} ${Version}\n' 2>/dev/null || rpm -qa | sort`}

// SnapshotServer lists every file of the server's file systems and its
// installed packages. File sizes and times are not compared: logs of the
// SSH sessions themselves grow, but no file may appear, disappear or change
// type or mode.
func SnapshotServer(ctx context.Context, d driver.Driver, remote driver.Runner, f *driver.LabFile, server string) (ServerSnapshot, error) {
	entries, err := d.ListFiles(ctx, server, ServerRoots...)
	if err != nil {
		return ServerSnapshot{}, err
	}
	s := ServerSnapshot{Files: map[string]string{}}
	for _, e := range entries {
		s.Files[e.Path] = e.Type + " " + e.Mode
	}
	srv, err := f.Server(server)
	if err != nil {
		return ServerSnapshot{}, err
	}
	out, err := remote.Run(ctx, srv.Address, packageQuery)
	if err != nil {
		return ServerSnapshot{}, fmt.Errorf("packages of %s: %w", server, err)
	}
	s.Packages = string(out)
	return s, nil
}

// DiffServer lists the differences between two snapshots of a server.
func DiffServer(server string, before, after ServerSnapshot) []string {
	var out []string
	for p, v := range before.Files {
		switch w, ok := after.Files[p]; {
		case !ok:
			out = append(out, server+": removed "+p)
		case w != v:
			out = append(out, server+": changed "+p+" ("+v+" -> "+w+")")
		}
	}
	for p := range after.Files {
		if _, ok := before.Files[p]; !ok {
			out = append(out, server+": created "+p)
		}
	}
	if before.Packages != after.Packages {
		out = append(out, server+": package state changed")
	}
	sort.Strings(out)
	return out
}

// Object identifies one cluster object.
type Object struct {
	Resource  string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func (o Object) String() string {
	if o.Namespace == "" {
		return o.Resource + " " + o.Name
	}
	return o.Resource + " " + o.Namespace + "/" + o.Name
}

// ClusterSnapshot maps every cluster object to a fingerprint of its content
// without status and server-maintained metadata.
type ClusterSnapshot map[Object]string

// volatile are resources that controllers rewrite continuously; they are
// not compared, except the Leases a scenario inspects by name.
var volatile = map[string]bool{
	"events":                     true,
	"events.events.k8s.io":       true,
	"leases.coordination.k8s.io": true,
}

// Fingerprint hashes an object without its status, resourceVersion,
// generation and managed fields.
func Fingerprint(u unstructured.Unstructured) string {
	o := u.DeepCopy().Object
	delete(o, "status")
	unstructured.RemoveNestedField(o, "metadata", "resourceVersion")
	unstructured.RemoveNestedField(o, "metadata", "managedFields")
	unstructured.RemoveNestedField(o, "metadata", "generation")
	data, _ := json.Marshal(o)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func resourceName(gvr schema.GroupVersionResource) string {
	if gvr.Group == "" {
		return gvr.Resource
	}
	return gvr.Resource + "." + gvr.Group
}

// SnapshotCluster lists every listable resource of the cluster.
func SnapshotCluster(ctx context.Context, k *labkit.Kube) (ClusterSnapshot, error) {
	groups, lists, err := k.Core.Discovery().ServerGroupsAndResources()
	if err != nil && len(lists) == 0 {
		return nil, err
	}
	preferred := map[string]bool{"v1": true}
	for _, g := range groups {
		if g.PreferredVersion.GroupVersion != "" {
			preferred[g.PreferredVersion.GroupVersion] = true
		}
	}
	snap := ClusterSnapshot{}
	for _, l := range lists {
		if !preferred[l.GroupVersion] {
			continue
		}
		gv, err := schema.ParseGroupVersion(l.GroupVersion)
		if err != nil {
			continue
		}
		for _, r := range l.APIResources {
			if strings.Contains(r.Name, "/") || !hasVerb(r.Verbs, "list") {
				continue
			}
			gvr := gv.WithResource(r.Name)
			name := resourceName(gvr)
			if volatile[name] {
				continue
			}
			items, err := k.Dynamic.Resource(gvr).List(ctx, metav1.ListOptions{})
			if err != nil {
				return nil, fmt.Errorf("list %s: %w", name, err)
			}
			for _, i := range items.Items {
				snap[Object{name, i.GetNamespace(), i.GetName()}] = Fingerprint(i)
			}
		}
	}
	return snap, nil
}

func hasVerb(verbs metav1.Verbs, v string) bool {
	for _, x := range verbs {
		if x == v {
			return true
		}
	}
	return false
}

// Diff is one difference between two cluster snapshots.
type Diff struct {
	Object
	Change  string `json:"change"`
	Allowed bool   `json:"allowed"`
}

// DiffCluster lists the created, changed and deleted objects; allowed marks
// the differences a scenario permits.
func DiffCluster(before, after ClusterSnapshot, allowed func(Object, string) bool) []Diff {
	var out []Diff
	add := func(o Object, change string) {
		out = append(out, Diff{Object: o, Change: change, Allowed: allowed != nil && allowed(o, change)})
	}
	for o, f := range before {
		switch g, ok := after[o]; {
		case !ok:
			add(o, "deleted")
		case g != f:
			add(o, "changed")
		}
	}
	for o := range after {
		if _, ok := before[o]; !ok {
			add(o, "created")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}
