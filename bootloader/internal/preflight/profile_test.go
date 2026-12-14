// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"

	appsv1 "k8s.io/api/apps/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
)

const (
	factsDir    = "../../../conformance/testdata/preflight"
	profilesDir = "../../../charts/officina-sdv/profiles"
	// lockedMinor is the Kubernetes minor version of the lock in these tests.
	lockedMinor = "1.36"
)

// serverFacts is the format of a server fixture in factsDir.
type serverFacts struct {
	OSRelease   string  `json:"osRelease"`
	Kernel      string  `json:"kernel"`
	Cores       int     `json:"cores"`
	MemTotalKiB int64   `json:"memTotalKiB"`
	SpeedMbps   *int    `json:"speedMbps"`
	NTP         string  `json:"ntp"`
	Disks       []fDisk `json:"disks"`
}

type fDisk struct {
	Name    string  `json:"name"`
	Tran    string  `json:"tran"`
	SizeGiB float64 `json:"sizeGiB"`
	Parts   []struct {
		Name    string  `json:"name"`
		FSType  string  `json:"fstype"`
		Label   string  `json:"label"`
		Mount   string  `json:"mount"`
		SizeGiB float64 `json:"sizeGiB"`
	} `json:"parts"`
}

func readFixture(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(factsDir, name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.UnmarshalStrict(data, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// fixtureFacts turns a server fixture into the answers of the SSH fake. A
// fixture without a link speed answers -1, as a virtual NIC does.
func fixtureFacts(t *testing.T, name string) facts {
	t.Helper()
	var s serverFacts
	readFixture(t, name, &s)
	f := facts{osRelease: s.OSRelease, kernel: s.Kernel, cores: s.Cores, memKiB: s.MemTotalKiB, speedMbps: -1, ntp: s.NTP}
	if s.SpeedMbps != nil {
		f.speedMbps = *s.SpeedMbps
	}
	for _, d := range s.Disks {
		dd := disk{name: d.Name, tran: d.Tran, size: int64(d.SizeGiB * float64(gib))}
		for _, p := range d.Parts {
			dd.parts = append(dd.parts, part{name: p.Name, fstype: p.FSType, label: p.Label, mount: p.Mount, size: int64(p.SizeGiB * float64(gib))})
		}
		f.disks = append(f.disks, dd)
	}
	return f
}

func loadProfile(t *testing.T, name string) *config.Profile {
	t.Helper()
	p, err := config.LoadProfile(profilesDir, name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// profileLab is a lab whose three servers answer the facts of one fixture,
// checked against one profile.
func profileLab(t *testing.T, fixture, profile string) *lab {
	t.Helper()
	l := newLab(t)
	for _, s := range servers {
		l.facts[s.host] = fixtureFacts(t, fixture)
	}
	l.profile = loadProfile(t, profile)
	l.cfg.Profile = profile
	if profile == config.ProfileSmall {
		l.cfg.Conformance.Enabled = true
	}
	return l
}

func TestSmallVMPassesOnSmall(t *testing.T) {
	rep := profileLab(t, "small-vm", "small").run()
	r := result(t, rep, "preflight.hardware")
	if r.Verdict != preflight.Warn {
		t.Fatalf("hardware %s, want warn (non-NVMe disks): %s", r.Verdict, detailsText(r))
	}
	w, ok := warning(rep, "preflight.hardware")
	if !ok || !strings.Contains(w.Message, "not NVMe") {
		t.Fatalf("warnings %+v, want the non-NVMe warning", rep.Warnings)
	}
	for _, unwanted := range []string{"Mb/s", "10 GbE", "speed"} {
		if strings.Contains(w.Message, unwanted) {
			t.Errorf("warning %q: the link speed is not checked on the small profile", w.Message)
		}
	}
	requireVerdict(t, rep, "preflight.partitions", preflight.Pass)
	if rep.ExitCode() != 0 || len(rep.ApplyBlockers) != 0 {
		t.Errorf("exit %d blockers %+v", rep.ExitCode(), rep.ApplyBlockers)
	}
	var d struct {
		Profile  string `json:"profile"`
		Minimums struct {
			Cores        int `json:"cores"`
			MinMemoryGiB int `json:"minMemoryGiB"`
		} `json:"minimums"`
	}
	b, _ := json.Marshal(r.Details)
	if err := json.Unmarshal(b, &d); err != nil || d.Profile != "small" || d.Minimums.Cores != 8 || d.Minimums.MinMemoryGiB != 15 {
		t.Errorf("hardware details %s, want {profile: small, minimums: {cores: 8, minMemoryGiB: 15, ...}}", b)
	}
}

func TestSmallVMShortfallsFailOnSmall(t *testing.T) {
	cases := []struct {
		fixture, result string
		mention         []string
	}{
		{"small-vm-7-cores", "preflight.hardware", []string{"node1", "7 CPU cores", "at least 8", "profile small"}},
		{"small-vm-14gib", "preflight.hardware", []string{"node1", "14.6 GiB", "at least 15 GiB", "profile small"}},
		{"small-vm-data-60gib", "preflight.partitions", []string{"node1", "officina-data", "60 GiB", "at least 70 GiB", "profile small"}},
		{"small-vm-ceph-90gib", "preflight.partitions", []string{"node1", "officina-ceph", "90 GiB", "at least 100 GiB", "profile small"}},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			rep := profileLab(t, c.fixture, "small").run()
			requireVerdict(t, rep, c.result, preflight.Fail, c.mention...)
			b, ok := blocker(rep, c.result)
			if !ok {
				t.Fatalf("no blocker %s: %+v", c.result, rep.ApplyBlockers)
			}
			for _, m := range c.mention {
				if !strings.Contains(b.Reason, m) {
					t.Errorf("blocker %q does not name %q", b.Reason, m)
				}
			}
			if rep.ExitCode() != 3 {
				t.Errorf("exit %d, want 3", rep.ExitCode())
			}
		})
	}
}

func TestMinimumServerOnMinimum(t *testing.T) {
	rep := profileLab(t, "minimum-server", "minimum").run()
	for _, r := range rep.Results {
		if r.Verdict != preflight.Pass {
			t.Errorf("%s: %s %s", r.Name, r.Verdict, detailsText(r))
		}
	}
	if rep.ExitCode() != 0 || len(rep.Warnings) != 0 {
		t.Errorf("exit %d warnings %+v", rep.ExitCode(), rep.Warnings)
	}

	// A small virtual server is far below the minimum profile.
	rep = profileLab(t, "small-vm", "minimum").run()
	requireVerdict(t, rep, "preflight.hardware", preflight.Fail, "8 CPU cores, at least 16 are required (profile minimum)")
	requireVerdict(t, rep, "preflight.partitions", preflight.Fail, "profile minimum")
	if rep.ExitCode() != 3 {
		t.Errorf("exit %d, want 3", rep.ExitCode())
	}
}

// Memory is compared with the total the kernel reports.
func TestMemoryMinimumIsMemTotal(t *testing.T) {
	cases := []struct {
		fixture, profile string
		pass             bool
		mention          []string
	}{
		{"minimum-server", "minimum", true, nil},
		{"minimum-server-61gib", "minimum", false, []string{"node1", "61.9 GiB", "at least 62 GiB", "profile minimum"}},
		{"reference-server", "reference", true, nil},
		{"reference-124gib", "reference", false, []string{"node1", "124.6 GiB", "at least 125 GiB", "profile reference"}},
		{"small-vm", "small", true, nil},
	}
	for _, c := range cases {
		t.Run(c.fixture+" on "+c.profile, func(t *testing.T) {
			rep := profileLab(t, c.fixture, c.profile).run()
			r := result(t, rep, "preflight.hardware")
			if c.pass {
				if r.Verdict == preflight.Fail {
					t.Fatalf("hardware fails: %s", detailsText(r))
				}
				return
			}
			requireVerdict(t, rep, "preflight.hardware", preflight.Fail, c.mention...)
			if rep.ExitCode() != 3 {
				t.Errorf("exit %d, want 3", rep.ExitCode())
			}
		})
	}
}

func TestReferenceBlocksSlowDisksAndLinks(t *testing.T) {
	rep := profileLab(t, "reference-server", "reference").run()
	requireVerdict(t, rep, "preflight.hardware", preflight.Pass)
	requireVerdict(t, rep, "preflight.partitions", preflight.Pass)

	cases := []struct {
		fixture string
		mention []string
	}{
		{"reference-sata", []string{"node1", "sda", "not NVMe", "profile reference"}},
		{"reference-1gbe", []string{"node1", "1000 Mb/s", "profile reference"}},
	}
	for _, c := range cases {
		t.Run(c.fixture+" blocks on reference", func(t *testing.T) {
			rep := profileLab(t, c.fixture, "reference").run()
			requireVerdict(t, rep, "preflight.hardware", preflight.Fail, c.mention...)
			if _, ok := blocker(rep, "preflight.hardware"); !ok || rep.ExitCode() != 3 {
				t.Errorf("blockers %+v exit %d, want an apply blocker and exit 3", rep.ApplyBlockers, rep.ExitCode())
			}
		})
		t.Run(c.fixture+" warns on minimum", func(t *testing.T) {
			rep := profileLab(t, c.fixture, "minimum").run()
			requireVerdict(t, rep, "preflight.hardware", preflight.Warn)
			if rep.ExitCode() != 0 {
				t.Errorf("exit %d, want 0", rep.ExitCode())
			}
		})
	}
}

// clusterFacts is the format of an existing-cluster fixture in factsDir.
type clusterFacts struct {
	Nodes []struct {
		Name           string `json:"name"`
		Ready          bool   `json:"ready"`
		KubeletVersion string `json:"kubeletVersion"`
		// NotReadyMessage is the message of the node's Ready condition.
		NotReadyMessage string `json:"notReadyMessage"`
	} `json:"nodes"`
	DaemonSets []struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Image     string `json:"image"`
	} `json:"daemonSets"`
	StorageClasses []string `json:"storageClasses"`
	Namespaces     []string `json:"namespaces"`
	APIServerArgs  []string `json:"apiServerArgs"`
}

func clusterObjects(t *testing.T, name string) []runtime.Object {
	t.Helper()
	var c clusterFacts
	readFixture(t, name, &c)
	var objs []runtime.Object
	for _, n := range c.Nodes {
		status := corev1.ConditionFalse
		if n.Ready {
			status = corev1.ConditionTrue
		}
		objs = append(objs, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n.Name},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status, Message: n.NotReadyMessage}},
				NodeInfo: corev1.NodeSystemInfo{KubeletVersion: n.KubeletVersion}}})
	}
	for _, d := range c.DaemonSets {
		objs = append(objs, &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: d.Namespace},
			Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: d.Name, Image: d.Image}}}}}})
	}
	for _, sc := range c.StorageClasses {
		objs = append(objs, &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: sc}, Provisioner: "rancher.io/local-path"})
	}
	for _, ns := range c.Namespaces {
		objs = append(objs, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	}
	objs = append(objs, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-apiserver-officina-lab0-control-plane", Namespace: "kube-system",
			Labels: map[string]string{"component": "kube-apiserver", "tier": "control-plane"}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "kube-apiserver", Command: append([]string{"kube-apiserver"}, c.APIServerArgs...)}}},
	})
	return objs
}

// existingClusterLab is a lab on an existing cluster with the facts of one
// fixture. Its SSH fake must never be called.
func existingClusterLab(t *testing.T, fixture string) (*lab, *preflight.Report) {
	t.Helper()
	l := newLab(t)
	data, err := os.ReadFile("../../../conformance/testdata/config/valid/lab-existing-cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if l.cfg, err = config.Load(data, config.Defaults{GitRevision: strings.Repeat("a", 40)}); err != nil {
		t.Fatal(err)
	}
	l.place(l.fx.SSHKey, "run/secrets/officina/kubeconfig", 0o600) // any private file stands for the kubeconfig
	l.resolver = fakeResolver{}
	for _, n := range append(slices.Clone(preflight.HostLabels), "officina-wildcard-probe") {
		l.resolver[n+".lab0.example.org"] = []string{"192.0.2.20"}
	}
	rep, err := preflight.Run(context.Background(), preflight.Options{
		Config:          l.cfg,
		Profile:         loadProfile(t, "small"),
		Transport:       l.ssh,
		Cluster:         fake.NewClientset(clusterObjects(t, fixture)...),
		KubernetesMinor: lockedMinor,
		Resolver:        l.resolver,
		Now:             func() time.Time { return now },
		FileRoot:        l.root,
		StateDir:        l.stateDir,
	})
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if calls := l.ssh.Calls(); len(calls) != 0 {
		t.Fatalf("the preflight of an existing cluster reached a server over SSH: %+v", calls)
	}
	return l, rep
}

func TestExistingClusterRunsNoNodeCheck(t *testing.T) {
	_, rep := existingClusterLab(t, "kind-ok")
	var names []string
	for _, r := range rep.Results {
		names = append(names, r.Name)
	}
	for _, n := range []string{"preflight.reachability", "preflight.os", "preflight.hardware", "preflight.partitions",
		"preflight.clock", "preflight.timesync"} {
		if slices.Contains(names, n) {
			t.Errorf("%s runs on an existing cluster", n)
		}
	}
	for _, n := range []string{preflight.NameExistingCluster, "preflight.dns", "preflight.ca", "preflight.secret-files"} {
		if !slices.Contains(names, n) {
			t.Errorf("%s missing from %v", n, names)
		}
	}
	requireVerdict(t, rep, "preflight.existing-cluster", preflight.Pass)
	if preflight.NameExistingCluster != "preflight.existing-cluster" {
		t.Errorf("name %q", preflight.NameExistingCluster)
	}
	if rep.ExitCode() != 0 {
		t.Errorf("exit %d blockers %+v", rep.ExitCode(), rep.ApplyBlockers)
	}
	requireVerdict(t, rep, "preflight.secret-files", preflight.Pass, "existingCluster.kubeconfig")
}

func TestExistingClusterRefusals(t *testing.T) {
	cases := map[string]string{
		"kind-with-kindnet":        "kindnet",
		"kind-wrong-service-range": "10.43.0.250",
		"kind-two-nodes":           "2 Ready nodes",
		"kind-default-storage":     "StorageClass standard",
		"kind-wrong-minor":         "1.35",
	}
	for fixture, reason := range cases {
		t.Run(fixture, func(t *testing.T) {
			_, rep := existingClusterLab(t, fixture)
			requireVerdict(t, rep, "preflight.existing-cluster", preflight.Fail, reason)
			b, ok := blocker(rep, "preflight.existing-cluster")
			if !ok || !strings.Contains(b.Reason, reason) {
				t.Fatalf("blockers %+v, want preflight.existing-cluster naming %q", rep.ApplyBlockers, reason)
			}
			if rep.ExitCode() != 3 {
				t.Errorf("exit %d, want 3", rep.ExitCode())
			}
		})
	}
	// kind's local-path-storage namespace is named as well.
	_, rep := existingClusterLab(t, "kind-default-storage")
	requireVerdict(t, rep, "preflight.existing-cluster", preflight.Fail, "local-path-storage")
}

// The preflight refuses to run without the effective profile: the deployer
// keeps no hard-coded minimums.
func TestPreflightNeedsTheProfile(t *testing.T) {
	l := newLab(t)
	l.script()
	_, err := preflight.Run(context.Background(), preflight.Options{Config: l.cfg, Transport: l.ssh, Resolver: l.resolver,
		Now: func() time.Time { return now }, FileRoot: l.root, StateDir: l.stateDir})
	if err == nil || !strings.Contains(err.Error(), "profile") {
		t.Fatalf("preflight without a profile: %v", err)
	}
}
