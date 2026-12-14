// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const (
	addonsDir  = "testdata/addons"
	mirrorHost = "harbor.lab.example"
)

var labValues = map[string]any{"k8sServiceHost": "10.0.0.10"}

func addonLock(t *testing.T) *lock.Lock {
	t.Helper()
	l, err := lock.Load(filepath.Join(addonsDir, "lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func addonOptions(t *testing.T, mirror string) stages.AddonOptions {
	t.Helper()
	return stages.AddonOptions{AddonsDir: addonsDir, Lock: addonLock(t), LabValues: labValues, MirrorHost: mirror, Zone: "lab1.example.org"}
}

// manifestImages returns every "image" value of a YAML stream.
func manifestImages(t *testing.T, manifest []byte) []string {
	t.Helper()
	var out []string
	dec := yamlv3.NewDecoder(bytes.NewReader(manifest))
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("rendered manifest is not YAML: %v", err)
		}
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				for k, e := range x {
					if s, ok := e.(string); ok && k == "image" {
						out = append(out, s)
						continue
					}
					walk(e)
				}
			case []any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(doc)
	}
	slices.Sort(out)
	return out
}

func lockedRefs(t *testing.T, mirror string, names ...string) []string {
	t.Helper()
	l := addonLock(t)
	var out []string
	for _, n := range names {
		c, ok := l.Component(n)
		if !ok {
			t.Fatalf("%s not in the fixture lock", n)
		}
		if mirror == "" {
			out = append(out, c.Source+"@"+c.Digest)
			continue
		}
		p, err := lock.MirrorPath(c.Source)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, mirror+"/"+lock.MirrorProject+"/"+p+"@"+c.Digest)
	}
	slices.Sort(out)
	return out
}

var addonImages = map[string][]string{
	"cilium":         {"cilium-agent", "cilium-operator"},
	"coredns":        {"coredns-image"},
	"metrics-server": {"metrics-server-image"},
}

func byName(t *testing.T, addons []stages.RenderedAddon) map[string]stages.RenderedAddon {
	t.Helper()
	m := map[string]stages.RenderedAddon{}
	for _, a := range addons {
		m[a.Name] = a
	}
	return m
}

func TestRenderAddonsByLockedDigest(t *testing.T) {
	addons, err := stages.RenderAddons(addonOptions(t, ""))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var names []string
	for _, a := range addons {
		names = append(names, a.Name)
	}
	if want := []string{"gateway-api-crds", "cilium", "coredns", "metrics-server"}; !slices.Equal(names, want) {
		t.Fatalf("add-ons %v, want %v in this order", names, want)
	}
	m := byName(t, addons)
	crd, err := os.ReadFile(filepath.Join(addonsDir, "gateway-api-crds", "standard-install.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m["gateway-api-crds"].Manifest, crd) {
		t.Error("the Gateway API CRD manifest is not applied as locked")
	}
	for addon, comps := range addonImages {
		got := manifestImages(t, m[addon].Manifest)
		if want := lockedRefs(t, "", comps...); !slices.Equal(got, want) {
			t.Errorf("%s images %v, want %v", addon, got, want)
		}
	}
	if !strings.Contains(string(m["cilium"].Manifest), "10.0.0.10") {
		t.Error("the lab values were not used")
	}
}

func TestRerenderWithMirrorKeepsDigests(t *testing.T) {
	addons, err := stages.RenderAddons(addonOptions(t, mirrorHost))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	m := byName(t, addons)
	for addon, comps := range addonImages {
		got := manifestImages(t, m[addon].Manifest)
		if want := lockedRefs(t, mirrorHost, comps...); !slices.Equal(got, want) {
			t.Errorf("%s images %v, want %v", addon, got, want)
		}
		if !slices.Equal(m[addon].Images, got) {
			t.Errorf("%s: reported images %v differ from the rendered ones %v", addon, m[addon].Images, got)
		}
	}
}

func TestRenderRefusesAChangedCRDManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(addonsDir)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "gateway-api-crds", "standard-install.yaml")
	if err := os.WriteFile(p, []byte("# changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := addonOptions(t, "")
	o.AddonsDir = dir
	if _, err := stages.RenderAddons(o); err == nil || !strings.Contains(err.Error(), "gateway-api-crds") {
		t.Errorf("changed manifest: %v", err)
	}
}

// eventLog orders the pre-pulls and the applies of one run.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

type loggingTransport struct {
	*remotetest.Fake
	log *eventLog
}

func (t loggingTransport) Run(ctx context.Context, host, cmd string, stdin []byte) (remote.Result, error) {
	t.log.add("ssh " + host + " " + cmd)
	return t.Fake.Run(ctx, host, cmd, stdin)
}

type fakeApplier struct {
	log      *eventLog
	managers []string
	applied  [][]byte
}

func (a *fakeApplier) ServerSideApply(_ context.Context, manifest []byte, fieldManager string) error {
	a.log.add("apply")
	a.managers = append(a.managers, fieldManager)
	a.applied = append(a.applied, manifest)
	return nil
}

func TestApplyUsesServerSideApply(t *testing.T) {
	addons, err := stages.RenderAddons(addonOptions(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeApplier{log: &eventLog{}}
	if err := stages.ApplyAddons(context.Background(), a, addons); err != nil {
		t.Fatal(err)
	}
	if len(a.applied) != len(addons) {
		t.Errorf("applied %d manifests, want %d", len(a.applied), len(addons))
	}
	if stages.FieldManager != "officina-bootloader" {
		t.Errorf("field manager constant %q", stages.FieldManager)
	}
	for _, m := range a.managers {
		if m != stages.FieldManager {
			t.Errorf("field manager %q", m)
		}
	}
}

func TestRepointPrePullsBeforeTheRollout(t *testing.T) {
	log := &eventLog{}
	ssh := loggingTransport{Fake: &remotetest.Fake{}, log: log}
	a := &fakeApplier{log: log}
	nodes := []string{"10.0.0.11", "10.0.0.12", "10.0.0.13"}
	o := stages.RepointOptions{AddonOptions: addonOptions(t, mirrorHost), Nodes: nodes, Transport: ssh, Applier: a}
	if err := stages.RepointAddons(context.Background(), o); err != nil {
		t.Fatalf("re-point: %v", err)
	}
	refs := lockedRefs(t, mirrorHost, "cilium-agent", "cilium-operator", "coredns-image", "metrics-server-image")
	firstApply := slices.Index(log.events, "apply")
	if firstApply < 0 {
		t.Fatal("nothing applied")
	}
	for _, n := range nodes {
		for _, r := range refs {
			i := slices.IndexFunc(log.events, func(e string) bool {
				return strings.HasPrefix(e, "ssh "+n+" ") && strings.Contains(e, "crictl pull") && strings.Contains(e, r)
			})
			if i < 0 {
				t.Errorf("%s: no crictl pull of %s", n, r)
			} else if i > firstApply {
				t.Errorf("%s: %s pulled after the rollout started", n, r)
			}
		}
	}
	for _, m := range a.applied {
		for _, img := range manifestImages(t, m) {
			if !strings.HasPrefix(img, mirrorHost+"/"+lock.MirrorProject+"/") {
				t.Errorf("re-pointed manifest still uses %s", img)
			}
		}
	}
}

func TestStage2HelperImage(t *testing.T) {
	l := addonLock(t)
	debian, _ := l.Component("debian-13-slim")

	upstream, err := stages.Stage2Variables(l, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := upstream[stages.LocalPathHelperVariable]; got != debian.Source+"@"+debian.Digest {
		t.Errorf("first stage-2 helper image %q", got)
	}
	signed, err := stages.Stage2Variables(l, mirrorHost)
	if err != nil {
		t.Fatal(err)
	}
	want := mirrorHost + "/" + lock.MirrorProject + "/library/debian@" + debian.Digest
	if got := signed[stages.LocalPathHelperVariable]; got != want {
		t.Errorf("re-applied helper image %q, want %q", got, want)
	}
	if ch := stages.Stage2Changes(upstream, signed); !slices.Equal(ch, []string{stages.LocalPathHelperVariable}) {
		t.Errorf("changes after signing: %v", ch)
	}
	if ch := stages.Stage2Changes(signed, signed); len(ch) != 0 {
		t.Errorf("a run where the helper image is already set plans changes: %v", ch)
	}
}
