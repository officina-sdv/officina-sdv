// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

var servers = []string{"10.0.0.11", "10.0.0.12", "10.0.0.13"}

// clock is a settable time source.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newStore(t *testing.T) (*stages.InstallStateStore, *clock, string) {
	t.Helper()
	dir := t.TempDir()
	c := &clock{t: time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)}
	return stages.NewInstallStateStore(dir, c.now), c, dir
}

func statePath(dir string) string { return filepath.Join(dir, stages.InstallStateFile) }

func readState(t *testing.T, dir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(statePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("install-state.json is not JSON: %v", err)
	}
	for k := range m {
		switch k {
		case "labName", "firstPlanAt", "clusterCreatedAt", "identityProviderAt", "installedAt":
		default:
			t.Errorf("install-state.json holds an unexpected field %q", k)
		}
	}
	return m
}

func writeState(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(statePath(dir), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFirstPlanOnAFreshLab(t *testing.T) {
	s, c, dir := newStore(t)
	st, err := s.RecordPlan("lab1", true)
	if err != nil {
		t.Fatal(err)
	}
	if st.LabName != "lab1" || st.FirstPlanAt == nil || !st.FirstPlanAt.Equal(c.t) {
		t.Fatalf("state: %+v", st)
	}
	if m := readState(t, dir); m["firstPlanAt"] != c.t.Format(time.RFC3339) {
		t.Errorf("stored firstPlanAt %v", m["firstPlanAt"])
	}

	// A second plan on the same fresh lab keeps the first time.
	first := c.t
	c.t = c.t.Add(2 * time.Hour)
	st, err = s.RecordPlan("lab1", true)
	if err != nil || !st.FirstPlanAt.Equal(first) {
		t.Errorf("second plan: %+v %v", st, err)
	}
}

func TestPlanStartsANewCycle(t *testing.T) {
	cases := map[string]string{
		"another lab":    `{"labName":"lab2","firstPlanAt":"2026-10-01T08:00:00Z"}`,
		"cluster gone":   `{"labName":"lab1","firstPlanAt":"2026-10-01T08:00:00Z","clusterCreatedAt":"2026-10-01T09:00:00Z"}`,
		"installed gone": `{"labName":"lab1","firstPlanAt":"2026-10-01T08:00:00Z","clusterCreatedAt":"2026-10-01T09:00:00Z","installedAt":"2026-10-01T14:00:00Z"}`,
	}
	for name, before := range cases {
		t.Run(name, func(t *testing.T) {
			s, c, dir := newStore(t)
			writeState(t, dir, before)
			st, err := s.RecordPlan("lab1", true)
			if err != nil {
				t.Fatal(err)
			}
			if st.LabName != "lab1" || st.FirstPlanAt == nil || !st.FirstPlanAt.Equal(c.t) ||
				st.ClusterCreatedAt != nil || st.InstalledAt != nil {
				t.Errorf("state: %+v", st)
			}
			m := readState(t, dir)
			if _, ok := m["clusterCreatedAt"]; ok {
				t.Error("clusterCreatedAt kept")
			}
			if _, ok := m["installedAt"]; ok {
				t.Error("installedAt kept")
			}
		})
	}
}

func TestPlanOnAnInstalledLabChangesNothing(t *testing.T) {
	s, c, dir := newStore(t)
	before := `{"labName":"lab1","firstPlanAt":"2026-10-01T08:00:00Z","clusterCreatedAt":"2026-10-01T09:00:00Z"}`
	writeState(t, dir, before)
	c.t = c.t.Add(24 * time.Hour)
	if _, err := s.RecordPlan("lab1", false); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(statePath(dir))
	if err != nil || !bytes.Equal(after, []byte(before)) {
		t.Errorf("file changed on an installed lab: %s (%v)", after, err)
	}
}

func TestMarksAreSetOnceAndWritesAreAtomic(t *testing.T) {
	s, c, dir := newStore(t)
	if _, err := s.RecordPlan("lab1", true); err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(statePath(dir))
	if err != nil {
		t.Fatal(err)
	}

	c.t = c.t.Add(time.Hour)
	created := c.t
	if err := s.MarkClusterCreated("lab1"); err != nil {
		t.Fatal(err)
	}
	now, err := os.Stat(statePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(old, now) {
		t.Error("install-state.json rewritten in place, not replaced by rename")
	}
	c.t = c.t.Add(time.Hour)
	if err := s.MarkClusterCreated("lab1"); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(4 * time.Hour)
	installed := c.t
	if err := s.MarkInstalled("lab1"); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(time.Hour)
	if err := s.MarkInstalled("lab1"); err != nil {
		t.Fatal(err)
	}
	st, ok, err := s.Load()
	if err != nil || !ok {
		t.Fatalf("load: %v %v", ok, err)
	}
	if !st.ClusterCreatedAt.Equal(created) || !st.InstalledAt.Equal(installed) {
		t.Errorf("marks moved: %+v", st)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != stages.InstallStateFile {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("state directory holds %v, want only %s", names, stages.InstallStateFile)
	}

	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(statePath(dir)); !os.IsNotExist(err) {
		t.Errorf("install-state.json not removed: %v", err)
	}
	if _, ok, _ := s.Load(); ok {
		t.Error("state still loaded after Delete")
	}
	if err := s.Delete(); err != nil {
		t.Errorf("Delete without a file: %v", err)
	}
}

// rke2 answers the RKE2 presence probe. The probe is a read-only command that
// names rke2 and exits 0 when RKE2 is installed on the server.
func rke2(f *remotetest.Fake, host string, installed bool) {
	code := 1
	if installed {
		code = 0
	}
	f.On(host, `rke2`, remote.Result{ExitCode: code})
}

func TestFreshLabDetection(t *testing.T) {
	ctx := context.Background()
	f := &remotetest.Fake{}
	for _, h := range servers {
		rke2(f, h, false)
	}
	fresh, err := stages.LabIsFresh(ctx, f, servers)
	if err != nil || !fresh {
		t.Errorf("no RKE2 anywhere: fresh %v, %v", fresh, err)
	}
	rke2(f, servers[1], true)
	if fresh, err := stages.LabIsFresh(ctx, f, servers); err != nil || fresh {
		t.Errorf("RKE2 on one server: fresh %v, %v", fresh, err)
	}
	if len(f.Calls()) == 0 {
		t.Error("no server was probed")
	}
	if w := f.Writes(); len(w) != 0 {
		t.Errorf("fresh-lab detection wrote on a server: %+v", w)
	}

	u := (&remotetest.Fake{}).Unreachable(servers[2])
	if _, err := stages.LabIsFresh(ctx, u, servers); err == nil {
		t.Error("an unreachable server was taken as fresh")
	}
}
