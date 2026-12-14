// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package nosecretleak

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

type fakeSource struct {
	echo         bool   // the deployer prints the canary
	leakPlace    string // a place holding the canary
	shareOn      string // a place holding a share
	firstInstall bool
	adminLeft    bool
	handover     bool
	warnAlways   bool
}

func (f *fakeSource) RunWithCanary(_ context.Context, canary string, args ...string) (labkit.DeployerResult, error) {
	var out []byte
	if f.echo {
		out = []byte("loaded " + canary)
	}
	if args[0] == "plan" && len(args) > 1 {
		w := []confkit.Named{}
		if f.handover || f.warnAlways {
			w = append(w, confkit.Named{Name: "handover.present", Message: "hand-over file /var/lib/officina-bootloader/handover/recovery-shares-01M6.txt is still on the state volume"})
		}
		return labkit.DeployerResult{Stdout: mustJSON(map[string]any{"warnings": w})}, nil
	}
	return labkit.DeployerResult{Stdout: out}, nil
}

func mustJSON(v any) []byte { return confkittest.JSON(v) }

func (f *fakeSource) Search(_ context.Context, places []string, needles []string, _ bool) (map[string][]string, error) {
	out := map[string][]string{}
	for _, p := range places {
		if p == f.leakPlace && strings.HasPrefix(needles[0], "officina-canary-") || p == f.shareOn && !strings.HasPrefix(needles[0], "officina-canary-") {
			out[p] = needles[:1]
		}
	}
	return out, nil
}
func (f *fakeSource) HandoverSecrets() ([]string, error) {
	if !f.firstInstall {
		return nil, nil
	}
	return []string{"unseal-key:1:AAAA", "recovery:1:BBBB", "TempPass-123"}, nil
}
func (f *fakeSource) FirstAdminExists(context.Context) (bool, error) { return f.adminLeft, nil }
func (f *fakeSource) MoveHandoverAway() (func() error, error) {
	f.handover = false
	return func() error { f.handover = true; return nil }, nil
}

func TestNoLeakPasses(t *testing.T) {
	for _, first := range []bool{false, true} {
		f := &fakeSource{firstInstall: first, handover: first}
		rep, err := Evaluate(context.Background(), f, NewCanary())
		if err != nil || rep.Verdict != checks.Pass {
			t.Fatalf("first install %t: verdict %s, err %v: %v", first, rep.Verdict, err, rep.Observations)
		}
		if first && !f.handover {
			t.Error("the hand-over file was not restored")
		}
	}
}

func TestLeakFailures(t *testing.T) {
	for name, c := range map[string]struct {
		f    *fakeSource
		want string
	}{
		"echoed":          {&fakeSource{echo: true}, "canary appears in the deployer output"},
		"state":           {&fakeSource{leakPlace: PlaceTofuState}, "canary appears in the OpenTofu state"},
		"share on server": {&fakeSource{firstInstall: true, handover: true, shareOn: PlaceServers}, "hand-over material appears in the lab servers"},
		"admin left":      {&fakeSource{firstInstall: true, handover: true, adminLeft: true}, "first-admin still exists"},
		"warning stays":   {&fakeSource{firstInstall: true, handover: true, warnAlways: true}, "still warns"},
		"no warning":      {&fakeSource{firstInstall: true}, "does not warn"},
	} {
		rep, err := Evaluate(context.Background(), c.f, NewCanary())
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func TestLocalSearches(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"install-state.json", "handover/recovery-shares-01M6.txt", "pending-upload/x.json"} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		body := "{}"
		if strings.HasPrefix(f, "handover/") {
			body = "== unseal-key shares ==\nunseal-key:1:AAAA\n== recovery shares ==\nrecovery:1:BBBB\none-time password: TempPass-123\n"
		}
		if f == "pending-upload/x.json" {
			body = `{"leak":"recovery:1:BBBB"}`
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &LabSource{Lab: &confkit.Lab{Deployer: &labkit.ContainerDeployer{StateDir: dir}}}
	secrets, err := s.HandoverSecrets()
	sort.Strings(secrets)
	if err != nil || strings.Join(secrets, ",") != "TempPass-123,recovery:1:BBBB,unseal-key:1:AAAA" {
		t.Errorf("secrets %v, err %v", secrets, err)
	}
	found, err := s.Search(context.Background(), []string{PlaceStateVolume}, secrets, true)
	if err != nil || len(found[PlaceStateVolume]) != 1 || found[PlaceStateVolume][0] != "recovery:1:BBBB" {
		t.Errorf("found %v, err %v", found, err)
	}
	// Without the removable medium the documented move does not run.
	medium := handoverMedium
	defer func() { handoverMedium = medium }()
	handoverMedium = filepath.Join(t.TempDir(), "absent")
	var ue *checks.UnreachableError
	if _, err := s.RunDocumented(context.Background(), FormMoveHandover, confkit.DocsInput{}); !errors.As(err, &ue) {
		t.Errorf("move without the medium: %v, want unreachable", err)
	}
	// What the move put on the medium goes back to the state volume.
	handoverMedium = t.TempDir()
	if err := os.Rename(filepath.Join(dir, "handover", "recovery-shares-01M6.txt"), filepath.Join(handoverMedium, "recovery-shares-01M6.txt")); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreHandover(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "handover", "recovery-shares-01M6.txt")); err != nil {
		t.Error("hand-over file not restored")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
