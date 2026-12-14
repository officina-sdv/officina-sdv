// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package restartall

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
)

type fakeSource struct {
	mu        sync.Mutex
	cycled    map[string]int
	smokeFail int // cycle whose smoke fails
	sealed    int // cycle after which OpenBao stays sealed
	cycle     int
}

func (f *fakeSource) Servers() []string { return []string{"node1", "node2", "node3"} }
func (f *fakeSource) PowerCycle(_ context.Context, s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cycled[s]++
	return nil
}
func (f *fakeSource) WaitSmoke(context.Context, time.Duration) (bool, error) {
	f.cycle++
	return f.cycle != f.smokeFail, nil
}
func (f *fakeSource) Health(context.Context) (confkit.Health, error) {
	return confkit.Health{OpenBaoUnsealed: f.cycle != f.sealed, AppsHealthy: true, CephHealth: "HEALTH_OK"}, nil
}

func TestThreeRecoveriesPass(t *testing.T) {
	f := &fakeSource{cycled: map[string]int{}}
	rep, err := Evaluate(context.Background(), f)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	for _, s := range f.Servers() {
		if f.cycled[s] != Cycles {
			t.Errorf("%s cycled %d times", s, f.cycled[s])
		}
	}
}

func TestRecoveryFailures(t *testing.T) {
	for name, f := range map[string]*fakeSource{
		"smoke fails":    {cycled: map[string]int{}, smokeFail: 2},
		"openbao sealed": {cycled: map[string]int{}, sealed: 3},
	} {
		rep, err := Evaluate(context.Background(), f)
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "cycle") {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func TestHealthHelpers(t *testing.T) {
	if s, err := confkit.ParseSealStatus([]byte(`{"sealed":false,"version":"2.7.2"}`)); err != nil || s {
		t.Errorf("unsealed: %t %v", s, err)
	}
	if s, err := confkit.ParseSealStatus([]byte(`{}`)); err == nil || !s {
		t.Errorf("no status: %t %v", s, err)
	}
	if (confkit.Health{OpenBaoUnsealed: true, AppsHealthy: true, CephHealth: "HEALTH_WARN"}).OK() {
		t.Error("HEALTH_WARN counted as recovered")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
