// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephnodeloss

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// simLab models a three-replica store: writable with two servers up.
type simLab struct {
	up        map[string]bool
	objects   map[string]string
	loses     bool // a broken store that loses an object
	writesAll bool // a broken store that accepts writes without quorum
	healthy   bool
}

func newSim() *simLab {
	return &simLab{up: map[string]bool{"node1": true, "node2": true, "node3": true},
		objects: map[string]string{"officina-evidence/records/a.json@v1": "e1"}, healthy: true}
}

func (l *simLab) Servers() []string             { return []string{"node1", "node2", "node3"} }
func (l *simLab) Prepare(context.Context) error { return nil }
func (l *simLab) Checksums(context.Context) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range l.objects {
		out[k] = v
	}
	return out, nil
}
func (l *simLab) Write(_ context.Context, key string) error {
	n := 0
	for _, u := range l.up {
		if u {
			n++
		}
	}
	if n < 2 && !l.writesAll {
		return errors.New("write timed out")
	}
	l.objects["officina-evidence/"+key+"@v"] = "new"
	return nil
}
func (l *simLab) PowerOff(_ context.Context, s string) error { l.up[s] = false; return nil }
func (l *simLab) PowerOn(_ context.Context, s string) error {
	l.up[s] = true
	if l.loses {
		delete(l.objects, "officina-evidence/records/a.json@v1")
	}
	return nil
}
func (l *simLab) WaitCephOK(context.Context, time.Duration) (bool, error) { return l.healthy, nil }

func TestNodeLossPasses(t *testing.T) {
	l := newSim()
	rep, err := Evaluate(context.Background(), l, "01M6")
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	for s, u := range l.up {
		if !u {
			t.Errorf("%s left stopped", s)
		}
	}
}

func TestNodeLossFailures(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*simLab)
		want   string
	}{
		"object lost":      {func(l *simLab) { l.loses = true }, "is lost"},
		"no quorum writes": {func(l *simLab) { l.writesAll = true }, "writes must block"},
		"not healthy":      {func(l *simLab) { l.healthy = false }, "HEALTH_OK"},
	} {
		l := newSim()
		c.change(l)
		rep, err := Evaluate(context.Background(), l, "01M6")
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
