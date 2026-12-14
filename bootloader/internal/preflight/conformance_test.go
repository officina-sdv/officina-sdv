// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight_test

import (
	"strconv"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func labConformance(enabled string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "officina-gateway", Name: "lab-conformance"},
		Data:       map[string]string{"enabled": enabled},
	}
}

func conformanceChangedMessage(installed string) string {
	return "conformance.enabled: switching it on an installed lab needs a lab reset; restore the previous value (" +
		installed + "), or export the evidence and reset the lab with destroy to install with the new value"
}

// conformance.enabled is fixed at the first install: on an installed lab a
// different value is an apply blocker, like a change of the CA.
func TestConformanceSwitchChange(t *testing.T) {
	cases := []struct {
		name       string
		configured bool
		installed  string // "" for a fresh lab without the ConfigMap
		blocked    bool
	}{
		{"fresh lab, enabled", true, "", false},
		{"fresh lab, disabled", false, "", false},
		{"installed enabled, still enabled", true, "true", false},
		{"installed disabled, still disabled", false, "false", false},
		{"installed disabled, now enabled", true, "false", true},
		{"installed enabled, now disabled", false, "true", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			l.cfg.Conformance.Enabled = c.configured
			client := fake.NewClientset()
			if c.installed != "" {
				client = fake.NewClientset(labConformance(c.installed))
			}
			l.kube = client
			rep := l.run()
			b, blocked := blocker(rep, "conformance.changed")
			if blocked != c.blocked {
				t.Fatalf("conformance.changed %v, want %v (%+v)", blocked, c.blocked, rep.ApplyBlockers)
			}
			want := 0
			if c.blocked {
				want = 3
				if b.Reason != conformanceChangedMessage(c.installed) {
					t.Errorf("reason %q, want %q", b.Reason, conformanceChangedMessage(c.installed))
				}
			}
			if rep.ExitCode() != want {
				t.Errorf("exit %d, want %d", rep.ExitCode(), want)
			}
			for _, a := range client.Actions() {
				if a.GetVerb() != "get" && a.GetVerb() != "list" && a.GetVerb() != "watch" {
					t.Errorf("Kubernetes write: %s %s", a.GetVerb(), a.GetResource().Resource)
				}
			}
		})
	}
}

// A value the deployer did not write is not trusted silently: plan cannot
// tell which switch the lab was installed with, so it blocks too.
func TestConformanceSwitchUnreadableValue(t *testing.T) {
	l := newLab(t)
	l.kube = fake.NewClientset(labConformance("maybe"))
	rep := l.run()
	b, blocked := blocker(rep, "conformance.changed")
	if !blocked || rep.ExitCode() != 3 {
		t.Fatalf("an unreadable recorded value is not a blocker: %+v", rep.ApplyBlockers)
	}
	if want := conformanceChangedMessage(strconv.Quote("maybe")); b.Reason != want {
		t.Errorf("reason %q, want %q", b.Reason, want)
	}
}
