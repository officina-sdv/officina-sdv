// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight_test

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
)

func labProfile(profile, target string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "officina-gateway", Name: "lab-profile"},
		Data:       map[string]string{"profile": profile, "target": target},
	}
}

// installedMarker is ConfigMap officina-gateway/lab-ca, which stage 2 of
// every installed lab writes.
func installedMarker() *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "officina-gateway", Name: "lab-ca"},
		Data:       map[string]string{"certificateSha256": "sha256:x", "publicKeySha256": "sha256:y"},
	}
}

func profileChangedMessage(installed string) string {
	return "profile: switching it on an installed lab needs a lab reset; restore the previous value (" +
		installed + "), or export the evidence and reset the lab with destroy to install with the new value"
}

// profile is fixed at the first install: on an installed lab a different
// value is an apply blocker, like a change of the conformance switch.
func TestProfileChange(t *testing.T) {
	cases := []struct {
		name       string
		configured string
		cluster    []runtime.Object // nil: a fresh lab without a cluster
		installed  string           // the value in the message
		blocked    bool
	}{
		{"fresh lab", "small", nil, "", false},
		{"cluster without any record (existing cluster before its install)", "small", []runtime.Object{}, "", false},
		{"installed small, still small", "small", []runtime.Object{installedMarker(), labProfile("small", "servers")}, "", false},
		{"installed reference, still reference", "reference", []runtime.Object{installedMarker(), labProfile("reference", "servers")}, "", false},
		{"installed small, now minimum", "minimum", []runtime.Object{installedMarker(), labProfile("small", "servers")}, "small", true},
		{"installed minimum, now reference", "reference", []runtime.Object{installedMarker(), labProfile("minimum", "servers")}, "minimum", true},
		// Installed before the profile existed: it counts as minimum.
		{"installed without the record, minimum", "minimum", []runtime.Object{installedMarker()}, "", false},
		{"installed without the record, now small", "small", []runtime.Object{installedMarker()}, "minimum", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			l.cfg.Profile = c.configured
			l.profile = loadProfile(t, c.configured)
			if c.configured == "small" {
				l.cfg.Conformance.Enabled = true
			}
			var client *fake.Clientset
			if c.cluster != nil {
				client = fake.NewClientset(c.cluster...)
				l.kube = client
			}
			if c.configured != "minimum" && c.configured != "reference" {
				// The small profile's minimums: give the servers enough.
				for _, s := range servers {
					l.facts[s.host] = goodFacts()
				}
			}
			rep := l.run()
			b, blocked := blocker(rep, preflight.NameProfileChanged)
			if blocked != c.blocked {
				t.Fatalf("profile.changed %v, want %v (%+v)", blocked, c.blocked, rep.ApplyBlockers)
			}
			if c.blocked {
				if b.Reason != profileChangedMessage(c.installed) || preflight.ProfileChangedMessage(c.installed) != b.Reason {
					t.Errorf("reason %q, want %q", b.Reason, profileChangedMessage(c.installed))
				}
				if rep.ExitCode() != 3 {
					t.Errorf("exit %d, want 3", rep.ExitCode())
				}
			}
			if client != nil {
				for _, a := range client.Actions() {
					if a.GetVerb() != "get" && a.GetVerb() != "list" && a.GetVerb() != "watch" {
						t.Errorf("Kubernetes write: %s %s", a.GetVerb(), a.GetResource().Resource)
					}
				}
			}
		})
	}
	if preflight.NameProfileChanged != "profile.changed" || preflight.LabProfileName != "lab-profile" ||
		preflight.LabProfileNamespace != "officina-gateway" {
		t.Errorf("names %q %s/%s", preflight.NameProfileChanged, preflight.LabProfileNamespace, preflight.LabProfileName)
	}
}

// A recorded value that is not a profile is not trusted silently.
func TestProfileChangeUnreadableValue(t *testing.T) {
	l := newLab(t)
	l.kube = fake.NewClientset(installedMarker(), labProfile("huge", "servers"))
	rep := l.run()
	b, blocked := blocker(rep, preflight.NameProfileChanged)
	if !blocked || rep.ExitCode() != 3 {
		t.Fatalf("an unreadable recorded profile is not a blocker: %+v", rep.ApplyBlockers)
	}
	if want := profileChangedMessage(`"huge"`); b.Reason != want {
		t.Errorf("reason %q, want %q", b.Reason, want)
	}
}
