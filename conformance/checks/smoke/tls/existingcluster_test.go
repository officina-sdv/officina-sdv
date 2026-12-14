// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// recordingProber notes every handshake address.
type recordingProber struct {
	*fakeProber
	addrs []string
}

func (r *recordingProber) Handshake(ctx context.Context, addr, sni string, v uint16) (Handshake, error) {
	r.addrs = append(r.addrs, addr)
	return r.fakeProber.Handshake(ctx, addr, sni, v)
}

// kindLab is the lab of newLab as an existing cluster: no servers to reach
// over SSH or by address, and no api.<zone> name.
func kindLab(t *testing.T) (*lab, *recordingProber) {
	t.Helper()
	l := newLab(t)
	l.in.Servers = nil
	l.in.ExistingCluster = true
	return l, &recordingProber{fakeProber: l.probe}
}

func TestExistingClusterTLSParts(t *testing.T) {
	l, probe := kindLab(t)
	// api.<zone> is not served on an existing cluster.
	delete(l.probe.chains, "api.lab1.example.org:443")
	rep, err := Evaluate(context.Background(), l.in, l.cluster, probe)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	want := []checks.NotApplicablePart{
		{Part: "ssh", Reason: checks.ReasonExistingCluster},
		{Part: "api-by-address", Reason: checks.ReasonExistingCluster},
		{Part: "api-name", Reason: checks.ReasonExistingCluster},
	}
	if !reflect.DeepEqual(rep.Details["notApplicable"], want) {
		t.Errorf("notApplicable %v, want %v", rep.Details["notApplicable"], want)
	}
	for _, a := range probe.addrs {
		if strings.HasPrefix(a, "api.") || strings.HasSuffix(a, ":6443") {
			t.Errorf("probed %s on an existing cluster", a)
		}
	}
	for _, e := range rep.Details["endpoints"].([]Endpoint) {
		if strings.HasPrefix(e.Host, "api.") {
			t.Errorf("endpoint %s reported on an existing cluster", e.Host)
		}
	}
}

// The parts that apply still decide: a route certificate from a public
// root fails on an existing cluster too.
func TestExistingClusterRoutesStillChecked(t *testing.T) {
	l, probe := kindLab(t)
	delete(l.probe.chains, "api.lab1.example.org:443")
	l.probe.versions["harbor.lab1.example.org:443"][0x0301] = true // TLS 1.0 accepted
	rep, err := Evaluate(context.Background(), l.in, l.cluster, probe)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, want fail for TLS 1.0 on a route", rep.Verdict)
	}
}
