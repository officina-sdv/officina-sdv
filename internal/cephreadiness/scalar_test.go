// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestScalarReceipt(t *testing.T) {
	p, st, sample := fixture(t)
	r, err := Observe(p, st, sample)
	if err != nil {
		t.Fatal(err)
	}
	a, err := EncodeScalars(r)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeScalars(a)
	if err != nil || !reflect.DeepEqual(decoded, r) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := CheckScalars(p, st, a, time.Unix(1003, 0)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ key, value string }{
		{"unknown", "x"}, {"version", "01"}, {"version", "1.0"}, {"version", "NaN"}, {"version", "inf"}, {"version", "-1"}, {"startedAt", "2147483648"}, {"startedAt", "1e3"}, {"startedAt", " 1000"}, {"facts-osds-count", "17"}, {"facts-pools-count", "65"}, {"facts-checks-count", "65"}, {"facts-checks-0-muted", "false"}, {"facts-checks-0-message", strings.Repeat("x", MaxReceiptBytes)},
	} {
		t.Run(tc.key+tc.value[:min(len(tc.value), 12)], func(t *testing.T) {
			b := cloneAnnotations(a)
			b[ScalarPrefix+tc.key] = tc.value
			if _, err := CheckScalars(p, st, b, time.Unix(1003, 0)); err == nil {
				t.Fatal("accepted malformed scalar")
			}
		})
	}
	for key := range a {
		b := cloneAnnotations(a)
		delete(b, key)
		if _, err := CheckScalars(p, st, b, time.Unix(1003, 0)); err == nil {
			t.Fatalf("accepted missing %s", key)
		}
	}
	b := cloneAnnotations(a)
	b["example.test/unowned"] = "retained"
	if _, err := DecodeScalars(b); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckScalars(p, st, a, time.Unix(1055, 0)); err == nil {
		t.Fatal("accepted expired scalars")
	}
	st.Identity.ClusterUID = "replacement"
	if _, err := CheckScalars(p, st, a, time.Unix(1003, 0)); err == nil {
		t.Fatal("accepted foreign scalars")
	}
}

func cloneAnnotations(a map[string]string) map[string]string {
	b := map[string]string{}
	for k, v := range a {
		b[k] = v
	}
	return b
}

func TestScalarBounds(t *testing.T) {
	p, st, s := fixture(t)
	r, err := Observe(p, st, s)
	if err != nil {
		t.Fatal(err)
	}
	r.StartedAt = 2147483647
	r.CompletedAt = 2147483647
	a, err := EncodeScalars(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeScalars(a); err != nil {
		t.Fatal(err)
	}
	r.CompletedAt++
	if _, err := EncodeScalars(r); err == nil {
		t.Fatal("encoded overflowing time")
	}
	a = map[string]string{}
	for i := 0; i < 513; i++ {
		a[ScalarPrefix+strings.Repeat("x", i+1)] = "0"
	}
	if _, err := DecodeScalars(a); err == nil {
		t.Fatal("accepted too many owned keys")
	}
}

func TestStableDesiredPolicy(t *testing.T) {
	p, _, _ := fixture(t)
	p.DesiredDevices = []Device{{"node-a", "/dev/loop1"}, {"node-b", "/dev/loop1"}, {"node-c", "/dev/loop1"}}
	first, err := policyHash(p)
	if err != nil {
		t.Fatal(err)
	}
	p.ExpectedOSDs = []int{7, 8, 9}
	second, err := policyHash(p)
	if err != nil || first != second {
		t.Fatal("dynamic OSD assignment changed desired policy")
	}
	p.DesiredDevices[0], p.DesiredDevices[2] = p.DesiredDevices[2], p.DesiredDevices[0]
	second, err = policyHash(p)
	if err != nil || first != second {
		t.Fatal("desired order changed policy")
	}
	p.DesiredDevices[0].Device = "/dev/other"
	second, err = policyHash(p)
	if err != nil || first == second {
		t.Fatal("desired device not bound")
	}
	p.DesiredDevices[0] = p.DesiredDevices[1]
	if _, err = policyHash(p); err == nil {
		t.Fatal("duplicate desired node accepted")
	}
}

func TestDesiredMetadataWithoutObservedMembership(t *testing.T) {
	cfg, _ := kubeFixture(t)
	cfg.Policy.ExpectedOSDs = nil
	metadata, err := DesiredMetadata(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, st, s := fixture(t)
	want, err := policyHash(p)
	if err != nil {
		t.Fatal(err)
	}
	if metadata["officina-sdv.github.io/readiness-policy"] != want || metadata["officina-sdv.github.io/readiness-osds"] != "3" {
		t.Fatal("incorrect desired metadata")
	}
	if _, err := Observe(cfg.Policy, st, s); err == nil {
		t.Fatal("metadata accepted absent OSD membership")
	}
	cfg.Policy.Enabled = false
	if _, err := DesiredMetadata(cfg); err == nil {
		t.Fatal("disabled policy supplied metadata")
	}
}
