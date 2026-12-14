// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// These are synthetic examples of the supported wire format, not captured lab state.
func fixture(t testing.TB) (Policy, State, Sample) {
	t.Helper()
	p := Policy{DesiredDevices: []Device{{"node-a", "/dev/loop1"}, {"node-b", "/dev/loop1"}, {"node-c", "/dev/loop1"}}, Enabled: true, Profile: "small", Conformance: true, ExistingCluster: true, Store: "officina", ExpectedOSDs: []int{0, 1, 2}, GitRevision: strings.Repeat("a", 40), ProducerDigest: "sha256:" + strings.Repeat("b", 64)}
	st := State{Identity: Identity{ClusterUID: "cluster-one", Generation: 1, FSID: "11111111-1111-4111-8111-111111111111", StoreUID: "store-one", StoreGeneration: 1}, Ready: true, StoreReady: true, ObservedGeneration: 1, StoreObservedGeneration: 1}
	pools := []any{}
	for i, n := range []string{".rgw.root", "officina.rgw.control", "officina.rgw.meta", "officina.rgw.log", "officina.rgw.buckets.index", "officina.rgw.buckets.non-ec", "officina.rgw.otp", "officina.rgw.buckets.data"} {
		pools = append(pools, map[string]any{"pool": i + 1, "pool_name": n, "type": 1, "size": 3, "min_size": 2})
	}
	m := map[string]any{"fsid": st.Identity.FSID, "epoch": 17, "pools": pools, "osds": []any{map[string]any{"osd": 0, "up": 1, "in": 1}, map[string]any{"osd": 1, "up": 1, "in": 1}, map[string]any{"osd": 2, "up": 1, "in": 1}}}
	status := map[string]any{"fsid": st.Identity.FSID, "health": map[string]any{"status": "HEALTH_WARN", "checks": map[string]any{"AUTH_INSECURE_KEYS_ALLOWED": map[string]any{"severity": "HEALTH_WARN", "summary": map[string]any{"message": "synthetic warning"}, "muted": false}}, "mutes": []any{}}, "osdmap": map[string]any{"epoch": 17, "num_osds": 3, "num_up_osds": 3, "num_in_osds": 3}, "pgmap": map[string]any{"num_pgs": 32, "num_pools": 8, "pgs_by_state": []any{map[string]any{"state_name": "active+clean", "count": 32}}}}
	return p, st, Sample{StartedAt: 1000, CompletedAt: 1002, Before: encode(t, m), Status: encode(t, status), After: encode(t, m)}
}
func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func edit(t testing.TB, b []byte, path []string, v any) []byte {
	t.Helper()
	var obj map[string]any
	if e := json.Unmarshal(b, &obj); e != nil {
		t.Fatal(e)
	}
	m := obj
	for _, k := range path[:len(path)-1] {
		m = m[k].(map[string]any)
	}
	if v == nil {
		delete(m, path[len(path)-1])
	} else {
		m[path[len(path)-1]] = v
	}
	return encode(t, obj)
}
func TestReadinessReceipt(t *testing.T) {
	p, st, s := fixture(t)
	r, e := Observe(p, st, s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Encode(r)
	if e != nil {
		t.Fatal(e)
	}
	got, e := Check(p, st, b, time.Unix(1003, 0))
	if e != nil {
		t.Fatal(e)
	}
	if len(got.Warnings) != 1 || got.Warnings[0] != "AUTH_INSECURE_KEYS_ALLOWED" {
		t.Fatalf("warnings lost: %+v", got)
	}
	for _, age := range []int64{1055, 1060, 999} {
		if _, e := Check(p, st, b, time.Unix(age, 0)); e == nil {
			t.Errorf("accepted time %d", age)
		}
	}
}
func TestReadinessRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Policy, *State, *Sample)
	}{
		{"disabled", func(p *Policy, _ *State, _ *Sample) { p.Enabled = false }},
		{"work profile", func(p *Policy, _ *State, _ *Sample) { p.Profile = "minimum" }},
		{"no conformance", func(p *Policy, _ *State, _ *Sample) { p.Conformance = false }},
		{"no local cluster", func(p *Policy, _ *State, _ *Sample) { p.ExistingCluster = false }},
		{"no expected ids", func(p *Policy, _ *State, _ *Sample) { p.ExpectedOSDs = nil }},
		{"duplicate expected ids", func(p *Policy, _ *State, _ *Sample) { p.ExpectedOSDs = []int{0, 0, 2} }},
		{"wrong member", func(p *Policy, _ *State, _ *Sample) { p.ExpectedOSDs = []int{0, 1, 3} }},
		{"missing revision", func(p *Policy, _ *State, _ *Sample) { p.GitRevision = "" }},
		{"missing digest", func(p *Policy, _ *State, _ *Sample) { p.ProducerDigest = "" }},
		{"not ready", func(_ *Policy, st *State, _ *Sample) { st.Ready = false }},
		{"rgw not ready", func(_ *Policy, st *State, _ *Sample) { st.StoreReady = false }},
		{"unobserved generation", func(_ *Policy, st *State, _ *Sample) { st.ObservedGeneration = 0 }},
		{"unobserved store", func(_ *Policy, st *State, _ *Sample) { st.StoreObservedGeneration = 0 }},
		{"missing uid", func(_ *Policy, st *State, _ *Sample) { st.Identity.ClusterUID = "" }},
		{"wrong fsid", func(_ *Policy, st *State, _ *Sample) { st.Identity.FSID = "22222222-2222-4222-8222-222222222222" }},
		{"deadline", func(_ *Policy, _ *State, s *Sample) { s.CompletedAt = 1011 }},
		{"clock reversal", func(_ *Policy, _ *State, s *Sample) { s.CompletedAt = 999 }},
		{"epoch change", func(_ *Policy, _ *State, s *Sample) { s.After = edit(t, s.After, []string{"epoch"}, 18) }},
		{"missing checks", func(_ *Policy, _ *State, s *Sample) { s.Status = edit(t, s.Status, []string{"health", "checks"}, nil) }},
		{"empty warnings", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"health", "checks"}, map[string]any{})
		}},
		{"additional check", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"health", "checks", "OSD_DOWN"}, map[string]any{"severity": "HEALTH_WARN", "summary": map[string]any{"message": "down"}, "muted": false})
		}},
		{"wrong severity", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"health", "checks", "AUTH_INSECURE_KEYS_ALLOWED", "severity"}, "HEALTH_ERR")
		}},
		{"muted warning", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"health", "checks", "AUTH_INSECURE_KEYS_ALLOWED", "muted"}, true)
		}},
		{"mutes", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"health", "mutes"}, []any{map[string]any{"code": "OSD_DOWN"}})
		}},
		{"missing mutes", func(_ *Policy, _ *State, s *Sample) { s.Status = edit(t, s.Status, []string{"health", "mutes"}, nil) }},
		{"osd unavailable", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"osdmap", "num_up_osds"}, 2)
		}},
		{"osd missing", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"osdmap", "num_in_osds"}, nil)
		}},
		{"inactive before stuck", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"pgmap", "pgs_by_state"}, []any{map[string]any{"state_name": "peering", "count": 32}})
		}},
		{"extra pg token", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"pgmap", "pgs_by_state"}, []any{map[string]any{"state_name": "active+clean+scrubbing", "count": 32}})
		}},
		{"pg sum", func(_ *Policy, _ *State, s *Sample) { s.Status = edit(t, s.Status, []string{"pgmap", "num_pgs"}, 33) }},
		{"zero pg", func(_ *Policy, _ *State, s *Sample) { s.Status = edit(t, s.Status, []string{"pgmap", "num_pgs"}, 0) }},
		{"pool count", func(_ *Policy, _ *State, s *Sample) { s.Status = edit(t, s.Status, []string{"pgmap", "num_pools"}, 9) }},
		{"unknown health", func(_ *Policy, _ *State, s *Sample) {
			s.Status = edit(t, s.Status, []string{"health", "status"}, "UNKNOWN")
		}},
		{"duplicate json", func(_ *Policy, _ *State, s *Sample) { s.Status = []byte(`{"fsid":"first","fsid":"second"}`) }},
		{"trailing json", func(_ *Policy, _ *State, s *Sample) { s.Status = append(s.Status, []byte(` {}`)...) }},
		{"too large", func(_ *Policy, _ *State, s *Sample) { s.Status = []byte(strings.Repeat(" ", MaxOutputBytes+1)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, st, s := fixture(t)
			tc.mutate(&p, &st, &s)
			if _, e := Observe(p, st, s); e == nil {
				t.Fatal("accepted invalid observation")
			}
		})
	}
}
func TestReceiptIdentityAndTampering(t *testing.T) {
	for _, name := range []string{"cluster uid", "generation", "store uid", "store generation", "fsid", "policy", "image", "revision", "forged clean", "extra field", "truncated", "oversized"} {
		t.Run(name, func(t *testing.T) {
			p, st, s := fixture(t)
			r, e := Observe(p, st, s)
			if e != nil {
				t.Fatal(e)
			}
			b, e := Encode(r)
			if e != nil {
				t.Fatal(e)
			}
			switch name {
			case "cluster uid":
				st.Identity.ClusterUID = "other"
			case "generation":
				st.Identity.Generation++
			case "store uid":
				st.Identity.StoreUID = "other"
			case "store generation":
				st.Identity.StoreGeneration++
			case "fsid":
				st.Identity.FSID = "other"
			case "policy":
				p.Store = "other"
			case "image":
				p.ProducerDigest = "sha256:" + strings.Repeat("c", 64)
			case "revision":
				p.GitRevision = strings.Repeat("d", 40)
			case "forged clean":
				b = edit(t, b, []string{"facts", "numPGs"}, 0)
			case "extra field":
				b = edit(t, b, []string{"ready"}, true)
			case "truncated":
				b = b[:len(b)-2]
			case "oversized":
				b = []byte(strings.Repeat(" ", MaxReceiptBytes+1))
			}
			if _, e := Check(p, st, b, time.Unix(1003, 0)); e == nil {
				t.Fatal("accepted invalid receipt")
			}
		})
	}
}
func TestHealthVariants(t *testing.T) {
	for _, code := range []string{"AUTH_INSECURE_KEYS_ALLOWED", "AUTH_INSECURE_KEYS_CREATABLE", "both", "ok"} {
		t.Run(code, func(t *testing.T) {
			p, st, s := fixture(t)
			checks := map[string]any{}
			for _, n := range []string{"AUTH_INSECURE_KEYS_ALLOWED", "AUTH_INSECURE_KEYS_CREATABLE"} {
				if code == n || code == "both" {
					checks[n] = map[string]any{"severity": "HEALTH_WARN", "summary": map[string]any{"message": "synthetic"}, "muted": false}
				}
			}
			s.Status = edit(t, s.Status, []string{"health", "checks"}, checks)
			if code == "ok" {
				s.Status = edit(t, s.Status, []string{"health", "status"}, "HEALTH_OK")
			}
			r, e := Observe(p, st, s)
			if e != nil {
				t.Fatal(e)
			}
			b, e := Encode(r)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := Check(p, st, b, time.Unix(1003, 0)); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func FuzzReceiptRefusal(f *testing.F) {
	p, st, s := fixture(f)
	r, e := Observe(p, st, s)
	if e != nil {
		f.Fatal(e)
	}
	b, e := Encode(r)
	if e != nil {
		f.Fatal(e)
	}
	f.Add(b)
	f.Add([]byte(`{"ready":true}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := Check(p, st, data, time.Unix(1003, 0)); err == nil {
			var receipt Receipt
			if err := json.Unmarshal(data, &receipt); err != nil {
				t.Fatal(err)
			}
			if _, err := Check(p, st, data, time.Unix(receipt.StartedAt+MaxAgeSeconds-ClockErrorSeconds, 0)); err == nil {
				t.Fatal("expired receipt accepted")
			}
		}
	})
}

func TestReceiptRequiresEveryFact(t *testing.T) {
	p, st, s := fixture(t)
	r, err := Observe(p, st, s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	facts := raw["facts"].(map[string]any)
	checks := facts["checks"].([]any)
	delete(checks[0].(map[string]any), "muted")
	if _, err := Check(p, st, encode(t, raw), time.Unix(1003, 0)); err == nil {
		t.Fatal("missing muted fact accepted")
	}
}

func TestPoolAndMapRefusals(t *testing.T) {
	for _, variant := range []string{"size", "min_size", "type", "missing pool", "duplicate pool", "duplicate osd", "down osd", "out osd", "wrong fsid", "missing epoch", "fractional epoch", "oversized pools", "oversized osds"} {
		t.Run(variant, func(t *testing.T) {
			p, st, s := fixture(t)
			var m map[string]any
			if e := json.Unmarshal(s.Before, &m); e != nil {
				t.Fatal(e)
			}
			pools := m["pools"].([]any)
			osds := m["osds"].([]any)
			switch variant {
			case "size":
				pools[0].(map[string]any)["size"] = 2
			case "min_size":
				pools[0].(map[string]any)["min_size"] = 1
			case "type":
				pools[0].(map[string]any)["type"] = 3
			case "missing pool":
				pools[0].(map[string]any)["pool_name"] = "unrelated"
			case "duplicate pool":
				pools[1] = pools[0]
			case "duplicate osd":
				osds[1] = osds[0]
			case "down osd":
				osds[0].(map[string]any)["up"] = 0
			case "out osd":
				osds[0].(map[string]any)["in"] = 0
			case "wrong fsid":
				m["fsid"] = "other"
			case "missing epoch":
				delete(m, "epoch")
			case "fractional epoch":
				m["epoch"] = 17.5
			case "oversized pools":
				for len(pools) <= MaxEntries {
					pools = append(pools, pools[0])
				}
				m["pools"] = pools
			case "oversized osds":
				for len(osds) <= MaxOSDs {
					osds = append(osds, osds[0])
				}
				m["osds"] = osds
			}
			s.Before = encode(t, m)
			s.After = s.Before
			if _, e := Observe(p, st, s); e == nil {
				t.Fatal("accepted invalid pool/OSD map")
			}
		})
	}
}

func FuzzObservationParsing(f *testing.F) {
	p, st, s := fixture(f)
	f.Add(s.Status)
	f.Add([]byte(`{"health":{"checks":null}}`))
	f.Add([]byte(`{"a":{"x":1,"x":2}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		s.Status = data
		r, e := Observe(p, st, s)
		if e != nil {
			return
		}
		b, e := Encode(r)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := Check(p, st, b, time.Unix(1003, 0)); e != nil {
			t.Fatalf("observer emitted rejected receipt: %v", e)
		}
	})
}

func BenchmarkObservationSizes(b *testing.B) {
	for _, size := range []int{1024, 16 * 1024, 256 * 1024, MaxOutputBytes - 4096} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			p, st, s := fixture(b)
			s.Status = edit(b, s.Status, []string{"unusedField"}, strings.Repeat("x", size))
			b.SetBytes(int64(len(s.Status)))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, e := Observe(p, st, s); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
