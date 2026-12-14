// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"
)

func luaHealth(t testing.TB, a map[string]string, now int64, mutate ...func(map[string]any)) bool {
	ok, _ := luaHealthResult(t, a, now, mutate...)
	return ok
}
func luaHealthResult(t testing.TB, a map[string]string, now int64, mutate ...func(map[string]any)) (bool, string) {
	t.Helper()
	source, err := os.ReadFile("health.lua")
	if err != nil {
		t.Fatal(err)
	}
	cfg, data := kubeFixture(t)
	var obj map[string]any
	if err := json.Unmarshal(data[ClusterPath], &obj); err != nil {
		t.Fatal(err)
	}
	p, _, _ := fixture(t)
	hash, err := policyHash(p)
	if err != nil {
		t.Fatal(err)
	}
	annotations := cloneAnnotations(a)
	annotations["officina-sdv.github.io/readiness-policy"] = hash
	annotations["officina-sdv.github.io/readiness-store"] = cfg.Policy.Store
	annotations["officina-sdv.github.io/readiness-osds"] = "3"
	obj["metadata"].(map[string]any)["annotations"] = annotations
	for _, change := range mutate {
		change(obj)
	}
	l := lua.NewState(lua.Options{SkipOpenLibs: true})
	defer l.Close()
	for _, lib := range []struct {
		name string
		open lua.LGFunction
	}{{lua.LoadLibName, lua.OpenPackage}, {lua.BaseLibName, lua.OpenBase}, {lua.TabLibName, lua.OpenTable}} {
		if err := l.CallByParam(lua.P{Fn: l.NewFunction(lib.open), NRet: 0, Protect: true}, lua.LString(lib.name)); err != nil {
			t.Fatal(err)
		}
	}
	l.PreloadModule("os", func(l *lua.LState) int {
		m := l.NewTable()
		l.SetField(m, "time", l.NewFunction(func(l *lua.LState) int { l.Push(lua.LNumber(now)); return 1 }))
		l.Push(m)
		return 1
	})
	var convert func(any) lua.LValue
	convert = func(v any) lua.LValue {
		switch x := v.(type) {
		case string:
			return lua.LString(x)
		case float64:
			return lua.LNumber(x)
		case bool:
			return lua.LBool(x)
		case map[string]string:
			m := l.NewTable()
			for k, v := range x {
				m.RawSetString(k, lua.LString(v))
			}
			return m
		case map[string]any:
			m := l.NewTable()
			for k, v := range x {
				m.RawSetString(k, convert(v))
			}
			return m
		case []any:
			m := l.NewTable()
			for _, v := range x {
				m.Append(convert(v))
			}
			return m
		}
		return lua.LNil
	}
	l.SetGlobal("obj", convert(obj))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	l.SetContext(ctx)
	if err := l.DoString(string(source)); err != nil {
		t.Fatal(err)
	}
	result, ok := l.Get(-1).(*lua.LTable)
	if !ok {
		t.Fatal("missing health result")
	}
	return result.RawGetString("status") == lua.LString("Healthy"), result.RawGetString("message").String()
}

func TestScalarLuaParity(t *testing.T) {
	p, st, s := fixture(t)
	r, err := Observe(p, st, s)
	if err != nil {
		t.Fatal(err)
	}
	a, err := EncodeScalars(r)
	if err != nil {
		t.Fatal(err)
	}
	check := func(a map[string]string, now int64) {
		t.Helper()
		_, err := CheckScalars(p, st, a, time.Unix(now, 0))
		if got := luaHealth(t, a, now); got != (err == nil) {
			t.Fatalf("Go/Lua disagreement: lua=%v go=%v", got, err)
		}
	}
	check(a, 1003)
	check(a, 1055)
	check(a, 1001)
	for key := range a {
		b := cloneAnnotations(a)
		delete(b, key)
		check(b, 1003)
	}
	for _, tc := range []struct{ k, v string }{
		{"unknown", "x"}, {"version", "01"}, {"version", "NaN"}, {"startedAt", "2147483648"}, {"startedAt", "1e3"}, {"completedAt", "1000.5"}, {"facts-numUp", "2"}, {"facts-pgStates-0-name", "peering"}, {"facts-pools-0-size", "2"}, {"facts-pools-count", "65"}, {"facts-checks-0-name", "PG_DEGRADED"}, {"identity-clusterUID", "other"}, {"policyDigest", "other"}, {"facts-checks-0-muted", "1"}, {"facts-osds-0-id", "2"}, {"facts-checks-0-message", strings.Repeat("x", 65536)},
	} {
		b := cloneAnnotations(a)
		b[ScalarPrefix+tc.k] = tc.v
		check(b, 1003)
	}
	r.StartedAt = 2147483645
	r.CompletedAt = 2147483647
	a, err = EncodeScalars(r)
	if err != nil {
		t.Fatal(err)
	}
	check(a, 2147483647)
}

func TestLuaCurrentRookFindingsOverrideReceipt(t *testing.T) {
	p, st, s := fixture(t)
	r, err := Observe(p, st, s)
	if err != nil {
		t.Fatal(err)
	}
	a, err := EncodeScalars(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, details := range []any{nil, "malformed", map[string]any{}, map[string]any{"PG_DEGRADED": map[string]any{"severity": "HEALTH_WARN", "message": "degraded"}}, map[string]any{"AUTH_INSECURE_KEYS_ALLOWED": map[string]any{"severity": "HEALTH_WARN"}}} {
		if luaHealth(t, a, 1003, func(obj map[string]any) { obj["status"].(map[string]any)["ceph"].(map[string]any)["details"] = details }) {
			t.Fatalf("accepted current findings %v", details)
		}
	}
}

func TestScalarLuaBoundedPoolSeries(t *testing.T) {
	p, st, s := fixture(t)
	r, err := Observe(p, st, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{8, 16, 32, 64} {
		for len(r.Facts.Pools) < count {
			i := len(r.Facts.Pools)
			r.Facts.Pools = append(r.Facts.Pools, Pool{ID: int64(i + 1), Name: fmt.Sprintf("additional-%d", i), Type: 1, Size: 3, MinSize: 2})
		}
		r.Facts.NumPools = int64(count)
		a, err := EncodeScalars(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CheckScalars(p, st, a, time.Unix(1003, 0)); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if !luaHealth(t, a, 1003) {
			t.Fatal("bounded inventory refused")
		}
		t.Logf("pools=%d elapsed=%s", count, time.Since(started))
	}
}

func TestLuaRejectsMatchingMalformedIdentity(t *testing.T) {
	for _, variant := range []string{"zero generation", "malformed fsid", "uppercase fsid", "hyphen position"} {
		t.Run(variant, func(t *testing.T) {
			p, st, s := fixture(t)
			r, err := Observe(p, st, s)
			if err != nil {
				t.Fatal(err)
			}
			if variant == "zero generation" {
				r.Identity.Generation = 0
				st.Identity.Generation = 0
				st.ObservedGeneration = 0
			} else {
				bad := strings.Repeat("x", 36)
				if variant == "uppercase fsid" {
					bad = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
				}
				if variant == "hyphen position" {
					bad = "1111111-11111-4111-8111-111111111111"
				}
				r.Identity.FSID = bad
				r.Facts.FSID = bad
				st.Identity.FSID = bad
			}
			a, err := EncodeScalars(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CheckScalars(p, st, a, time.Unix(1003, 0)); err == nil {
				t.Fatal("Go accepted malformed identity")
			}
			if luaHealth(t, a, 1003, func(obj map[string]any) {
				obj["metadata"].(map[string]any)["generation"] = float64(st.Identity.Generation)
				status := obj["status"].(map[string]any)
				status["observedGeneration"] = float64(st.ObservedGeneration)
				status["ceph"].(map[string]any)["fsid"] = st.Identity.FSID
			}) {
				t.Fatal("Lua accepted matching malformed identity")
			}
		})
	}
}

func TestLuaHealthNamesAcceptedWarnings(t *testing.T) {
	p, st, s := fixture(t)
	r, err := Observe(p, st, s)
	if err != nil {
		t.Fatal(err)
	}
	a, err := EncodeScalars(r)
	if err != nil {
		t.Fatal(err)
	}
	ok, message := luaHealthResult(t, a, 1003)
	if !ok || !strings.Contains(message, "AUTH_INSECURE_KEYS_ALLOWED") {
		t.Fatalf("warning invisible: %s", message)
	}
}
