// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"encoding/json"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/audit"
)

// argoEvent is a Kubernetes Event as Argo CD creates it for an Application
// (the collector's kubernetes_events input passes the object as the record).
func argoEvent(reason, eventType, message string, at time.Time) map[string]any {
	ts := at.UTC().Format(time.RFC3339)
	return map[string]any{
		"metadata":       map[string]any{"name": "officina-smoke.1876", "namespace": "argocd", "uid": "4f6c"},
		"involvedObject": map[string]any{"kind": "Application", "name": "officina-smoke", "namespace": "argocd", "apiVersion": "argoproj.io/v1alpha1"},
		"reason":         reason,
		"type":           eventType,
		"message":        message,
		"firstTimestamp": ts,
		"lastTimestamp":  ts,
		"count":          1,
		"source":         map[string]any{"component": "ApplicationController"},
	}
}

func toLua(l *lua.LState, v any) lua.LValue {
	switch x := v.(type) {
	case string:
		return lua.LString(x)
	case int:
		return lua.LNumber(x)
	case map[string]any:
		m := l.NewTable()
		for k, v := range x {
			m.RawSetString(k, toLua(l, v))
		}
		return m
	}
	return lua.LNil
}

func fromLua(v lua.LValue) any {
	switch x := v.(type) {
	case lua.LString:
		return string(x)
	case lua.LNumber:
		return float64(x)
	case lua.LBool:
		return bool(x)
	case *lua.LTable:
		if x.MaxN() > 0 {
			var out []any
			for i := 1; i <= x.MaxN(); i++ {
				out = append(out, fromLua(x.RawGetInt(i)))
			}
			return out
		}
		out := map[string]any{}
		x.ForEach(func(k, v lua.LValue) { out[k.String()] = fromLua(v) })
		return out
	}
	return nil
}

// normaliseGitOps runs the collector's normalise.lua on one record of the
// GitOps tool's events and returns the stored NDJSON lines.
func normaliseGitOps(t *testing.T, record map[string]any) []byte {
	t.Helper()
	fb := anyMap(readYAML(t, "../../../../charts/platform/audit/values.yaml")["fluent-bit"])
	script, _ := anyMap(fb["luaScripts"])["normalise.lua"].(string)
	if script == "" {
		t.Fatal("the collector has no normalise.lua")
	}
	l := lua.NewState()
	defer l.Close()
	if err := l.DoString(script); err != nil {
		t.Fatal(err)
	}
	if err := l.CallByParam(lua.P{Fn: l.GetGlobal("normalise"), NRet: 3, Protect: true},
		lua.LString("audit.gitops"), lua.LNumber(0), toLua(l, record)); err != nil {
		t.Fatal(err)
	}
	code, out := l.Get(-3), l.Get(-1)
	if code.String() != "2" {
		return nil
	}
	var lines []byte
	for _, e := range fromLua(out).([]any) {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(append(lines, b...), '\n')
	}
	return lines
}

// Argo CD's sync of an Application reaches the audit bucket as the event
// smoke.audit searches for: the collector names every sync operation event
// the contract's gitops.sync, whoever started it (the controller for an
// operation set on the Application, as smoke.audit does; a user through
// the API server; an automated sync), with who, when and result.
func TestCollectorStoresArgoCDSyncsAsTheSmokeEvent(t *testing.T) {
	since := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	at := since.Add(20 * time.Second)
	var kind audit.Kind
	for _, k := range audit.Kinds("01RUN") {
		if k.Source == audit.SourceGitOps {
			kind = k
		}
	}
	cases := []struct {
		name, reason, eventType, message, who, result string
	}{
		{"operation completed", "OperationCompleted", "Normal", "Sync operation to 0a1b2c succeeded", "argocd", "success"},
		{"operation failed", "OperationCompleted", "Warning", "Sync operation to 0a1b2c failed: one or more objects failed to apply", "argocd", "failure"},
		{"user sync", "OperationStarted", "Normal", "jdoe initiated sync to HEAD (0a1b2c)", "jdoe", "success"},
		{"automated sync", "OperationStarted", "Normal", "Initiated automated sync to '0a1b2c'", "argocd", "success"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			evs := audit.ParseBatch(normaliseGitOps(t, argoEvent(c.reason, c.eventType, c.message, at)))
			if len(evs) != 1 {
				t.Fatalf("stored events %+v, want one", evs)
			}
			e := evs[0]
			if !e.Matches(kind, since) {
				t.Errorf("smoke.audit does not find the stored event %+v (searching %+v)", e, kind)
			}
			if e.What.Action != "gitops.sync" || e.Who.Username != c.who || e.Result != c.result || !e.Time.Equal(at) {
				t.Errorf("stored event %+v, want action gitops.sync by %s with result %s at %s", e, c.who, c.result, at)
			}
		})
	}
	// Other Application events keep their own action and are not taken for
	// a sync.
	evs := audit.ParseBatch(normaliseGitOps(t, argoEvent("ResourceUpdated", "Normal", "Updated sync status:  -> OutOfSync", at)))
	if len(evs) != 1 || evs[0].Matches(kind, since) {
		t.Errorf("a status update was stored as %+v", evs)
	}
}
