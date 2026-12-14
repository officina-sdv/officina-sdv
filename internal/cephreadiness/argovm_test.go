// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"context"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// This matches the restricted library set of the supported Argo health VM.
// It does not claim to execute Argo's controller, cache or reconciliation loop.
func TestArgoRestrictedHealthVM(t *testing.T) {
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
		mod := l.NewTable()
		l.SetField(mod, "time", l.NewFunction(func(l *lua.LState) int { l.Push(lua.LNumber(1003)); return 1 }))
		l.Push(mod)
		return 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	l.SetContext(ctx)
	if err := l.DoString(`assert(string == nil); assert(math == nil); assert(json == nil); assert(io == nil); assert(require("os").time() == 1003); local values = {}; for i=1,16 do values[i]=tonumber("" .. i) end; assert(values[16] == 16)`); err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{`require("json")`, `require("string")`, `return ("receipt"):sub(1,1)`} {
		if err := l.DoString(script); err == nil {
			t.Fatalf("unexpected available library: %s", script)
		}
	}
}
