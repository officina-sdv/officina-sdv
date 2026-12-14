// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"regexp"
	"strings"
	"testing"
)

// resolve --only resolves the named entries alone: a new entry gets its
// digest while another entry whose recorded digest no longer matches
// upstream is neither checked nor changed.
func TestResolveOnlyNamedEntries(t *testing.T) {
	f := newFixture(t)
	if code, out := f.run("resolve"); code != 0 {
		t.Fatalf("first resolve: exit %d\n%s", code, out)
	}
	_, raw := f.lock()
	zero := "sha256:" + strings.Repeat("0", 64)
	appDigest := digestOf(t, f.regHost+"/upstream/app:v1.0.0")
	toolDigest := "sha256:" + sha(f.binary)
	lock := strings.Replace(string(raw), "digest: "+appDigest, "digest: "+zero, 1) // drifted upstream
	// A new entry: tool without its digest.
	at := strings.Index(lock, "- name: tool\n")
	if at < 0 {
		t.Fatal("no tool entry in the fixture")
	}
	block := regexp.MustCompile(`\n\s+digest: ` + regexp.QuoteMeta(toolDigest))
	loc := block.FindStringIndex(lock[at:])
	if loc == nil {
		t.Fatal("no digest in the tool entry")
	}
	lock = lock[:at+loc[0]] + lock[at+loc[1]:]
	f.write(lockRel, lock)

	code, out := f.run("resolve", "--only", "tool")
	if code != 0 {
		t.Fatalf("resolve --only: exit %d\n%s", code, out)
	}
	d, _ := f.lock()
	if got := d.entry("tool")["digest"]; got != toolDigest {
		t.Errorf("binary digest: got %v", got)
	}
	if got := d.entry("app")["digest"]; got != zero {
		t.Errorf("the drifted entry was changed: %v", got)
	}
	if code, out := f.run("resolve", "--only", "nosuch"); code == 0 || !strings.Contains(out, "nosuch") {
		t.Errorf("an unknown name was accepted: exit %d\n%s", code, out)
	}
	if code, _ := f.run("resolve"); code == 0 {
		t.Error("a full resolve accepted the drifted entry")
	}
}
