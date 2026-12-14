// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	cidocs "github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands"
)

// deferredEntry is a documented command that the install run of a sequence
// deferred to a later run.
type deferredEntry struct {
	Check   string `json:"check"`
	Page    string `json:"page"`
	Command string `json:"command"`
}

func readRecord(path string) (*Record, error) {
	data, err := os.ReadFile(path) //nolint:gosec // a record named on the command line
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &r, nil
}

func results(r *Record) []checks.Result {
	var out []checks.Result
	for _, s := range r.Suites {
		out = append(out, s.Checks...)
	}
	return out
}

func detailInto(res checks.Result, name string, v any) error {
	raw, ok := res.Details[name]
	if !ok {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// docsSequence confirms the documented commands that the install run of a
// sequence deferred: each needs a passing result of its check in one of the
// other records that lists the command form among its documented commands.
func (a *app) docsSequence(args []string) int {
	if len(args) < 2 {
		return a.refuse("docs-sequence needs the install run's record and at least one other record")
	}
	recs := make([]*Record, 0, len(args))
	for _, p := range args {
		r, err := readRecord(p)
		if err != nil {
			return a.refuse("%v", err)
		}
		recs = append(recs, r)
	}
	var docs *checks.Result
	for _, res := range results(recs[0]) {
		if res.Name == "conf.docs-commands" {
			r := res
			docs = &r
		}
	}
	if docs == nil || docs.Verdict != checks.Pass {
		fmt.Fprintf(a.stdout, "fail  the install run %s has no passing conf.docs-commands\n", recs[0].RunID)
		return exitFail
	}
	var deferred []deferredEntry
	if err := detailInto(*docs, "deferred", &deferred); err != nil {
		return a.refuse("%s: deferred entries: %v", args[0], err)
	}
	forms := map[string]map[string]string{} // check -> form key -> run ID
	for _, r := range recs[1:] {
		for _, res := range results(r) {
			if res.Verdict != checks.Pass || !strings.HasPrefix(res.Name, "conf.") {
				continue
			}
			var fs []string
			if err := detailInto(res, "docsCommands", &fs); err != nil {
				return a.refuse("%s of run %s: documented commands: %v", res.Name, r.RunID, err)
			}
			if forms[res.Name] == nil {
				forms[res.Name] = map[string]string{}
			}
			for _, f := range fs {
				forms[res.Name][cidocs.Key(f)] = r.RunID
			}
		}
	}
	ok := true
	for _, d := range deferred {
		run, found := forms[d.Check][cidocs.Key(d.Command)]
		if !found {
			ok = false
			fmt.Fprintf(a.stdout, "fail  %s: %s: no passing %s of the sequence ran this command form\n", d.Page, d.Command, d.Check)
			continue
		}
		fmt.Fprintf(a.stdout, "pass  %s: %s: %s in run %s\n", d.Page, d.Command, d.Check, run)
	}
	fmt.Fprintf(a.stdout, "docs-sequence: %d deferred entries, verdict %s\n", len(deferred), verdictWord(ok))
	if !ok {
		return exitFail
	}
	return exitPass
}
