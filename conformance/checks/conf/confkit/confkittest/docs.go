// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkittest

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// DocsCall is one documented command a scenario ran.
type DocsCall struct {
	Form string
	In   confkit.DocsInput
}

// Docs is a fake documented-command runner: Handler answers every form
// (exit 0 and no output when nil).
type Docs struct {
	mu      sync.Mutex
	Calls   []DocsCall
	Handler func(form string, in confkit.DocsInput) (labkit.DeployerResult, error)
}

// RunDocumented records the form and returns the handler's result.
func (d *Docs) RunDocumented(_ context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	d.mu.Lock()
	d.Calls = append(d.Calls, DocsCall{Form: form, In: in})
	h := d.Handler
	d.mu.Unlock()
	if h == nil {
		return labkit.DeployerResult{}, nil
	}
	return h(form, in)
}

// Forms returns the forms run, in order.
func (d *Docs) Forms() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.Calls))
	for _, c := range d.Calls {
		out = append(out, c.Form)
	}
	return out
}

var placeholderRE = regexp.MustCompile(`<[a-z][a-z0-9._-]*(?: [a-z0-9._-]+)*>`)

// Words splits a simple command line into its words as a shell does (single
// and double quotes, no expansion) and stops at the first redirection.
// Placeholders with a value in values are replaced first.
func Words(command string, values map[string]string) []string {
	command = placeholderRE.ReplaceAllStringFunc(command, func(ph string) string {
		if v, ok := values[ph]; ok {
			return v
		}
		return ph
	})
	var out []string
	var cur strings.Builder
	inWord := false
	var quote rune
	for _, r := range command {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		case (r == '>' || r == '<') && !inWord:
			return out
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out
}

// DeployerArgs returns the deployer arguments of an officina-bootloader form.
func DeployerArgs(form string, values map[string]string) []string {
	w := Words(form, values)
	if len(w) > 0 && w[0] == "officina-bootloader" {
		return w[1:]
	}
	return w
}

// ReportedForms returns the documented command forms of a report's details.
func ReportedForms(rep checks.Report) []string {
	switch v := rep.Details[confkit.DocsDetail].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

// RequireForms fails the test unless the report lists exactly the forms of
// want (in any order).
func RequireForms(t testing.TB, rep checks.Report, want []string) {
	t.Helper()
	got := append([]string(nil), ReportedForms(rep)...)
	w := append([]string(nil), want...)
	slices.Sort(got)
	slices.Sort(w)
	w = slices.Compact(w)
	if !slices.Equal(got, w) {
		t.Errorf("documented commands reported %q, want %q (observations %v)", got, w, rep.Observations)
	}
}
