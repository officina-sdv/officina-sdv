// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// namePattern is the public check name format.
var namePattern = regexp.MustCompile(`^(smoke|conf|ci)\.[a-z0-9]+(-[a-z0-9]+)*$`)

var suiteOfPrefix = map[string]Suite{
	"smoke": SuiteSmoke,
	"conf":  SuiteConformance,
	"ci":    SuiteOffline,
}

// PrepareFunc prepares the inputs of one check right before the runner runs
// it, from the results of the checks that ran before it in the same run
// (env.EarlierResults). It returns options for that check only and a
// cleanup the runner calls after the check.
type PrepareFunc func(ctx context.Context, env *Env) (options map[string]string, cleanup func(), err error)

// Registry holds registered checks by name, and their preparations.
type Registry struct {
	mu       sync.RWMutex
	checks   map[string]Check
	prepares map[string]PrepareFunc
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{checks: map[string]Check{}, prepares: map[string]PrepareFunc{}}
}

// RegisterPreparation adds the preparation of a check, at most one per
// public check name.
func (r *Registry) RegisterPreparation(name string, fn PrepareFunc) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("preparation of %q: not a public check name", name)
	}
	if fn == nil {
		return fmt.Errorf("preparation of %s: no function", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.prepares[name]; dup {
		return fmt.Errorf("check %s has a preparation already", name)
	}
	r.prepares[name] = fn
	return nil
}

// Preparation returns the preparation of a check.
func (r *Registry) Preparation(name string) (PrepareFunc, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	fn, ok := r.prepares[name]
	return fn, ok
}

// RegisterPreparation adds a preparation to the default registry and panics
// on error. For use from init.
func RegisterPreparation(name string, fn PrepareFunc) {
	if err := Default.RegisterPreparation(name, fn); err != nil {
		panic(err)
	}
}

// Default is the registry that check packages register into from init.
var Default = NewRegistry()

// Register adds a check. The name must be a public check name whose prefix
// matches the suite (smoke.* smoke, conf.* conformance, ci.* offline).
func (r *Registry) Register(c Check) error {
	if !namePattern.MatchString(c.Name) {
		return fmt.Errorf("check name %q is not a public check name", c.Name)
	}
	prefix, _, _ := strings.Cut(c.Name, ".")
	if want := suiteOfPrefix[prefix]; c.Suite != want {
		return fmt.Errorf("check %s: suite %q, want %q", c.Name, c.Suite, want)
	}
	if c.Run == nil {
		return fmt.Errorf("check %s: no run function", c.Name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.checks[c.Name]; dup {
		return fmt.Errorf("check %s registered twice", c.Name)
	}
	r.checks[c.Name] = c
	return nil
}

// MustRegister registers a check and panics on error. For use from init.
func (r *Registry) MustRegister(c Check) {
	if err := r.Register(c); err != nil {
		panic(err)
	}
}

// Lookup returns the check with the given name.
func (r *Registry) Lookup(name string) (Check, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.checks[name]
	return c, ok
}

// All returns every check, sorted by name.
func (r *Registry) All() []Check {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Check, 0, len(r.checks))
	for _, c := range r.checks {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// BySuite returns the checks of one suite, sorted by name.
func (r *Registry) BySuite(s Suite) []Check {
	var out []Check
	for _, c := range r.All() {
		if c.Suite == s {
			out = append(out, c)
		}
	}
	return out
}

// Register adds a check to the default registry.
func Register(c Check) { Default.MustRegister(c) }
