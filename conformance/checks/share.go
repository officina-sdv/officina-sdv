// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package checks

import "sync"

// Share hands values from the checks of one run to later checks of the same
// run: credentials and similar secrets, which are held in the runner's
// memory only and never enter a record or a file. A nil Share holds nothing.
type Share struct {
	mu sync.Mutex
	m  map[string][]byte
}

// NewShare returns an empty run share.
func NewShare() *Share { return &Share{m: map[string][]byte{}} }

// Put stores a copy of a value under a name.
func (s *Share) Put(name string, value []byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[name] = append([]byte(nil), value...)
}

// Get returns a copy of the value stored under a name.
func (s *Share) Get(name string) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[name]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), v...), true
}

// Items of the run share.
const (
	// ShareHarborCLISecret is the registry CLI secret of the run's smoke
	// user holding officina-integrator (put by smoke.sso).
	ShareHarborCLISecret = "harbor-cli-secret/officina-integrator" //nolint:gosec // an item name, not a credential
	// ShareArgoCDToken is the Argo CD token of the run's smoke user holding
	// officina-viewer (put by conf.argocd-sso).
	ShareArgoCDToken = "argocd-token/officina-viewer" //nolint:gosec // an item name, not a credential
)

// ShareSmokeToken names the access token of the run's smoke user holding a
// platform role (put by smoke.sso).
func ShareSmokeToken(role string) string { return "smoke-token/" + role }

// ShareSmokeUsername names the user name of the run's smoke user holding a
// platform role (put by smoke.sso).
func ShareSmokeUsername(role string) string { return "smoke-username/" + role }

// ShareSmokePassword names the password of the run's smoke user holding a
// platform role (put by smoke.sso), for the sign-in helper.
func ShareSmokePassword(role string) string { return "smoke-password/" + role }
