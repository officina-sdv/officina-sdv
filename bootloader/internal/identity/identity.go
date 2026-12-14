// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

// Operator is the person a run is attributed to. A verified operator comes
// from the identity provider; before it exists the operator is the declared
// name, unverified, together with the user that runs the deployer.
type Operator struct {
	Username     string `json:"username"`
	Verified     bool   `json:"verified"`
	OSUser       string `json:"osUser,omitempty"`
	DeclaredName string `json:"declaredName,omitempty"`
	// Roles are a verified operator's platform roles; they decide the role
	// check and are not part of any record.
	Roles []string `json:"-"`
}
