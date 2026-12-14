// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"errors"
	"strings"
)

// Bootstrap returns the operator of a run before the identity provider
// exists: the name declared with --operator, unverified, and the OS user that
// runs the deployer inside the container.
func Bootstrap(declared, osUser string) (Operator, error) {
	declared = strings.TrimSpace(declared)
	if declared == "" {
		return Operator{}, errors.New("--operator is required while the identity is unverified")
	}
	if strings.TrimSpace(osUser) == "" {
		return Operator{}, errors.New("the OS user of the deployer is unknown")
	}
	return Operator{Username: declared, Verified: false, OSUser: osUser, DeclaredName: declared}, nil
}
