// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"fmt"
)

// ExitRoleNotSufficient is the exit status of a command refused by the role check.
const ExitRoleNotSufficient = 9

// RoleChecker decides whether the operator may run an operation (plan,
// apply, destroy, ...). It runs before the run lock is taken and before any
// server or cluster access. A refusal is an error whose ExitCode is 9.
type RoleChecker interface {
	Check(ctx context.Context, operation string) error
}

// RoleError is a refusal by the role check.
type RoleError struct {
	Operation string
	Role      string
}

func (e *RoleError) Error() string {
	if e.Role == "" {
		return fmt.Sprintf("role not sufficient: %s needs officina-admin", e.Operation)
	}
	return fmt.Sprintf("role not sufficient: %s may not run %s", e.Role, e.Operation)
}

// ExitCode implements the exit status of the refusal.
func (e *RoleError) ExitCode() int { return ExitRoleNotSufficient }

// UnverifiedRoles is the role check used before the identity provider exists:
// there are no role claims yet, so every operation is allowed for the declared
// operator. The run is audited as unverified.
type UnverifiedRoles struct{}

// Check implements RoleChecker.
func (UnverifiedRoles) Check(context.Context, string) error { return nil }
