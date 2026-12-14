// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
)

const (
	roleAdmin   = "officina-admin"
	roleAuditor = "officina-auditor"
)

// readOnly are the commands an auditor may run as well.
var readOnly = []string{"versions", "alerts-list", "login"}

// RequiredRoles returns the platform roles that may run a command; any
// command not listed needs officina-admin.
func RequiredRoles(operation string) []string {
	if slices.Contains(readOnly, operation) {
		return []string{roleAdmin, roleAuditor}
	}
	return []string{roleAdmin}
}

// CommandRoleError refuses a command for the operator's roles (exit 9).
type CommandRoleError struct {
	Command  string
	Required []string
	Have     []string
}

func (e *CommandRoleError) Error() string {
	have := "none"
	if len(e.Have) > 0 {
		have = strings.Join(e.Have, ", ")
	}
	return fmt.Sprintf("%s requires the platform role %s; you have %s", e.Command, strings.Join(e.Required, " or "), have)
}

// ExitCode implements the exit status.
func (e *CommandRoleError) ExitCode() int { return ExitRoleNotSufficient }

func commandName(operation string) string { return strings.ReplaceAll(operation, "-", " ") }

// SessionRoles checks a command against the roles of a verified session.
type SessionRoles struct{ Session *Session }

// Check implements RoleChecker.
func (r SessionRoles) Check(_ context.Context, operation string) error {
	return checkRoles(operation, r.Session.Roles())
}

// OperatorRoles checks a command against the roles of a verified
// operator, taken from its session at sign-in.
type OperatorRoles struct{ Operator Operator }

// Check implements RoleChecker.
func (r OperatorRoles) Check(_ context.Context, operation string) error {
	return checkRoles(operation, r.Operator.Roles)
}

func checkRoles(operation string, have []string) error {
	required := RequiredRoles(operation)
	for _, role := range have {
		if slices.Contains(required, role) {
			return nil
		}
	}
	name := commandName(operation)
	if operation == "break-glass" || operation == "recover-unseal-key" {
		name = operation
	}
	return &CommandRoleError{Command: name, Required: required, Have: have}
}

// Gate runs a command's role check before anything else and records a
// refusal as a denied event of the run. A command calls it before its run
// lock, any SSH session and any cluster write.
func Gate(ctx context.Context, checker RoleChecker, run audit.Run, now time.Time, record func(audit.Event) error) error {
	err := checker.Check(ctx, run.Operation)
	if err == nil {
		return nil
	}
	ev := run.Action(now, "deployer."+run.Operation, audit.ResultDenied, map[string]any{"refusal": err.Error()})
	if rerr := record(ev); rerr != nil {
		return fmt.Errorf("%w (the refusal could not be audited: %w)", err, rerr)
	}
	return err
}

// LoginOptions are the options of the login command.
type LoginOptions struct {
	PrintToken bool
	JSON       bool
}

// LoginRefusedError refuses login to a user who is neither administrator
// nor auditor (exit 9).
type LoginRefusedError struct {
	Username string
	Roles    []string
}

func (e *LoginRefusedError) Error() string {
	roles := "none"
	if len(e.Roles) > 0 {
		roles = strings.Join(e.Roles, ", ")
	}
	return fmt.Sprintf("login requires the platform role %s or %s; you are %s with roles: %s", roleAdmin, roleAuditor, e.Username, roles)
}

// ExitCode implements the exit status.
func (e *LoginRefusedError) ExitCode() int { return ExitRoleNotSufficient }

// Login signs the operator in and, for an administrator or auditor, prints
// the verified identity and roles, or with PrintToken only the access token
// on stdout. The role check runs before anything is printed on stdout; a
// refused login prints no part of the token anywhere. The token never stays
// on disk. record audits the outcome without the token.
func Login(ctx context.Context, flow *DeviceFlow, opts LoginOptions, stdout, stderr io.Writer, record func(result string, details map[string]any)) error {
	s, err := flow.SignIn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	roles := s.Roles()
	if roles == nil {
		roles = []string{}
	}
	details := map[string]any{"username": s.Username(), "roles": roles, "printToken": opts.PrintToken}
	if !slices.Contains(roles, roleAdmin) && !slices.Contains(roles, roleAuditor) {
		refusal := &LoginRefusedError{Username: s.Username(), Roles: roles}
		if opts.JSON {
			doc := map[string]any{"error": "role-not-sufficient", "username": s.Username(), "roles": roles,
				"requiredRoles": []string{roleAdmin, roleAuditor}}
			if err := json.NewEncoder(stdout).Encode(doc); err != nil {
				return err
			}
		} else {
			_, _ = fmt.Fprintln(stderr, refusal.Error())
		}
		record(audit.ResultDenied, details)
		return refusal
	}
	if opts.PrintToken {
		tok, err := s.AccessToken(ctx)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(stdout, tok); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "signed in as %s with roles: %s\n", s.Username(), strings.Join(roles, ", ")); err != nil {
			return err
		}
	}
	record(audit.ResultSuccess, details)
	return nil
}
