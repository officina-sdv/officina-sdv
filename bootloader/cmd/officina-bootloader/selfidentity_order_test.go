// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

// invalidInvocations are command lines that fail a flag, argument or
// command check.
var invalidInvocations = []struct {
	args []string
	code int
}{
	{[]string{"plan", "--no-such-flag"}, exitConfig},
	{[]string{"frobnicate"}, exitConfig},
	{[]string{"alerts", "ack"}, exitConfig},
	{[]string{"plan", "--operator", "jdoe", "--output", "yaml"}, exitConfig},
	{[]string{"plan", "--operator", "jdoe", "--log-level", "trace"}, exitConfig},
	{[]string{"versions", "--operator", "jdoe", "--reason", "identity provider is down"}, exitConfig},
	{[]string{"versions", "--unverified-identity", "--operator", "jdoe"}, exitConfig},
	{[]string{"versions"}, exitConfig},
	{[]string{"destroy", "--operator", "jdoe", "--confirm-lab", "lab1"}, exitDestroyRefused},
	{[]string{"destroy", "--operator", "jdoe", "--confirm-lab", "lab1", "--export-to", "s3://bucket/prefix"}, exitConfig},
}

// TestSelfIdentityRunsBeforeFlagValidation: the self-identity check is the
// first step of every invocation except a help request, before any flag,
// argument or command check (cli.md, deployer self-identity).
func TestSelfIdentityRunsBeforeFlagValidation(t *testing.T) {
	failing := &buildinfo.Error{Cause: buildinfo.CauseMissingReference}
	for _, c := range invalidInvocations {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			r := invoke(t, failing, c.args...)
			if r.code != exitArtefact || r.verified != 1 {
				t.Fatalf("exit %d, verified %d; want %d after one verification\nstderr %q", r.code, r.verified, exitArtefact, r.stderr)
			}
			if !strings.Contains(r.stderr, string(buildinfo.CauseMissingReference)) {
				t.Fatalf("stderr %q does not name the self-identity cause", r.stderr)
			}
		})
	}
}

// TestFlagChecksFollowAVerifiedIdentity: with a verified identity the same
// command lines fail their own check, after exactly one verification.
func TestFlagChecksFollowAVerifiedIdentity(t *testing.T) {
	for _, c := range invalidInvocations {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			r := invoke(t, nil, c.args...)
			if r.code != c.code || r.verified != 1 {
				t.Fatalf("exit %d, verified %d; want %d after one verification\nstderr %q", r.code, r.verified, c.code, r.stderr)
			}
		})
	}
}
