// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import "github.com/officina-sdv/officina-sdv/conformance/checks"

// NotDeliveredReason is how a smoke check names a part that this release
// does not deliver.
const NotDeliveredReason = "not delivered in this release"

// NotDeliveredParts lists, by check name, the parts of the smoke checks
// that this release does not deliver. A check does not run such a part; it
// names it as not delivered in this release, and every other part runs and
// is required. When a part is delivered, removing it here makes the check
// require it again.
var NotDeliveredParts = map[string][]string{
	"smoke.sso": {
		// The tools' single sign-on and its probes.
		"single sign-on of argocd",
		"single sign-on of argo-workflows",
		"single sign-on of harbor",
		"single sign-on of openbao",
		"identity provider console administration mapping",
		"CI robot accounts",
		// Probed through the tools' single sign-on.
		"web login of smoke-officina-ci on the tools",
		// Skipped only while Harbor's single sign-on is listed too.
		"Harbor's local sign-in refused from outside the cluster",
	},
	"smoke.audit": {
		// The deployer's own event of a nested versions command.
		"deployer deployer.versions event",
		// Need the ephemeral smoke users.
		"identity-provider LOGIN event",
		"identity-provider ADMIN_EVENT event",
		// Need the secret-store smoke role.
		"secret-store read event",
		"secret-store streams",
		"canary search",
		// Need the break-glass and alert commands.
		"break-glass keycloak/break-glass",
		"break-glass harbor/admin",
		"unverified-identity refusal",
		"alert acknowledgement",
	},
}

// NotDeliveredWhy gives, by part, the reason a report adds to its
// not-delivered observation, when the part name alone does not say it.
var NotDeliveredWhy = map[string]string{
	"Harbor's local sign-in refused from outside the cluster": "while Harbor's single sign-on is not delivered, the deployer and the administrators sign in to Harbor locally; the admin password is rotated at every run",
}

// NotDelivered reports whether a part of a check is not delivered in this
// release.
func NotDelivered(check, part string) bool {
	for _, p := range NotDeliveredParts[check] {
		if p == part {
			return true
		}
	}
	return false
}

// Undelivered collects the parts a check skipped as not delivered.
type Undelivered []string

// Add records a skipped part.
func (u *Undelivered) Add(part string) { *u = append(*u, part) }

// Skip reports whether the part of the check is not delivered in this
// release, and records it if so.
func (u *Undelivered) Skip(check, part string) bool {
	if !NotDelivered(check, part) {
		return false
	}
	u.Add(part)
	return true
}

// Report returns the report of the parts that ran (pass without problems,
// else fail), with the skipped parts in details["notDelivered"] and, after
// the problems, one observation each.
func (u Undelivered) Report(p Problems, details map[string]any) checks.Report {
	parts := append([]string{}, u...)
	details["notDelivered"] = parts
	rep := p.Report(details)
	for _, part := range parts {
		o := part + ": " + NotDeliveredReason
		if why := NotDeliveredWhy[part]; why != "" {
			o += " (" + why + ")"
		}
		rep.Observations = append(rep.Observations, o)
	}
	return rep
}
