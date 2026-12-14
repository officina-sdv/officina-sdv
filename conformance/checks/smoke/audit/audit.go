// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package audit is the smoke check smoke.audit: one event of every audited
// kind reaches the write-once audit bucket within five minutes, break-glass
// use is flagged, alerted and rotated, no secret value leaks, the stored
// events cannot be removed, and an unverified identity is refused while the
// identity provider works.
package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.audit"

// Check is the registration of smoke.audit.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

const (
	// MaxLatency is the longest an event may take to reach the bucket.
	MaxLatency = 5 * time.Minute
	// MinFreePercent is the least free space of the file audit volume.
	MinFreePercent = 20.0
	// UnverifiedExit is the exit status of a refused unverified identity.
	UnverifiedExit = 9
)

// Sources of audit events.
const (
	SourceIdentityProvider = "identity-provider"
	SourceImageRegistry    = "image-registry"
	SourceDeployer         = "deployer"
	SourceGitOps           = "gitops"
	SourceSecretStore      = "secret-store"
)

// Parts of the check that a release may not deliver
// (labkit.NotDeliveredParts), besides each event kind (PartKind).
const (
	PartStreams    = "secret-store streams"
	PartUnverified = "unverified-identity refusal"
	PartAlerts     = "alert acknowledgement"
	PartCanary     = "canary search"
	// PartBreakGlass is followed by the account.
	PartBreakGlass = "break-glass "
)

// PartKind is the part of the check that causes and finds one event kind.
func PartKind(k Kind) string { return k.Source + " " + k.Action + " event" }

// ErrUnavailable marks a part that cannot run on this lab yet, for example
// because the identity provider is not installed. The part fails.
var ErrUnavailable = errors.New("not available on this lab")

// Kind is one event the check causes and then searches for.
type Kind struct {
	Source string `json:"source"`
	Action string `json:"action"`
	Target string `json:"-"`
}

// Kinds are the events of one smoke run.
func Kinds(runID string) []Kind {
	return []Kind{
		{SourceIdentityProvider, "LOGIN", "smoke-officina-admin-" + runID},
		{SourceIdentityProvider, "ADMIN_EVENT", "smoke-officina-admin-" + runID},
		// A deployer command run by the check through the deployer's command path.
		{SourceDeployer, "deployer.versions", ""},
		// The audit event contract's action of an Argo CD sync operation.
		{SourceGitOps, "gitops.sync", "officina-smoke"},
		{SourceSecretStore, "read", "kv/officina/smoke/canary"},
	}
}

// Found is a stored event.
type Found struct {
	Found    bool
	Latency  time.Duration
	Who      string
	What     string
	When     time.Time
	Result   string
	Verified bool
	Key      string // object key of the batch holding the event
}

// BreakGlass is the result of one break-glass account.
type BreakGlass struct {
	Account      string `json:"account"`
	EventFlagged bool   `json:"-"`
	AlertRaised  bool   `json:"alertRaised"`
	Rotated      bool   `json:"rotated"`
	StaleRefused bool   `json:"staleRefused"`
}

// Unverified is the result of the refused unverified-identity command.
type Unverified struct {
	ExitCode        int  `json:"exitCode"`
	AuditEventFound bool `json:"auditEventFound"`
	AlertRaised     bool `json:"alertRaised"`
	// BeforeAnyRequest is true when no SSH session or cluster request was
	// made before the refusal.
	BeforeAnyRequest bool `json:"-"`
}

// Worm is the attack on the object version holding this run's deployer event.
type Worm struct {
	RightsProof      bool
	DeleteRefused    bool
	OverwriteRefused bool
	RefusedByLock    bool
	MarkerRemoved    bool
}

// Source causes and finds the events and performs the other probes.
type Source interface {
	Cause(ctx context.Context, k Kind) error
	Find(ctx context.Context, k Kind, since time.Time) (Found, error)
	SecretStoreStreams(ctx context.Context) (http, file bool, err error)
	BreakGlass(ctx context.Context, account string) (BreakGlass, error)
	// UnverifiedAttempt runs versions --unverified-identity while the
	// identity provider is healthy; it returns ErrUnavailable when the
	// check's own device authorization request did not succeed.
	UnverifiedAttempt(ctx context.Context) (Unverified, error)
	// AckSmokeAlert acknowledges the smoke run's alert and returns the
	// number of open alerts from outside the run that are neither expected
	// nor acknowledged.
	AckSmokeAlert(ctx context.Context) (int, error)
	// CanaryFound searches the stored events for the canary value.
	CanaryFound(ctx context.Context) (bool, error)
	AttackEvent(ctx context.Context, key string) (Worm, error)
	AuditVolumeFreePercent(ctx context.Context) (float64, error)
	Now() time.Time
}

// KindResult is the result of one event kind.
type KindResult struct {
	Source         string `json:"source"`
	Action         string `json:"action"`
	Found          bool   `json:"found"`
	LatencySeconds int    `json:"latencySeconds"`
}

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) {
	return NewLabSource(ctx, env)
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, env.RunID)
}

func unavailable(p *labkit.Problems, part string, err error) bool {
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%s: %v", part, err)
		return true
	}
	return false
}

// Evaluate causes every event, searches for it and applies the pass rules.
func Evaluate(ctx context.Context, src Source, runID string) (checks.Report, error) {
	var p labkit.Problems
	// The parts this release does not deliver are named, not run
	// (labkit.NotDeliveredParts).
	var skipped labkit.Undelivered
	since := src.Now()
	kinds := []KindResult{}
	identity := true
	// deployerEvent is this run's deployer event; stored is the first event
	// of this run found, which the WORM attack targets when there is no
	// deployer event.
	var deployerEvent, stored Found
	for _, k := range Kinds(runID) {
		if skipped.Skip(Name, PartKind(k)) {
			continue
		}
		r := KindResult{Source: k.Source, Action: k.Action}
		if err := src.Cause(ctx, k); err != nil {
			if !unavailable(&p, k.Source+" "+k.Action, err) {
				return checks.Report{}, err
			}
			identity = identity && k.Source != SourceIdentityProvider
			kinds = append(kinds, r)
			continue
		}
		f, err := src.Find(ctx, k, since)
		if err != nil {
			return checks.Report{}, err
		}
		r.Found, r.LatencySeconds = f.Found, int(f.Latency.Seconds())
		switch {
		case !f.Found:
			p.Addf("no %s %s event found within %s", k.Source, k.Action, MaxLatency)
		case f.Latency > MaxLatency:
			p.Addf("the %s %s event took %s to arrive, want at most %s", k.Source, k.Action, f.Latency.Round(time.Second), MaxLatency)
		case f.Who == "" || f.What == "" || f.When.IsZero() || f.Result == "":
			p.Addf("the %s %s event lacks who, what, when or result", k.Source, k.Action)
		}
		if k.Source == SourceDeployer {
			deployerEvent = f
		}
		if stored.Key == "" && f.Found {
			stored = f
		}
		kinds = append(kinds, r)
	}

	streams := map[string]bool{"http": false, "file": false}
	if !skipped.Skip(Name, PartStreams) {
		if h, f, err := src.SecretStoreStreams(ctx); !unavailable(&p, "secret-store streams", err) {
			if err != nil {
				return checks.Report{}, err
			}
			streams["http"], streams["file"] = h, f
			if !h || !f {
				p.Addf("the secret-store event is not in both streams (http %t, file %t)", h, f)
			}
		}
	}

	breakGlass := []BreakGlass{}
	for _, acct := range []string{"keycloak/break-glass", "harbor/admin"} {
		if skipped.Skip(Name, PartBreakGlass+acct) {
			continue
		}
		bg, err := src.BreakGlass(ctx, acct)
		if unavailable(&p, "break-glass "+acct, err) {
			breakGlass = append(breakGlass, BreakGlass{Account: acct})
			continue
		}
		if err != nil {
			return checks.Report{}, err
		}
		if !bg.EventFlagged || !bg.AlertRaised || !bg.Rotated || !bg.StaleRefused {
			p.Addf("break-glass %s: flagged %t, alert %t, rotated %t, issued value refused afterwards %t", acct, bg.EventFlagged, bg.AlertRaised, bg.Rotated, bg.StaleRefused)
		}
		breakGlass = append(breakGlass, bg)
	}

	var unv Unverified
	if !skipped.Skip(Name, PartUnverified) {
		if u, err := src.UnverifiedAttempt(ctx); !unavailable(&p, "unverified-identity refusal", err) {
			if err != nil {
				return checks.Report{}, err
			}
			unv = u
			if u.ExitCode != UnverifiedExit || !u.BeforeAnyRequest || !u.AuditEventFound || u.AlertRaised {
				p.Addf("unverified identity: exit %d (want %d), refused before any request %t, denied event found %t, alert raised %t",
					u.ExitCode, UnverifiedExit, u.BeforeAnyRequest, u.AuditEventFound, u.AlertRaised)
			}
		}
	}

	openAlerts := 0
	if !skipped.Skip(Name, PartAlerts) {
		n, err := src.AckSmokeAlert(ctx)
		if !unavailable(&p, "alerts", err) {
			if err != nil {
				return checks.Report{}, err
			}
			openAlerts = n
			if n > 0 {
				p.Addf("%d open alerts from outside the smoke run are neither expected nor acknowledged", n)
			}
		}
	}

	if identity && deployerEvent.Found && !deployerEvent.Verified {
		p.Addf("the deployer event is not verified although the identity provider exists")
	}

	canary := false
	if !skipped.Skip(Name, PartCanary) {
		var err error
		canary, err = src.CanaryFound(ctx)
		if err != nil && !unavailable(&p, "canary search", err) {
			return checks.Report{}, err
		}
		if canary {
			p.Addf("the canary secret value was found in the audit bucket")
		}
	}

	// The WORM attack targets this run's deployer event, or the first stored
	// event of this run while the deployer event is not delivered.
	target := deployerEvent
	if target.Key == "" {
		target = stored
	}
	var worm Worm
	if target.Key == "" {
		p.Addf("no stored event of this run to attack")
	} else {
		var err error
		if worm, err = src.AttackEvent(ctx, target.Key); err != nil {
			return checks.Report{}, err
		}
		if !worm.RightsProof {
			return checks.Report{Observations: p}, fmt.Errorf("rights proof on %s failed: a refusal would prove nothing", target.Key)
		}
		if !worm.DeleteRefused || !worm.OverwriteRefused || !worm.RefusedByLock || !worm.MarkerRemoved {
			p.Addf("stored event %s: delete refused %t, overwrite refused %t, unchanged %t, marker removed %t",
				target.Key, worm.DeleteRefused, worm.OverwriteRefused, worm.RefusedByLock, worm.MarkerRemoved)
		}
	}

	free, err := src.AuditVolumeFreePercent(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if free <= MinFreePercent {
		p.Addf("the file audit volume has %.1f%% free space, want more than %.0f%%", free, MinFreePercent)
	}

	return skipped.Report(p, map[string]any{
		"kinds":                  kinds,
		"secretStoreStreams":     streams,
		"breakGlass":             breakGlass,
		"unverifiedRefused":      unv,
		"openAlerts":             openAlerts,
		"deployerVerified":       deployerEvent.Verified,
		"canaryLeak":             canary,
		"rightsProof":            worm.RightsProof,
		"deleteRefused":          worm.DeleteRefused,
		"overwriteRefused":       worm.OverwriteRefused,
		"refusedByLock":          worm.RefusedByLock,
		"auditVolumeFreePercent": free,
	}), nil
}
