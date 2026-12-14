// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/oklog/ulid/v2"
)

// Results of an audit event.
const (
	ResultSuccess = "success"
	ResultFailure = "failure"
	ResultDenied  = "denied"
)

// SourceDeployer is the source of every event of the deployer.
const SourceDeployer = "deployer"

// ActionUnverifiedIdentity records an attempt to run with --unverified-identity.
const ActionUnverifiedIdentity = "deployer.unverified-identity"

var operations = []string{"plan", "apply", "destroy", "versions", "smoke", "recover-unseal-key", "break-glass", "alerts-ack", "login"}

// Operations returns the operations a deployer run can audit.
func Operations() []string { return slices.Clone(operations) }

// Operator is the person a run is attributed to, as recorded in events.
type Operator struct {
	Username     string
	Verified     bool
	OSUser       string
	DeclaredName string
	// Reason is the --reason of a run with --unverified-identity.
	Reason string
}

// Run is one deployer command run.
type Run struct {
	// ID is the run's ULID.
	ID        string
	Operation string
	// Target is the lab name.
	Target   string
	Operator Operator
	// UnverifiedIdentity is set for a run accepted or refused with
	// --unverified-identity; every event of such a run is a break-glass event
	// that carries the reason.
	UnverifiedIdentity bool
}

// Who is the actor of an event.
type Who struct {
	Username     string `json:"username"`
	BreakGlass   bool   `json:"breakGlass,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Verified     bool   `json:"verified"`
	OSUser       string `json:"osUser,omitempty"`
	DeclaredName string `json:"declaredName,omitempty"`
}

// What is the action of an event.
type What struct {
	Action  string         `json:"action"`
	Target  string         `json:"target,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

// Event is one AuditEvent. It never holds a secret value.
type Event struct {
	ID     string `json:"id"`
	Time   string `json:"time"`
	Source string `json:"source"`
	Who    Who    `json:"who"`
	What   What   `json:"what"`
	Result string `json:"result"`
}

// NewID returns a new ULID.
func NewID(now time.Time) string {
	return ulid.MustNew(ulid.Timestamp(now), rand.Reader).String()
}

func (r Run) who() Who {
	w := Who{
		Username:     r.Operator.Username,
		Verified:     r.Operator.Verified,
		OSUser:       r.Operator.OSUser,
		DeclaredName: r.Operator.DeclaredName,
	}
	if r.UnverifiedIdentity {
		w.BreakGlass = true
		w.Reason = r.Operator.Reason
	}
	return w
}

func (r Run) event(now time.Time, action, result string, details map[string]any) Event {
	if details == nil {
		details = map[string]any{}
	}
	details["runId"] = r.ID
	return Event{
		ID:     NewID(now),
		Time:   now.UTC().Format(time.RFC3339),
		Source: SourceDeployer,
		Who:    r.who(),
		What:   What{Action: action, Target: r.Target, Details: details},
		Result: result,
	}
}

// Start returns the start event of the run. An unknown operation is refused.
func (r Run) Start(now time.Time) (Event, error) {
	if !slices.Contains(operations, r.Operation) {
		return Event{}, fmt.Errorf("unknown deployer operation %q", r.Operation)
	}
	return r.event(now, "deployer."+r.Operation, ResultSuccess, map[string]any{"phase": "start"}), nil
}

// End returns the end event of the run with its result.
func (r Run) End(now time.Time, result string) Event {
	return r.event(now, "deployer."+r.Operation, result, map[string]any{"phase": "end"})
}

// Action returns another event of the run, for example a lock takeover.
func (r Run) Action(now time.Time, action, result string, details map[string]any) Event {
	return r.event(now, action, result, details)
}

// UnverifiedIdentityEvent records the decision on --unverified-identity:
// success when the option was accepted, denied when it was refused.
func (r Run) UnverifiedIdentityEvent(now time.Time, accepted bool) Event {
	result := ResultDenied
	check := "healthy"
	if accepted {
		result = ResultSuccess
		check = "failed"
	}
	return r.event(now, ActionUnverifiedIdentity, result, map[string]any{"identityProviderCheck": check})
}

// EncodeBatch encodes events as NDJSON, one event per line.
func EncodeBatch(events []Event) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
