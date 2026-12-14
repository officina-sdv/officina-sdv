// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

// openAlerts returns the BreakGlassAlerts that are not closed, oldest first.
func (s *session) openAlerts(ctx context.Context) ([]audit.Alert, error) {
	if s.fresh() {
		return nil, &exitError{code: exitEnvironment, name: "no-cluster", msg: "the lab has no cluster yet, so it has no alerts"}
	}
	all, err := audit.Alerts{Kube: s.kube}.List(ctx)
	if err != nil {
		return nil, &exitError{code: exitEnvironment, name: "alerts-unreadable", msg: "break-glass alerts: " + err.Error()}
	}
	out := make([]audit.Alert, 0, len(all))
	for _, a := range all {
		if a.State() != audit.StateClosed {
			out = append(out, a)
		}
	}
	return out, nil
}

// runAlertsList prints the open break-glass alerts, deployer/unverified-
// identity alerts included, for an administrator or an auditor. It reads
// only: no run lock, no write on a server or in the cluster.
func runAlertsList(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	s, err := startSession(ctx, d, g, self, "alerts-list")
	if err != nil {
		return err
	}
	defer s.spoolEvents()
	alerts, err := s.openAlerts(ctx)
	if err != nil {
		s.events = append(s.events, s.run.Action(s.d.now(), "deployer.alerts-list", audit.ResultFailure, nil))
		return err
	}
	s.events = append(s.events, s.run.Action(s.d.now(), "deployer.alerts-list", audit.ResultSuccess, map[string]any{"open": len(alerts)}))
	if g.output == "json" {
		enc := json.NewEncoder(s.d.stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"alerts": alerts}); err != nil {
			return &exitError{code: exitInternal, name: "output", msg: err.Error()}
		}
		return nil
	}
	var b strings.Builder
	if len(alerts) == 0 {
		b.WriteString("no open break-glass alerts\n")
	}
	for _, a := range alerts {
		who := a.Operator.Username
		if who == "" {
			who = a.Operator.DeclaredName
		}
		fmt.Fprintf(&b, "%s  %s  %-30s  %-15s  rotation %s", a.ID, a.Time, a.Account, a.State(), a.Rotation.Status)
		if who != "" {
			fmt.Fprintf(&b, "  operator %s", who)
		}
		if a.Operator.Reason != "" {
			fmt.Fprintf(&b, "  reason %q", a.Operator.Reason)
		}
		b.WriteString("\n")
	}
	if _, err := fmt.Fprint(s.d.stdout, b.String()); err != nil {
		return &exitError{code: exitInternal, name: "output", msg: err.Error()}
	}
	return nil
}

// runAlertsAck closes an open alert. Only a verified officina-admin may
// acknowledge; --unverified-identity is refused by the guard before any
// server or cluster access. The acknowledgement is audited.
func runAlertsAck(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	if len(g.args) != 1 {
		return &exitError{code: exitConfig, name: "invalid-flags", msg: "alerts ack needs exactly one alert id"}
	}
	id := g.args[0]
	s, err := startSession(ctx, d, g, self, "alerts-ack")
	if err != nil {
		return err
	}
	defer s.spoolEvents()
	audited := func(result string, err error) error {
		ev := s.run.Action(s.d.now(), "deployer.alerts-ack", result, nil)
		ev.What.Target = id
		s.events = append(s.events, ev)
		return err
	}
	all, err := audit.Alerts{Kube: s.kube}.List(ctx)
	if err != nil || s.fresh() {
		return audited(audit.ResultFailure, &exitError{code: exitEnvironment, name: "alerts-unreadable", msg: fmt.Sprintf("break-glass alerts: %v", err)})
	}
	i := slices.IndexFunc(all, func(a audit.Alert) bool { return a.ID == id })
	if i < 0 {
		return audited(audit.ResultFailure, &exitError{code: exitConfig, name: "unknown-alert", msg: "no break-glass alert " + id})
	}
	a := all[i]
	by := audit.Operator{Username: s.operator.Username, Verified: s.operator.Verified}
	if err := a.Acknowledge(by, s.operator.Roles, s.d.now()); err != nil {
		code, result := exitInternal, audit.ResultFailure
		if !by.Verified || !slices.Contains(s.operator.Roles, "officina-admin") {
			code, result = exitNotAuthorised, audit.ResultDenied
		}
		return audited(result, &exitError{code: code, name: "alert-not-acknowledged", msg: err.Error()})
	}
	if err := (audit.Alerts{Kube: s.kube}).Update(ctx, a); err != nil {
		return audited(audit.ResultFailure, &exitError{code: exitEnvironment, name: "alert-not-acknowledged", msg: err.Error()})
	}
	if _, err := fmt.Fprintf(s.d.stdout, "alert %s acknowledged by %s\n", id, by.Username); err != nil {
		return audited(audit.ResultSuccess, &exitError{code: exitInternal, name: "output", msg: err.Error()})
	}
	return audited(audit.ResultSuccess, nil)
}
