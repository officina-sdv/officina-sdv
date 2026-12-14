// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/alerts"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/kube"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// issuedAtKey is the custom metadata key of a break-glass password's entry
// that records when the password was last issued.
const issuedAtKey = "issuedAt"

// accountOf maps the --account values to the alert accounts and the secret
// store entries of their passwords.
var accountOf = map[string]struct{ alert, path string }{
	"harbor":   {alerts.HarborAdmin, harbor.AdminPath},
	"keycloak": {alerts.KeycloakBreakGlass, sso.BreakGlassPath},
}

func (d *deps) alertStore() alerts.Store {
	return kube.AlertStore{C: d.kube, Namespace: alerts.Namespace, ConfigMap: alerts.ConfigMap}
}

// issuedAt returns when the account's password was last issued; zero when
// unknown.
func (d *deps) issuedAt(ctx context.Context, path string) time.Time {
	s, err := d.store.Read(ctx, path)
	if err != nil || s == nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, s.Metadata[issuedAtKey])
	return t
}

// reconciledAtKey records, in the entry of each account's password, the
// start of the last successful reconciliation of that account's logins;
// firstLookback is how far the first one looks back.
const (
	reconciledAtKey = harbor.ReconciledMetadataKey
	firstLookback   = harbor.LoginLookback
)

// markIssued records the issue time in the custom metadata of the
// password's entry, writing no new version.
func (d *deps) markIssued(ctx context.Context, path string, at time.Time) error {
	return d.setMeta(ctx, path, issuedAtKey, at)
}

// setMeta sets one time in an entry's custom metadata, writing no new
// version.
func (d *deps) setMeta(ctx context.Context, path, key string, at time.Time) error {
	s, err := d.store.Read(ctx, path)
	if err != nil || s == nil {
		return fmt.Errorf("read %s: %w", path, errors.Join(err, errors.New("entry missing")))
	}
	md := map[string]string{}
	for k, v := range s.Metadata {
		md[k] = v
	}
	md[key] = at.UTC().Format(time.RFC3339)
	return d.store.WriteMetadata(ctx, path, md)
}

// raiseBreakGlassAlertJob raises the alert of one break-glass login, which
// the break-glass sensor reports from the forwarded login records.
func raiseBreakGlassAlertJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	at, err := time.Parse(time.RFC3339, f.loginTime)
	if err != nil {
		return nil, err
	}
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	acct := accountOf[f.account]
	if f.account == "harbor" {
		if s, rerr := d.store.Read(ctx, harbor.AdminPath); rerr == nil && s != nil && harbor.IsHandshakeSession(s.Metadata, at) {
			fmt.Fprintln(stdout, "the login is one of the handshake's own admin sessions; no alert")
			return none(), nil
		}
	}
	a, err := alerts.RaiseLogin(ctx, d.alertStore(), alerts.Login{Account: acct.alert, Time: at, Address: f.address}, d.issuedAt(ctx, acct.path))
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(stdout, "break-glass alert %s raised for %s (expected: %v)\n", a.ID, a.Account, a.Expected)
	return one(summary.Alert, a.ID, summary.Created), nil
}

// reconcileBreakGlassJob raises the alerts of the break-glass logins that
// the registry's database copy of its audit log and realm master's stored
// login events hold but no alert covers, for example logins made while the
// audit collector was down. The two accounts are reconciled independently:
// a failure of one part is reported, and the other part still raises its
// alerts and moves its own marker, so the next run reads that account's
// logins from there.
func reconcileBreakGlassJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	var stored []alerts.Login
	var errs []error
	// Every registry admin login since the last reconciliation that is not
	// one of the handshake's own sessions.
	cfg, harborErr := d.harborConfig()
	if harborErr == nil {
		var times []time.Time
		times, harborErr = harbor.AdminLogins(ctx, cfg, d.harbor(), d.store)
		for _, t := range times {
			stored = append(stored, alerts.Login{Account: alerts.HarborAdmin, Time: t})
		}
	}
	if harborErr != nil {
		errs = append(errs, fmt.Errorf("registry logins: %w", harborErr))
	}
	// Every identity provider login since the last reconciliation.
	since := start.Add(-firstLookback)
	if s, rerr := d.store.Read(ctx, sso.BreakGlassPath); rerr == nil && s != nil {
		if t, perr := time.Parse(time.RFC3339, s.Metadata[reconciledAtKey]); perr == nil {
			since = t.Add(-time.Minute)
		}
	}
	kcLogins, kcErr := sso.BreakGlassLogins(ctx, d.keycloak(), ssoStore{d.store}, since)
	if kcErr != nil {
		errs = append(errs, fmt.Errorf("identity provider logins: %w", kcErr))
	}
	for _, t := range kcLogins {
		stored = append(stored, alerts.Login{Account: alerts.KeycloakBreakGlass, Time: t})
	}
	issued := func(account string) time.Time {
		for _, a := range accountOf {
			if a.alert == account {
				return d.issuedAt(ctx, a.path)
			}
		}
		return time.Time{}
	}
	ids, err := alerts.ReconcileIDs(ctx, d.alertStore(), stored, issued)
	if err != nil {
		errs = append(errs, err)
	}
	if err == nil && harborErr == nil {
		if merr := d.setMeta(ctx, harbor.AdminPath, reconciledAtKey, start); merr != nil {
			errs = append(errs, merr)
		}
	}
	if err == nil && kcErr == nil {
		if merr := d.setMeta(ctx, sso.BreakGlassPath, reconciledAtKey, start); merr != nil {
			errs = append(errs, merr)
		}
	}
	s := none()
	for _, id := range ids {
		s.Add(summary.Alert, id, summary.Created)
	}
	return s, errors.Join(errs...)
}
