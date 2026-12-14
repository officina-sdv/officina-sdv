// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// deployerClient is the identity provider's public client of the deployer.
const deployerClient = "officina-bootloader"

// labDeviceFlow is the device sign-in against the lab's realm officina.
func labDeviceFlow(d deps, caFile string) func(zone, runID string) *identity.DeviceFlow {
	return func(zone, runID string) *identity.DeviceFlow {
		flow := &identity.DeviceFlow{Issuer: "https://keycloak." + zone + "/realms/officina", ClientID: deployerClient,
			TokenDir: filepath.Join(runRoot, runID), Prompt: d.stderr}
		if hc, err := labHTTPClient(caFile); err == nil {
			flow.HTTP = hc
		}
		return flow
	}
}

// labHTTPClient trusts the lab CA, which the lab's endpoints chain to.
func labHTTPClient(caFile string) (*http.Client, error) {
	data, err := os.ReadFile(caFile) //nolint:gosec // the configured lab CA certificate
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s holds no certificate", caFile)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}, nil
}

// labSignIn is the device sign-in of a run on a lab whose identity provider
// exists: the operator's verified name and roles. The run's cluster
// credential does not use the token; it is kept in tok until the command
// ends as the web identity of the object store roles (without tok it is
// dropped at once). An unreachable or refusing provider is
// errIdentityUnavailable; before stage 4 recorded the identity provider the
// operator stays the declared name.
func labSignIn(d deps, zone, caFile, runID string, installed func() bool, tok *operatorToken) func(context.Context) (planner.Operator, error) {
	return func(ctx context.Context) (planner.Operator, error) {
		if !installed() {
			return planner.Operator{}, errNoIdentityProvider
		}
		flow := d.deviceFlow
		if flow == nil {
			flow = labDeviceFlow(d, caFile)
		}
		s, err := flow(zone, runID).SignIn(ctx)
		if err != nil {
			if errors.Is(err, identity.ErrProviderUnavailable) {
				return planner.Operator{}, fmt.Errorf("device sign-in: %w: %w", errIdentityUnavailable, err)
			}
			return planner.Operator{}, err
		}
		if tok == nil {
			defer func() { _ = s.Close() }()
		} else {
			tok.keep(s)
		}
		return identity.VerifiedOperator(s, ""), nil
	}
}

// labIdentityHealthy is the identity-provider check of --unverified-identity:
// device authorization requests for the deployer's client.
func labIdentityHealthy(zone, caFile string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		hc, err := labHTTPClient(caFile)
		if err != nil {
			return false
		}
		return identity.DeviceProbe{Issuer: "https://keycloak." + zone + "/realms/officina", ClientID: deployerClient, HTTP: hc,
			Attempts: 3, Window: 15 * time.Second, Sleep: time.Sleep}.Healthy(ctx)
	}
}

// confirmIdentityProvider is stage 4's last step before the rotation: once
// the identity provider answers a device sign-in request of the deployer's
// client, the lab's install state records it, and from then on every
// command signs its operator in. An identity provider that does not answer
// stops the stage: the next command could not sign its operator in either.
func confirmIdentityProvider(stateDir string, now func() time.Time, lab, zone string, healthy func(context.Context) bool, log io.Writer) func(context.Context) error {
	return func(ctx context.Context) error {
		issuer := "https://keycloak." + zone + "/realms/officina"
		if !healthy(ctx) {
			return fmt.Errorf("%s does not answer device sign-in requests of client %s; check that the deployer reaches keycloak.%s and that the sso job of the handshake succeeded, then run apply again",
				issuer, deployerClient, zone)
		}
		if err := stages.NewInstallStateStore(stateDir, now).MarkIdentityProvider(lab); err != nil {
			return fmt.Errorf("record the identity provider: %w", err)
		}
		_, _ = fmt.Fprintf(log, "officina-bootloader: the identity provider %s signs operators in; from the next command on, every command starts with a device sign-in with an account that has officina-admin\n", issuer)
		return nil
	}
}

// runLogin signs the operator in and prints the verified identity and
// roles, or with --print-token only the access token. The role check runs
// before anything is printed on standard output; a refusal is a denied audit
// event and leaves no token behind.
func runLogin(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	s := &session{d: d, g: g, self: self, runID: audit.NewID(d.now())}
	if err := s.loadConfig(); err != nil {
		return err
	}
	if err := wire(&s.d, s.cfg, s.runID); err != nil {
		return &exitError{code: exitConfig, name: "invalid-configuration", msg: err.Error()}
	}
	s.run = audit.Run{ID: s.runID, Operation: "login", Target: s.cfg.Lab.Name}
	flow := s.d.deviceFlow(s.cfg.Lab.DNSZone, s.runID)
	if flow.Prompt == nil {
		flow.Prompt = s.d.stderr
	}
	opts := identity.LoginOptions{PrintToken: g.printToken, JSON: g.output == "json"}
	err := identity.Login(ctx, flow, opts, s.d.stdout, s.d.stderr, func(result string, details map[string]any) {
		user, _ := details["username"].(string)
		s.run.Operator = audit.Operator{Username: user, Verified: true}
		s.events = append(s.events, s.run.Action(s.d.now(), "deployer.login", result, details))
	})
	s.spoolEvents()
	var refused *identity.LoginRefusedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &refused):
		return &exitError{code: exitNotAuthorised, name: "role-not-sufficient", msg: refused.Error(), quiet: opts.JSON}
	case errors.Is(err, identity.ErrProviderUnavailable):
		return &exitError{code: exitNotAuthorised, name: "not-authenticated", msg: "sign-in failed: " + err.Error()}
	default:
		return &exitError{code: exitNotAuthorised, name: "not-authenticated", msg: "sign-in failed: " + err.Error()}
	}
}
