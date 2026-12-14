// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

// sharedFlags are the flags every subcommand except storage takes. Each
// job reads the ones it needs.
type sharedFlags struct {
	zone        string
	openbaoAddr string
	openbaoCA   string
	openbaoRole string
	tokenFile   string
	apiServer   string
	clusterCA   string
	// keycloakURL is the identity provider; https://keycloak.<zone> when empty.
	keycloakURL string
	// harborURL is the registry; https://harbor.<zone> when empty.
	harborURL string
	// tempAdmin names the operator's temporary administrator Secret,
	// <namespace>/<name>, read only while the handshake's client is missing.
	tempAdmin      string
	adminEmail     string
	adminName      string
	conformance    bool
	identities     string
	inventory      string
	collectorURL   string
	auditEndpoint  string
	rgwEndpoint    string
	rgwCredentials string
	maxAgeDays     int
	account        string
	handoverSecret string
	loginTime      string
	address        string
	scope          string
	rotatedFile    string
}

func (f sharedFlags) keycloak() string {
	if f.keycloakURL != "" {
		return strings.TrimSuffix(f.keycloakURL, "/")
	}
	return "https://keycloak." + f.zone
}

func (f sharedFlags) harbor() string {
	if f.harborURL != "" {
		return strings.TrimSuffix(f.harborURL, "/")
	}
	return "https://harbor." + f.zone
}

// job is one subcommand; it returns the changes it made, by stable name.
type job func(ctx context.Context, f sharedFlags, args []string, stdout io.Writer) (*summary.Summary, error)

// jobs are the subcommands besides storage.
var jobs = map[string]job{
	"sso":                         ssoJob,
	"harbor":                      harborJob,
	"rotate-harbor-admin":         rotateHarborAdminJob,
	"rotate-keycloak-break-glass": rotateKeycloakBreakGlassJob,
	"break-glass-issue":           breakGlassIssueJob,
	"rotate-robots":               rotateRobotsJob,
	"rotate-secrets":              rotateSecretsJob,
	"rgw":                         rgwJob,
	"raise-break-glass-alert":     raiseBreakGlassAlertJob,
	"reconcile-break-glass":       reconcileBreakGlassJob,
}

func parseShared(name string, args []string, stderr io.Writer) (sharedFlags, []string, error) {
	var f sharedFlags
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.zone, "zone", "", "DNS zone of the lab")
	fs.StringVar(&f.openbaoAddr, "openbao-addr", "", "URL of the secret store")
	fs.StringVar(&f.openbaoCA, "openbao-ca", "", "CA certificate of the lab's endpoints (PEM); the system roots when empty")
	fs.StringVar(&f.openbaoRole, "openbao-role", defaultRole, "Kubernetes auth role in the secret store")
	fs.StringVar(&f.tokenFile, "token-file", filepath.Join(serviceAccountDir, "token"), "service-account token")
	fs.StringVar(&f.apiServer, "api-server", "https://kubernetes.default.svc", "Kubernetes API")
	fs.StringVar(&f.clusterCA, "cluster-ca", filepath.Join(serviceAccountDir, "ca.crt"), "CA certificate of the Kubernetes API (PEM)")
	fs.StringVar(&f.keycloakURL, "keycloak-url", "", "URL of the identity provider (default https://keycloak.<zone>)")
	fs.StringVar(&f.harborURL, "harbor-url", "", "URL of the registry (default https://harbor.<zone>)")
	fs.StringVar(&f.tempAdmin, "temp-admin-secret", "keycloak/keycloak-initial-admin", "Secret of the operator's temporary administrator, <namespace>/<name>")
	fs.StringVar(&f.adminEmail, "admin-email", "", "e-mail of the first administrator")
	fs.StringVar(&f.adminName, "admin-name", "", "display name of the first administrator")
	fs.BoolVar(&f.conformance, "conformance-enabled", false, "test lab: the conformance runner's client and group")
	fs.StringVar(&f.identities, "ci-identities", "", "file holding ci.identities as JSON")
	fs.StringVar(&f.inventory, "inventory", "/etc/officina-handshake/managed-secrets.yaml", "inventory of managed secrets")
	fs.StringVar(&f.collectorURL, "collector-url", "https://audit-collector.officina-audit-collector.svc:9880/openbao", "audit collector endpoint of the http audit device")
	fs.StringVar(&f.auditEndpoint, "audit-endpoint", "", "audit collector's syslog input (host:port) the registry forwards its audit log to")
	fs.StringVar(&f.rgwEndpoint, "rgw-endpoint", "http://rook-ceph-rgw-officina.rook-ceph.svc:8080", "URL of the S3 store's RGW service")
	fs.StringVar(&f.rgwCredentials, "rgw-credentials", "secret:rook-ceph/rook-ceph-object-user-officina-officina-rgw-admin", "administration user's key, a directory or secret:<namespace>/<name>")
	fs.IntVar(&f.maxAgeDays, "max-age-days", 30, "maximum age of rotatable managed secrets")
	if name == "break-glass-issue" {
		fs.StringVar(&f.account, "account", "", "harbor or keycloak")
		fs.StringVar(&f.handoverSecret, "handover-secret", "", "one-time Secret in officina-handshake that receives the issued password")
	}
	if name == "raise-break-glass-alert" {
		fs.StringVar(&f.account, "account", "", "harbor or keycloak")
		fs.StringVar(&f.loginTime, "login-time", "", "time of the login (RFC 3339)")
		fs.StringVar(&f.address, "address", "", "address the login came from")
	}
	if name == "rotate-secrets" {
		fs.StringVar(&f.scope, "scope", "due", "due, overdue or all")
		fs.StringVar(&f.rotatedFile, "rotated-file", "", "file that receives the rotated secrets' names as a JSON array")
	}
	if err := fs.Parse(args); err != nil {
		return f, nil, err
	}
	if f.openbaoAddr == "" {
		return f, nil, errors.New("missing --openbao-addr")
	}
	if f.zone == "" {
		return f, nil, errors.New("missing --zone")
	}
	switch {
	case name == "break-glass-issue" && !slices.Contains([]string{"harbor", "keycloak"}, f.account):
		return f, nil, fmt.Errorf("--account must be harbor or keycloak, not %q", f.account)
	case name == "raise-break-glass-alert" && !slices.Contains([]string{"harbor", "keycloak"}, f.account):
		return f, nil, fmt.Errorf("--account must be harbor or keycloak, not %q", f.account)
	case name == "raise-break-glass-alert" && !validTime(f.loginTime):
		return f, nil, fmt.Errorf("--login-time %q is not an RFC 3339 time", f.loginTime)
	case name == "rotate-secrets" && !slices.Contains([]string{"due", "overdue", "all"}, f.scope):
		return f, nil, fmt.Errorf("--scope must be due, overdue or all, not %q", f.scope)
	}
	return f, fs.Args(), nil
}

func validTime(s string) bool {
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// runJob parses the shared flags, runs the job and prints its summary.
func runJob(ctx context.Context, name string, args []string, stdout, stderr io.Writer) int {
	f, rest, err := parseShared(name, args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "officina-handshake %s: %v\n", name, err)
		return 2
	}
	s, err := jobs[name](ctx, f, rest, stdout)
	if werr := writeSummary(stdout, s); werr != nil && err == nil {
		err = werr
	}
	if err != nil {
		fmt.Fprintf(stderr, "officina-handshake %s: %v\n", name, err)
		return 1
	}
	return 0
}

// writeSummary prints a job's summary; a job that stopped before any
// change may return none.
func writeSummary(w io.Writer, s *summary.Summary) error {
	if s == nil {
		s = &summary.Summary{}
	}
	return s.Write(w)
}

// none is the summary of a job that changed nothing.
func none() *summary.Summary { return &summary.Summary{} }

// one is the summary of a single change.
func one(kind, name, action string) *summary.Summary {
	s := &summary.Summary{}
	s.Add(kind, name, action)
	return s
}
