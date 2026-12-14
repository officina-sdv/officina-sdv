// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"
)

// Env is what a check may use. Offline checks use only the repository and the
// options; lab checks use the lab's endpoints and the run's credentials. No
// field holds a secret value: credentials are named by the path of a file in
// the run's in-memory directory.
type Env struct {
	// RunID identifies the run (a ULID); checks use it to name test data.
	RunID string
	// RepoRoot is the root of the repository checkout the run uses.
	RepoRoot string
	// Lab describes the lab under test; empty for offline runs.
	Lab Lab
	// Kube is the run's short-lived cluster credential.
	Kube KubeCredential
	// S3, Keycloak, OpenBao and Gateway are the lab's endpoints.
	S3       Endpoint
	Keycloak Endpoint
	OpenBao  Endpoint
	Gateway  Endpoint
	// RootCAs validates the lab's named endpoints (the configured CA).
	RootCAs *x509.CertPool
	// Options holds check options from the command line, for example the
	// commit range of the offline checks that read commit messages.
	Options map[string]string
	// Client is the HTTP client checks use; a default client is built when nil.
	Client *http.Client
	// Earlier returns the results of the checks that already ran in this
	// run, in order; nil when the runner provides none.
	Earlier func() []Result
	// Share carries secrets from earlier checks of the run to later ones,
	// in memory only; nil when the runner provides none.
	Share *Share
}

// EarlierResults returns the results of the checks that ran before the
// current one in the same run.
func (e *Env) EarlierResults() []Result {
	if e == nil || e.Earlier == nil {
		return nil
	}
	return e.Earlier()
}

// Lab describes a lab under test.
type Lab struct {
	// Name is the lab name (lab.name of the lab configuration).
	Name string
	// DNSZone is the lab's DNS zone (lab.dnsZone).
	DNSZone string
	// ConfigPath is the path of the lab configuration file.
	ConfigPath string
	// Profile is the lab's profile: small, minimum or reference.
	Profile string
	// Target is servers, or kind for the platform stages on an existing
	// local cluster.
	Target string
	// NotApplicable lists the checks and check parts that the profile
	// excludes (its checks.notApplicable).
	NotApplicable []NotApplicableEntry
}

// Lab targets.
const (
	TargetServers = "servers"
	TargetKind    = "kind"
)

// Reasons why a check or a part of one does not apply to a lab.
const (
	ReasonProfile         = "profile"
	ReasonExistingCluster = "existing-cluster"
)

// NotApplicableEntry is a check, or a part of one, that does not apply.
type NotApplicableEntry struct {
	Name   string `json:"name"`
	Part   string `json:"part,omitempty"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

// NotApplicablePart is a part of a check that does not apply to the lab; the
// check reports it in its details and the rest decides the verdict.
type NotApplicablePart struct {
	Part   string `json:"part"`
	Reason string `json:"reason"`
}

// ExistingCluster reports a lab on an existing cluster.
func (l Lab) ExistingCluster() bool { return l.Target == TargetKind }

// PartNotApplicable returns the reason when the lab's profile excludes a
// part of a check.
func (l Lab) PartNotApplicable(check, part string) (string, bool) {
	for _, n := range l.NotApplicable {
		if n.Name == check && n.Part == part {
			return n.Reason, true
		}
	}
	return "", false
}

// KubeCredential names the run's cluster credential.
type KubeCredential struct {
	// Kubeconfig is the path of a kubeconfig in the run's in-memory directory.
	Kubeconfig string
	// Server is the API server URL.
	Server string
}

// Endpoint is a lab endpoint.
type Endpoint struct {
	URL string
}

// Option returns a check option, or "" when it is not set.
func (e *Env) Option(name string) string {
	if e == nil || e.Options == nil {
		return ""
	}
	return e.Options[name]
}

// HTTPClient returns the client checks use: the configured one, or a client
// with a timeout that trusts RootCAs (or the system roots when unset) and
// requires TLS 1.2 or later.
func (e *Env) HTTPClient() *http.Client {
	if e != nil && e.Client != nil {
		return e.Client
	}
	var roots *x509.CertPool
	if e != nil {
		roots = e.RootCAs
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
}
