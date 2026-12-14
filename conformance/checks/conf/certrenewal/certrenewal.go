// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package certrenewal is the conformance scenario conf.cert-renewal: a
// one-hour test certificate is renewed by cert-manager when one third of its
// lifetime remains, the gateway serves the new certificate without a manual
// step, and smoke.tls stays green.
package certrenewal

import (
	"context"
	cryptotls "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.cert-renewal"

// Check is the registration of conf.cert-renewal.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Names of the scenario's test inputs, rendered by the conformance chart on
// test labs.
const (
	// Issuer is the conformance chart's CA ClusterIssuer on the lab CA, so
	// that the test certificate chains to the configured CA.
	Issuer = "officina-conformance-ca"
	// Namespace holds the test certificate and its Secret.
	Namespace = "officina-conformance"
	// CertificateName is the one-hour test Certificate.
	CertificateName = "conf-renewal"
	// SecretName is the Secret the test route's gateway listener serves.
	SecretName = "conf-renewal-tls" //nolint:gosec // the name of a Secret, not a credential
	// HostLabel is the first label of the test route's host name.
	HostLabel = "conf-renewal"
)

// Lifetime and expected renewal of the test certificate.
const (
	Lifetime  = time.Hour
	RenewAt   = 40 * time.Minute // two thirds of the lifetime
	Tolerance = 5 * time.Minute
)

// ErrNoTestListener reports that no test route serves the test certificate.
var ErrNoTestListener = errors.New("no test route serves the test certificate (no test route host)")

// Issued is one issued certificate.
type Issued struct {
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

// Source drives the lab.
type Source interface {
	Create(ctx context.Context) (Issued, error)
	// WaitRenewed waits until the Secret holds a certificate with another serial.
	WaitRenewed(ctx context.Context, serial string, timeout time.Duration) (Issued, bool, error)
	// ServedSerial is the serial the gateway serves for the test route.
	ServedSerial(ctx context.Context) (string, error)
	SmokeTLS(ctx context.Context) (checks.Verdict, error)
	Cleanup(ctx context.Context) error
}

var newSource = func(env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	return NewLabSource(env, k), nil
}

// NewLabSource returns the lab source with the conformance chart's names.
func NewLabSource(env *checks.Env, k *labkit.Kube) *LabSource {
	return &LabSource{Env: env, Kube: k, Issuer: Issuer, Namespace: Namespace, Name: CertificateName, Secret: SecretName,
		Host: HostLabel + "." + env.Lab.DNSZone}
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

// Evaluate issues the test certificate, waits for its renewal and checks
// what the gateway serves.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	first, err := src.Create(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	defer func() { _ = src.Cleanup(context.WithoutCancel(ctx)) }()
	second, renewed, err := src.WaitRenewed(ctx, first.Serial, RenewAt+2*Tolerance)
	if err != nil {
		return checks.Report{}, err
	}
	details := map[string]any{"issued": first, "renewed": renewed}
	if !renewed {
		p.Addf("the test certificate was not renewed within %s", RenewAt+2*Tolerance)
		return p.Report(details), nil
	}
	details["renewal"] = second
	at := second.NotBefore.Sub(first.NotBefore)
	details["renewedAfterSeconds"] = int(at.Seconds())
	if at < RenewAt-Tolerance || at > RenewAt+Tolerance {
		p.Addf("the certificate was renewed %s after issue, want about %s (one third of its lifetime left)", at.Round(time.Second), RenewAt)
	}
	served, err := src.ServedSerial(ctx)
	switch {
	case errors.Is(err, ErrNoTestListener):
		p.Addf("%v", err)
	case err != nil:
		return checks.Report{}, err
	case served != second.Serial:
		p.Addf("the gateway serves serial %s, want the renewed %s", served, second.Serial)
	}
	details["servedSerial"] = served
	v, err := src.SmokeTLS(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	details["smokeTLS"] = v
	if v != checks.Pass {
		p.Addf("smoke.tls is %s after the renewal", v)
	}
	return p.Report(details), nil
}

// LabSource drives a lab.
type LabSource struct {
	Env       *checks.Env
	Kube      *labkit.Kube
	Issuer    string
	Host      string
	Namespace string
	Name      string
	Secret    string
}

// Create creates the one-hour Certificate and waits for its first issue.
func (s *LabSource) Create(ctx context.Context) (Issued, error) {
	cert := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1", "kind": "Certificate",
		"metadata": map[string]any{"name": s.Name, "namespace": s.Namespace, "labels": map[string]any{"officina-sdv.github.io/smoke-run": s.Env.RunID}},
		"spec": map[string]any{
			"secretName": s.Secret, "duration": "1h", "renewBeforePercentage": int64(33),
			"dnsNames":  []any{s.Host},
			"issuerRef": map[string]any{"kind": "ClusterIssuer", "name": s.Issuer},
		},
	}}
	if _, err := s.Kube.Dynamic.Resource(labkit.CertificateGVR).Namespace(s.Namespace).Create(ctx, cert, metav1.CreateOptions{}); err != nil {
		return Issued{}, err
	}
	i, ok, err := s.WaitRenewed(ctx, "", 5*time.Minute)
	if err == nil && !ok {
		err = errors.New("the test certificate was not issued")
	}
	return i, err
}

func (s *LabSource) current(ctx context.Context) (Issued, error) {
	sec, err := s.Kube.Core.CoreV1().Secrets(s.Namespace).Get(ctx, s.Secret, metav1.GetOptions{})
	if err != nil {
		return Issued{}, err
	}
	return parseIssued(sec)
}

func parseIssued(sec *corev1.Secret) (Issued, error) {
	b, _ := pem.Decode(sec.Data["tls.crt"])
	if b == nil {
		return Issued{}, errors.New("no certificate in the Secret")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Serial: c.SerialNumber.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter}, nil
}

// WaitRenewed polls the Secret for a certificate with another serial.
func (s *LabSource) WaitRenewed(ctx context.Context, serial string, timeout time.Duration) (Issued, bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		if i, err := s.current(ctx); err == nil && i.Serial != serial {
			return i, true, nil
		}
		if time.Now().After(deadline) {
			return Issued{}, false, nil
		}
		select {
		case <-ctx.Done():
			return Issued{}, false, ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}
}

// ServedSerial handshakes with the test route's host.
func (s *LabSource) ServedSerial(ctx context.Context) (string, error) {
	if s.Host == "" {
		return "", ErrNoTestListener
	}
	d := cryptotls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &cryptotls.Config{ServerName: s.Host, RootCAs: s.Env.RootCAs, MinVersion: cryptotls.VersionTLS12}}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(s.Host, "443"))
	if err != nil {
		return "", fmt.Errorf("test route %s: %w", s.Host, err)
	}
	defer func() { _ = c.Close() }()
	st := c.(*cryptotls.Conn).ConnectionState()
	return st.PeerCertificates[0].SerialNumber.String(), nil
}

// SmokeTLS runs smoke.tls from the registry.
func (s *LabSource) SmokeTLS(ctx context.Context) (checks.Verdict, error) {
	c, ok := checks.Default.Lookup("smoke.tls")
	if !ok {
		return checks.Error, errors.New("smoke.tls is not registered")
	}
	return checks.Execute(ctx, c, s.Env).Verdict, nil
}

// Cleanup deletes the Certificate and its Secret.
func (s *LabSource) Cleanup(ctx context.Context) error {
	err := s.Kube.Dynamic.Resource(labkit.CertificateGVR).Namespace(s.Namespace).Delete(ctx, s.Name, metav1.DeleteOptions{})
	return errors.Join(err, s.Kube.Core.CoreV1().Secrets(s.Namespace).Delete(ctx, s.Secret, metav1.DeleteOptions{}))
}
