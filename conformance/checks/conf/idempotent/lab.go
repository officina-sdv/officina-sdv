// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package idempotent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Where the lab keeps its certificate authority.
const (
	caSecretNamespace = "cert-manager"
	caSecretName      = "officina-lab-ca" //nolint:gosec // a Secret name, not a credential
	labCANamespace    = "officina-gateway"
	labCAConfigMap    = "lab-ca"
	handshakeNS       = "officina-handshake"
	configMount       = "/etc/officina/"
	secretsMount      = "/run/secrets/officina/"
)

// LabSource drives a lab through its deployer with configuration variants.
type LabSource struct {
	Lab *confkit.Lab

	variants map[Variant]*confkit.Lab
	done     []func()
	email    string
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

func (s *LabSource) variant(v Variant) (*confkit.Lab, error) {
	if v == Original {
		return s.Lab, nil
	}
	if l, ok := s.variants[v]; ok {
		return l, nil
	}
	var mutate func(cfg map[string]any, dir string) error
	switch v {
	case NewEmail:
		mutate = func(cfg map[string]any, _ string) error {
			admin, _ := cfg["administrator"].(map[string]any)
			if admin == nil {
				return fmt.Errorf("the lab configuration has no administrator")
			}
			old, _ := admin["email"].(string)
			_, domain, ok := strings.Cut(old, "@")
			if !ok {
				return fmt.Errorf("administrator.email %q has no domain", old)
			}
			s.email = defaultEmailLocal + "@" + domain
			admin["email"] = s.email
			return nil
		}
	case OtherCA:
		mutate = replaceCA
	}
	l, done, err := s.Lab.Variant(mutate)
	if err != nil {
		return nil, err
	}
	if s.variants == nil {
		s.variants = map[Variant]*confkit.Lab{}
	}
	s.variants[v], s.done = l, append(s.done, done)
	return l, nil
}

// replaceCA writes another valid test CA over the configured certificate
// and key files of the variant.
func replaceCA(cfg map[string]any, dir string) error {
	ca, _ := cfg["certificateAuthority"].(map[string]any)
	if ca == nil {
		return fmt.Errorf("the lab configuration has no certificateAuthority")
	}
	certPath, _ := ca["certificate"].(string)
	key, _ := ca["privateKey"].(map[string]any)
	keyPath, _ := key["path"].(string)
	local := func(p string) (string, error) {
		if rel, ok := strings.CutPrefix(p, secretsMount); ok {
			return filepath.Join(dir, "secrets", rel), nil
		}
		if rel, ok := strings.CutPrefix(p, configMount); ok {
			return filepath.Join(dir, rel), nil
		}
		return "", fmt.Errorf("%s is outside the configuration directory", p)
	}
	cp, err := local(certPath)
	if err != nil {
		return err
	}
	kp, err := local(keyPath)
	if err != nil {
		return err
	}
	certPEM, keyPEM, err := testCA()
	if err != nil {
		return err
	}
	if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(kp, keyPEM, 0o600)
}

func testCA() (certPEM, keyPEM []byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Officina conformance test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), nil
}

// Plan implements Source.
func (s *LabSource) Plan(ctx context.Context, v Variant) (labkit.DeployerResult, error) {
	l, err := s.variant(v)
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	return l.Run(ctx, nil, "plan", "--output", "json")
}

// Apply implements Source.
func (s *LabSource) Apply(ctx context.Context, v Variant) (labkit.DeployerResult, error) {
	l, err := s.variant(v)
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	return l.Run(ctx, nil, "apply", "--output", "json")
}

// RunDocumented implements Source with the lab's own configuration.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

// NewEmail implements Source.
func (s *LabSource) NewEmail() string {
	if s.email == "" {
		_, _ = s.variant(NewEmail)
	}
	return s.email
}

// Snapshot implements Source.
func (s *LabSource) Snapshot(ctx context.Context) (confkit.ClusterSnapshot, error) {
	k, err := s.Lab.Kube()
	if err != nil {
		return nil, err
	}
	return confkit.SnapshotCluster(ctx, k)
}

// Allowed implements Source: the handshake namespace (its jobs and their
// pods) and the two Applications the change goes through.
func (s *LabSource) Allowed(o confkit.Object, _ string) bool {
	if o.Namespace == handshakeNS {
		return true
	}
	return o.Resource == "applications.argoproj.io" && (o.Name == "handshake" || o.Name == RootApplication)
}

// FirstAdmin implements Source: read with the runner's officina-conformance
// client, which may view this one user.
func (s *LabSource) FirstAdmin(ctx context.Context) (AdminUser, error) {
	k, err := s.Lab.Kube()
	if err != nil {
		return AdminUser{}, err
	}
	a, err := labkit.NewSmokeAdmin(ctx, s.Lab.Env, k)
	if err != nil {
		return AdminUser{}, err
	}
	u, err := a.FirstAdmin(ctx)
	if err != nil {
		return AdminUser{}, err
	}
	return AdminUser{ID: u.ID, Email: u.Email, RequiredActions: u.RequiredActions}, nil
}

// HandoverFiles implements Source.
func (s *LabSource) HandoverFiles() ([]string, error) {
	files, err := confkit.StateFiles(filepath.Join(s.Lab.StateDir(), "handover"))
	sort.Strings(files)
	return files, err
}

// CAState implements Source.
func (s *LabSource) CAState(ctx context.Context) (string, error) {
	k, err := s.Lab.Kube()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	sec, err := k.Core.CoreV1().Secrets(caSecretNamespace).Get(ctx, caSecretName, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	h.Write(sec.Data["tls.crt"])
	cm, err := k.Core.CoreV1().ConfigMaps(labCANamespace).Get(ctx, labCAConfigMap, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	keys := make([]string, 0, len(cm.Data))
	for key := range cm.Data {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		h.Write([]byte(key + "=" + cm.Data[key] + "\n"))
	}
	served, err := s.servedIssuer(ctx)
	if err != nil {
		return "", err
	}
	h.Write(served)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// servedIssuer returns the issuer of the certificate the gateway serves for
// argocd.<zone>.
func (s *LabSource) servedIssuer(ctx context.Context) ([]byte, error) {
	cfg, err := labkit.LoadLabConfig(s.Lab.Env)
	if err != nil {
		return nil, err
	}
	d := tls.Dialer{Config: &tls.Config{ServerName: "argocd." + cfg.Lab.DNSZone, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // reads the served chain, verifies nothing
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Ingress.Address, "443"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("the gateway served no certificate")
	}
	return certs[0].RawIssuer, nil
}

// Close implements Source.
func (s *LabSource) Close() {
	for _, d := range s.done {
		d()
	}
	s.done = nil
}
