// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package kubecsr obtains a short-lived client certificate through the
// Kubernetes CSR API: it creates a key in memory, submits and approves a
// CertificateSigningRequest for the API client signer and waits for the
// signed certificate. The deployer and the conformance runner use it on an
// existing cluster, whose administrator credential is used for nothing else.
package kubecsr

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// Defaults of a request.
const (
	DefaultLifetime = time.Hour
	defaultTimeout  = 2 * time.Minute
	defaultInterval = time.Second
)

// Request names the certificate to obtain.
type Request struct {
	// Client reaches the cluster with the administrator credential.
	Client kubernetes.Interface
	// Name is the CSR object's name.
	Name         string
	CommonName   string
	Organization []string
	// Lifetime is the requested validity; one hour when zero.
	Lifetime time.Duration
	// Timeout bounds the wait for the signed certificate.
	Timeout, Interval time.Duration
}

// Certificate is the signed certificate and its key, PEM-encoded.
type Certificate struct {
	CertPEM  []byte
	KeyPEM   []byte
	NotAfter time.Time
}

// Issue submits and approves the CSR and returns the signed certificate.
// The key never leaves the process except in the returned value.
func Issue(ctx context.Context, r Request) (*Certificate, error) {
	if r.Client == nil || r.Name == "" || r.CommonName == "" {
		return nil, errors.New("client certificate: incomplete request")
	}
	if r.Lifetime == 0 {
		r.Lifetime = DefaultLifetime
	}
	if r.Timeout == 0 {
		r.Timeout = defaultTimeout
	}
	if r.Interval == 0 {
		r.Interval = defaultInterval
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: r.CommonName, Organization: r.Organization},
	}, key)
	if err != nil {
		return nil, err
	}
	if r.Lifetime < 10*time.Minute || r.Lifetime > 24*time.Hour {
		return nil, fmt.Errorf("client certificate: lifetime %s is outside 10 minutes to 24 hours", r.Lifetime)
	}
	seconds := int32(r.Lifetime / time.Second) //nolint:gosec // bounded to at most one day above
	csrs := r.Client.CertificatesV1().CertificateSigningRequests()
	want := &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: r.Name},
		Spec: certv1.CertificateSigningRequestSpec{
			Request:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
			SignerName:        certv1.KubeAPIServerClientSignerName,
			ExpirationSeconds: &seconds,
			Usages:            []certv1.KeyUsage{certv1.UsageClientAuth},
		},
	}
	csr, err := csrs.Create(ctx, want, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		// A request of the same name from an earlier attempt of this run:
		// its key is gone, so it is replaced.
		if err := csrs.Delete(ctx, r.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("replace the certificate signing request %s: %w", r.Name, err)
		}
		csr, err = csrs.Create(ctx, want, metav1.CreateOptions{})
	}
	if err != nil {
		return nil, fmt.Errorf("submit the certificate signing request %s: %w", r.Name, err)
	}
	csr.Status.Conditions = append(csr.Status.Conditions, certv1.CertificateSigningRequestCondition{
		Type: certv1.CertificateApproved, Status: corev1.ConditionTrue,
		Reason: "OfficinaSelfApproved", Message: "approved by its requester with the cluster's administrator credential",
	})
	if _, err := csrs.UpdateApproval(ctx, r.Name, csr, metav1.UpdateOptions{}); err != nil {
		return nil, fmt.Errorf("approve the certificate signing request %s: %w", r.Name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	for {
		cur, err := csrs.Get(ctx, r.Name, metav1.GetOptions{})
		if err == nil && len(cur.Status.Certificate) > 0 {
			return certificate(cur.Status.Certificate, key, r.CommonName)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the certificate signing request %s was not signed in time", r.Name)
		case <-time.After(r.Interval):
		}
	}
}

func certificate(certPEM []byte, key *ecdsa.PrivateKey, cn string) (*Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("the signed certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the signed certificate is for another key")
	}
	if cert.Subject.CommonName != cn {
		return nil, fmt.Errorf("the signed certificate is for %q", cert.Subject.CommonName)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Certificate{CertPEM: bytes.Clone(certPEM), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		NotAfter: cert.NotAfter}, nil
}

// Kubeconfig returns a kubeconfig that authenticates with the certificate
// only (no token), embedding the certificate, the key and the cluster CA.
func Kubeconfig(server string, caPEM []byte, c *Certificate, user string) ([]byte, error) {
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters["cluster"] = &clientcmdapi.Cluster{Server: server, CertificateAuthorityData: caPEM}
	cfg.AuthInfos[user] = &clientcmdapi.AuthInfo{ClientCertificateData: c.CertPEM, ClientKeyData: c.KeyPEM}
	cfg.Contexts["cluster"] = &clientcmdapi.Context{Cluster: "cluster", AuthInfo: user}
	cfg.CurrentContext = "cluster"
	return clientcmd.Write(*cfg)
}

// AdminCluster reads the server URL and the CA of an administrator
// kubeconfig, for the kubeconfig of the issued certificate.
func AdminCluster(kubeconfig string) (server string, caPEM []byte, err error) {
	cfg, err := clientcmd.LoadFromFile(kubeconfig)
	if err != nil {
		return "", nil, err
	}
	ctxName := cfg.CurrentContext
	c, ok := cfg.Contexts[ctxName]
	if !ok {
		return "", nil, fmt.Errorf("kubeconfig %s has no current context", kubeconfig)
	}
	cl, ok := cfg.Clusters[c.Cluster]
	if !ok {
		return "", nil, fmt.Errorf("kubeconfig %s has no cluster %q", kubeconfig, c.Cluster)
	}
	return cl.Server, cl.CertificateAuthorityData, nil
}
