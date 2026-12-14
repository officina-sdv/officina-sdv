// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// CAChangedMessage is the reason of the ca.changed apply blocker.
const CAChangedMessage = "certificateAuthority: changing the certificate authority of an installed lab is not supported; " +
	"restore the previous CA files, or export the evidence and reset the lab with destroy to install with the new CA"

// The ConfigMap that records the installed CA, written at stage 2.
const (
	LabCANamespace    = "officina-gateway"
	LabCAName         = "lab-ca"
	LabCACertKey      = "certificateSha256"
	LabCAPublicKeyKey = "publicKeySha256"
)

// CAFingerprints are the SHA-256 of a CA certificate and of its public key,
// each as "sha256:<hex>".
type CAFingerprints struct {
	Certificate string
	PublicKey   string
}

// Fingerprints returns the fingerprints of a certificate.
func Fingerprints(cert *x509.Certificate) CAFingerprints {
	c := sha256.Sum256(cert.Raw)
	k := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return CAFingerprints{
		Certificate: "sha256:" + hex.EncodeToString(c[:]),
		PublicKey:   "sha256:" + hex.EncodeToString(k[:]),
	}
}

// checkCA checks the configured CA certificate and, on an installed lab,
// whether it differs from the installed one (changed is then true).
func checkCA(ctx context.Context, o Options) (c *check, changed bool) {
	c = newCheck(NameCA)
	path := o.Config.CertificateAuthority.Certificate
	data, err := os.ReadFile(filepath.Join(o.FileRoot, path)) //nolint:gosec // the path comes from the validated lab configuration
	if err != nil {
		c.fail("", "CA certificate "+path+" cannot be read")
		return c, false
	}
	cert, err := config.ParseCertificatePEM(data)
	if err != nil {
		c.fail("", "CA certificate "+path+" holds no PEM certificate")
		return c, false
	}
	// Validity is judged by the wall clock: Options.Now is the reference of
	// the clock-offset sampling only.
	now := time.Now()
	if now.After(cert.NotAfter) {
		c.fail("", "CA certificate expired on "+cert.NotAfter.UTC().Format(time.RFC3339))
	}
	if now.Before(cert.NotBefore) {
		c.fail("", "CA certificate is not valid before "+cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		c.fail("", "certificate is not a CA certificate (basic constraints CA:TRUE missing)")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		c.fail("", "CA certificate lacks the keyCertSign key usage")
	}
	fp := Fingerprints(cert)
	c.details["subject"] = cert.Subject.String()
	c.details["notAfter"] = cert.NotAfter.UTC().Format(time.RFC3339)
	c.details["certificateSha256"] = fp.Certificate
	c.details["publicKeySha256"] = fp.PublicKey

	if o.Kube == nil {
		return c, false
	}
	cm, err := o.Kube.CoreV1().ConfigMaps(LabCANamespace).Get(ctx, LabCAName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return c, false
	case err != nil:
		c.fail("", "the installed CA cannot be read from ConfigMap "+LabCANamespace+"/"+LabCAName+": "+err.Error())
		return c, false
	}
	return c, cm.Data[LabCACertKey] != fp.Certificate || cm.Data[LabCAPublicKeyKey] != fp.PublicKey
}
