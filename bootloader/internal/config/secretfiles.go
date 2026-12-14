// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// maxSecretMode is the widest permission a secret file may have.
const maxSecretMode fs.FileMode = 0o600

// SecretFile is the record of one checked secret file: its field and path only.
type SecretFile struct {
	Field string `json:"field"`
	Path  string `json:"path"`
}

// SecretFileReport is what the deployer records about the secret files: the
// paths and the SHA-256 fingerprint of the CA public key, never file content.
type SecretFileReport struct {
	Files []SecretFile `json:"files"`
	// CAPublicKeySHA256 is "sha256:<hex>" of the CA certificate's
	// SubjectPublicKeyInfo.
	CAPublicKeySHA256 string `json:"caPublicKeySha256"`
}

// CheckSecretFiles checks every SecretFileRef of cfg and the CA certificate
// below root, which stands for the container's file system root ("/" in the
// deployer). Each secret file must exist, be readable and be a regular file
// with mode 0600 or narrower, and the CA key must match the CA certificate.
// Errors name the field and the path, never the file content.
func CheckSecretFiles(cfg *Config, root string) (*SecretFileReport, error) {
	v := &validator{}
	rep := &SecretFileReport{}
	caKey := readSecretFile(v, root, "certificateAuthority.privateKey", cfg.CertificateAuthority.PrivateKey.Path)
	rep.Files = []SecretFile{{Field: "certificateAuthority.privateKey", Path: cfg.CertificateAuthority.PrivateKey.Path}}
	var sshKey []byte
	if ec := cfg.ExistingCluster; ec != nil {
		// The administrator kubeconfig of an existing cluster; there is no
		// SSH key. Its content is read only to request the run's certificate.
		clear(readSecretFile(v, root, "existingCluster.kubeconfig", ec.Kubeconfig.Path))
		rep.Files = append(rep.Files, SecretFile{Field: "existingCluster.kubeconfig", Path: ec.Kubeconfig.Path})
	} else {
		sshKey = readSecretFile(v, root, "access.sshPrivateKey", cfg.Access.SSHPrivateKey.Path)
		rep.Files = append(rep.Files, SecretFile{Field: "access.sshPrivateKey", Path: cfg.Access.SSHPrivateKey.Path})
	}

	cert := readCACertificate(v, root, cfg.CertificateAuthority.Certificate)
	if cert != nil {
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		rep.CAPublicKeySHA256 = "sha256:" + hex.EncodeToString(sum[:])
	}
	if caKey != nil {
		key, err := parsePrivateKey(caKey)
		switch {
		case err != nil:
			v.fail("certificateAuthority.privateKey", "file "+cfg.CertificateAuthority.PrivateKey.Path+" is not a PEM private key")
		case cert != nil && !publicKeyMatches(key, cert.PublicKey):
			v.fail("certificateAuthority.privateKey", "key in "+cfg.CertificateAuthority.PrivateKey.Path+" does not match the CA certificate's public key")
		}
	}
	if sshKey != nil {
		if _, err := ssh.ParseRawPrivateKey(sshKey); err != nil {
			v.fail("access.sshPrivateKey", "file "+cfg.Access.SSHPrivateKey.Path+" is not an unencrypted SSH private key")
		}
	}
	clear(caKey)
	clear(sshKey)
	if len(v.errs) > 0 {
		return nil, refused(v.errs...)
	}
	return rep, nil
}

// readSecretFile returns the content of a secret file, or nil after recording
// why it cannot be used.
func readSecretFile(v *validator, root, field, path string) []byte {
	pathField := field + ".path"
	full := filepath.Join(root, path)
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			v.fail(pathField, "file "+path+" does not exist")
		} else {
			v.fail(pathField, "file "+path+" is not readable")
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		v.fail(pathField, "file "+path+" is not a regular file")
		return nil
	}
	ok := true
	if info.Mode().Perm()&^maxSecretMode != 0 {
		v.fail(pathField, "file "+path+" has mode "+modeString(info.Mode())+"; mode must be 0600 or narrower")
		ok = false
	}
	data, err := os.ReadFile(full) //nolint:gosec // the path comes from the validated lab configuration
	if err != nil {
		v.fail(pathField, "file "+path+" is not readable")
		return nil
	}
	if !ok {
		clear(data)
		return nil
	}
	return data
}

func modeString(m fs.FileMode) string { return fmt.Sprintf("%04o", uint32(m.Perm())) }

func readCACertificate(v *validator, root, path string) *x509.Certificate {
	const field = "certificateAuthority.certificate"
	data, err := os.ReadFile(filepath.Join(root, path)) //nolint:gosec // the path comes from the validated lab configuration
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			v.fail(field, "file "+path+" does not exist")
		} else {
			v.fail(field, "file "+path+" is not readable")
		}
		return nil
	}
	cert, err := ParseCertificatePEM(data)
	if err != nil {
		v.fail(field, "file "+path+" holds no PEM certificate")
		return nil
	}
	return cert
}

// ParseCertificatePEM returns the first certificate of a PEM bundle.
func ParseCertificatePEM(data []byte) (*x509.Certificate, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no PEM certificate")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

func parsePrivateKey(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no PEM private key")
		}
		var key any
		var err error
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, errors.New("unparsable private key")
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("unsupported private key")
		}
		return signer, nil
	}
}

func publicKeyMatches(key crypto.Signer, pub crypto.PublicKey) bool {
	a, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return false
	}
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return false
	}
	return bytes.Equal(a, b)
}
