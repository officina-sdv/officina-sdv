// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// docsFault breaks one documented step of the fake.
var docsFault string

func caChain(pathLen int) []byte {
	now := time.Now()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab1 root CA"}, NotBefore: now, NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, _ := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	labKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lab := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "lab1 lab CA"}, NotBefore: now, NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	labDER, _ := x509.CreateCertificate(rand.Reader, lab, rootCert, &labKey.PublicKey, rootKey)
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: labDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
}

func (f fakeSource) ServerAddresses() []string {
	return []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"}
}
func (f fakeSource) AccessUser() string { return "officina" }

// RunDocumented behaves like the documented lab-preparation commands.
func (f fakeSource) RunDocumented(_ context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	write := func(rel string, data []byte) (labkit.DeployerResult, error) {
		if err := os.WriteFile(filepath.Join(in.Dir, rel), data, 0o600); err != nil {
			return labkit.DeployerResult{ExitCode: 1, Stderr: []byte(err.Error())}, nil
		}
		return labkit.DeployerResult{}, nil
	}
	switch {
	case in.Dir == "":
		return labkit.DeployerResult{ExitCode: 1, Stderr: []byte("no working directory")}, nil
	case strings.HasPrefix(form, "ssh <user>@"):
		if in.Values["<user>"] != "officina" || in.Values["<server address>"] != "192.0.2.11" {
			return labkit.DeployerResult{ExitCode: 255}, nil
		}
		out := "vda 40G\nvdb 200G officina-data ext4 /var/lib/officina\nvdc 500G officina-ceph\n"
		if docsFault == "layout" {
			out = "vda 40G\n"
		}
		return labkit.DeployerResult{Stdout: []byte(out)}, nil
	case strings.HasPrefix(form, "ssh-keygen -t"):
		return write("secrets/ssh-key", []byte("key"))
	case strings.HasPrefix(form, "ssh-keyscan"):
		return write("config/known_hosts", []byte("192.0.2.11 ssh-ed25519 A\n192.0.2.12 ssh-ed25519 B\n192.0.2.13 ssh-ed25519 C\n"))
	case strings.HasPrefix(form, "ssh-keygen -lf"):
		return labkit.DeployerResult{Stdout: []byte("256 SHA256:a 192.0.2.11 (ED25519)\n256 SHA256:b 192.0.2.12 (ED25519)\n256 SHA256:c 192.0.2.13 (ED25519)\n")}, nil
	case strings.HasPrefix(form, "cat lab-ca.crt"):
		pathLen := 0
		if docsFault == "pathlen" {
			pathLen = 2
		}
		return write("config/lab-ca-chain.crt", caChain(pathLen))
	}
	return labkit.DeployerResult{}, nil
}

// The scenario prepares the lab files with the documented commands in a
// working directory of its own and checks what they produced.
func TestPreflightRunsTheDocumentedPreparation(t *testing.T) {
	rep, err := Evaluate(context.Background(), fakeSource{newSim()})
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
	for fault, want := range map[string]string{"layout": "officina-data", "pathlen": "path length"} {
		docsFault = fault
		rep, err := Evaluate(context.Background(), fakeSource{newSim()})
		docsFault = ""
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), want) {
			t.Errorf("%s: verdict %s, err %v, %v", fault, rep.Verdict, err, rep.Observations)
		}
	}
}
