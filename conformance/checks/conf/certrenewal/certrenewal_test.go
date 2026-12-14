// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package certrenewal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

var t0 = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

type fakeSource struct {
	renewAfter time.Duration // 0: never renewed
	served     string
	noListener bool
	tls        checks.Verdict
	cleaned    bool
}

func (f *fakeSource) Create(context.Context) (Issued, error) {
	return Issued{Serial: "1", NotBefore: t0, NotAfter: t0.Add(Lifetime)}, nil
}
func (f *fakeSource) WaitRenewed(context.Context, string, time.Duration) (Issued, bool, error) {
	if f.renewAfter == 0 {
		return Issued{}, false, nil
	}
	nb := t0.Add(f.renewAfter)
	return Issued{Serial: "2", NotBefore: nb, NotAfter: nb.Add(Lifetime)}, true, nil
}
func (f *fakeSource) ServedSerial(context.Context) (string, error) {
	if f.noListener {
		return "", ErrNoTestListener
	}
	return f.served, nil
}
func (f *fakeSource) SmokeTLS(context.Context) (checks.Verdict, error) { return f.tls, nil }
func (f *fakeSource) Cleanup(context.Context) error                    { f.cleaned = true; return nil }

func good() *fakeSource {
	return &fakeSource{renewAfter: 40 * time.Minute, served: "2", tls: checks.Pass}
}

func TestRenewalPasses(t *testing.T) {
	f := good()
	rep, err := Evaluate(context.Background(), f)
	if err != nil || rep.Verdict != checks.Pass || !f.cleaned {
		t.Fatalf("verdict %s, err %v, cleaned %t: %v", rep.Verdict, err, f.cleaned, rep.Observations)
	}
}

func TestRenewalFailures(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*fakeSource)
		want   string
	}{
		"never renewed": {func(f *fakeSource) { f.renewAfter = 0 }, "not renewed"},
		"renewed early": {func(f *fakeSource) { f.renewAfter = 20 * time.Minute }, "renewed 20m0s after issue"},
		"old served":    {func(f *fakeSource) { f.served = "1" }, "serves serial 1"},
		"no listener":   {func(f *fakeSource) { f.noListener = true }, "no test route"},
		"tls red":       {func(f *fakeSource) { f.tls = checks.Fail }, "smoke.tls is fail"},
	} {
		f := good()
		c.change(f)
		rep, err := Evaluate(context.Background(), f)
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func certPEM(t *testing.T, serial int64) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: t0, NotAfter: t0.Add(Lifetime)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestLabSourceCreateAndCleanup(t *testing.T) {
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: SecretName}, Data: map[string][]byte{"tls.crt": certPEM(t, 7)}}
	s := NewLabSource(&checks.Env{RunID: "01M6", Lab: checks.Lab{DNSZone: "lab1.example.org"}}, labkittest.Kube(sec))
	s.Host = ""
	i, err := s.Create(context.Background())
	if err != nil || i.Serial != "7" || !i.NotBefore.Equal(t0) {
		t.Fatalf("issued %+v, err %v", i, err)
	}
	if _, err := s.ServedSerial(context.Background()); !errors.Is(err, ErrNoTestListener) {
		t.Errorf("served without a host: %v", err)
	}
	if err := s.Cleanup(context.Background()); err != nil {
		t.Errorf("cleanup: %v", err)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
