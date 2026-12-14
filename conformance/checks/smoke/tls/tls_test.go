// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	cryptotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, name string) ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * 365 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{cert: c, key: key}
}

func (c ca) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

func (c ca) leaf(t *testing.T, name string, notBefore, notAfter time.Time) []*x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := x509.ParseCertificate(der)
	return []*x509.Certificate{l}
}

type fakeProber struct {
	chains   map[string][]*x509.Certificate // addr -> chain
	versions map[string]map[uint16]bool     // addr -> accepted versions
	http     map[string][2]any              // host -> status, location
	anon     int
	hostKey  ssh.PublicKey
	open     map[string]bool
}

func (f *fakeProber) Handshake(_ context.Context, addr, _ string, v uint16) (Handshake, error) {
	if f.versions[addr][v] {
		return Handshake{Version: v, Chain: f.chains[addr]}, nil
	}
	return Handshake{}, errors.New("protocol version not supported")
}

func (f *fakeProber) HTTP(_ context.Context, host string) (int, string, error) {
	r := f.http[host]
	return r[0].(int), r[1].(string), nil
}

func (f *fakeProber) AnonymousStatus(context.Context, string) (int, error) { return f.anon, nil }

func (f *fakeProber) HostKey(context.Context, string) (ssh.PublicKey, error) { return f.hostKey, nil }

func (f *fakeProber) Reachable(_ context.Context, addr string) bool { return f.open[addr] }

type fakeCluster struct {
	hosts []string
	certs []Certificate
	ca    *x509.CertPool
}

func (f fakeCluster) RouteHostnames(context.Context) ([]string, error)    { return f.hosts, nil }
func (f fakeCluster) Certificates(context.Context) ([]Certificate, error) { return f.certs, nil }
func (f fakeCluster) ClusterCA(context.Context) (*x509.CertPool, error)   { return f.ca, nil }

func modern() map[uint16]bool {
	return map[uint16]bool{cryptotls.VersionTLS13: true, cryptotls.VersionTLS12: true}
}

type lab struct {
	in      Input
	cluster fakeCluster
	probe   *fakeProber
	labCA   ca
}

func newLab(t *testing.T) *lab {
	labCA, clusterCA, public := newCA(t, "lab CA"), newCA(t, "cluster CA"), newCA(t, "public root")
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hostKey, _ := ssh.NewPublicKey(&signer.PublicKey)
	probe := &fakeProber{
		chains:   map[string][]*x509.Certificate{},
		versions: map[string]map[uint16]bool{},
		http:     map[string][2]any{},
		anon:     401,
		hostKey:  hostKey,
		open:     map[string]bool{"192.0.2.11:22": true, "192.0.2.11:6443": true, "192.0.2.10:443": true, "192.0.2.10:80": true},
	}
	for _, h := range []string{"harbor.lab1.example.org", "api.lab1.example.org"} {
		probe.chains[h+":443"] = labCA.leaf(t, h, now.Add(-24*time.Hour), now.Add(48*time.Hour))
		probe.versions[h+":443"] = modern()
		probe.http[h] = [2]any{308, "https://" + h + "/"}
	}
	probe.chains["192.0.2.11:6443"] = clusterCA.leaf(t, "192.0.2.11", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	probe.versions["192.0.2.11:6443"] = modern()
	return &lab{
		in: Input{
			Zone: "lab1.example.org", Ingress: "192.0.2.10", Servers: []string{"192.0.2.11"},
			ConfiguredCA: labCA.pool(), PublicRoots: public.pool(), Now: now, Ports: ScanPorts(),
			HostKeyOK: func(_ string, k ssh.PublicKey) bool { return string(k.Marshal()) == string(hostKey.Marshal()) },
		},
		cluster: fakeCluster{hosts: []string{"harbor.lab1.example.org"}, certs: []Certificate{{Name: "officina-gateway/wildcard", RenewBeforePercentage: 33, Ready: true}}, ca: clusterCA.pool()},
		probe:   probe,
		labCA:   labCA,
	}
}

func (l *lab) evaluate(t *testing.T) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), l.in, l.cluster, l.probe)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestGoodLabPasses(t *testing.T) {
	l := newLab(t)
	rep := l.evaluate(t)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	eps := rep.Details["endpoints"].([]Endpoint)
	if len(eps) != 2 || eps[0].Negotiated != "1.3" || len(eps[0].Refused) != 2 {
		t.Errorf("endpoints = %+v", eps)
	}
	if b := rep.Details["byAddress"].([]ByAddress); len(b) != 2 || b[0].ChainsTo != "cluster-ca" {
		t.Errorf("byAddress = %+v", b)
	}
	if e := rep.Details["exposedPorts"].([]ExposedPort); len(e) != 4 {
		t.Errorf("exposedPorts = %+v", e)
	}
}

func expectFail(t *testing.T, l *lab, want string) {
	t.Helper()
	rep := l.evaluate(t)
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s, want fail", rep.Verdict)
	}
	if !strings.Contains(strings.Join(rep.Observations, "\n"), want) {
		t.Errorf("observations %v do not mention %q", rep.Observations, want)
	}
}

func TestTLSFailures(t *testing.T) {
	t.Run("old version accepted", func(t *testing.T) {
		l := newLab(t)
		l.probe.versions["harbor.lab1.example.org:443"][cryptotls.VersionTLS10] = true
		expectFail(t, l, "TLS [1.0] accepted")
	})
	t.Run("1.3 refused", func(t *testing.T) {
		l := newLab(t)
		delete(l.probe.versions["harbor.lab1.example.org:443"], cryptotls.VersionTLS13)
		expectFail(t, l, "TLS 1.3 refused")
	})
	t.Run("wrong CA", func(t *testing.T) {
		l := newLab(t)
		other := newCA(t, "other")
		l.probe.chains["harbor.lab1.example.org:443"] = other.leaf(t, "harbor.lab1.example.org", now.Add(-time.Hour), now.Add(48*time.Hour))
		expectFail(t, l, "does not validate to the configured CA")
	})
	t.Run("short lifetime left", func(t *testing.T) {
		l := newLab(t)
		l.probe.chains["harbor.lab1.example.org:443"] = l.labCA.leaf(t, "harbor.lab1.example.org", now.Add(-80*time.Hour), now.Add(10*time.Hour))
		expectFail(t, l, "lifetime left")
	})
	t.Run("http not redirected", func(t *testing.T) {
		l := newLab(t)
		l.probe.http["harbor.lab1.example.org"] = [2]any{200, ""}
		expectFail(t, l, "plain HTTP answered 200")
	})
	t.Run("renewal percentage", func(t *testing.T) {
		l := newLab(t)
		l.cluster.certs = []Certificate{{Name: "x/y", RenewBeforePercentage: 10, Ready: true}}
		expectFail(t, l, "renews at 10%")
	})
	t.Run("api server with configured CA", func(t *testing.T) {
		l := newLab(t)
		l.probe.chains["192.0.2.11:6443"] = l.labCA.leaf(t, "192.0.2.11", now.Add(-time.Hour), now.Add(48*time.Hour))
		expectFail(t, l, "validates to configured-ca")
	})
	t.Run("anonymous allowed", func(t *testing.T) {
		l := newLab(t)
		l.probe.anon = 200
		expectFail(t, l, "unauthenticated GET /api answered 200")
	})
	t.Run("host key changed", func(t *testing.T) {
		l := newLab(t)
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		l.probe.hostKey, _ = ssh.NewPublicKey(&k.PublicKey)
		expectFail(t, l, "SSH host key")
	})
	t.Run("etcd port exposed", func(t *testing.T) {
		l := newLab(t)
		l.probe.open["192.0.2.11:2379"] = true
		expectFail(t, l, "port 2379 on 192.0.2.11")
	})
}

func TestScanPorts(t *testing.T) {
	ports := ScanPorts()
	seen := map[int]bool{}
	for _, p := range ports {
		if seen[p] {
			t.Errorf("port %d listed twice", p)
		}
		seen[p] = true
	}
	for _, p := range []int{22, 80, 443, 6443, 9345, 2379, 2380, 10250, 4240, 8472, 3300, 6789, 6800, 7300, 10249, 10259} {
		if !seen[p] {
			t.Errorf("port %d not scanned", p)
		}
	}
}

func TestKubeCluster(t *testing.T) {
	c := newCA(t, "cluster CA")
	route := labkittest.Object("gateway.networking.k8s.io/v1", "HTTPRoute", "harbor", "harbor", map[string]any{"spec": map[string]any{"hostnames": []any{"harbor.lab1.example.org"}}})
	cert := labkittest.Object("cert-manager.io/v1", "Certificate", "officina-gateway", "wildcard", map[string]any{
		"spec":   map[string]any{"renewBeforePercentage": int64(33)},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}},
	})
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-root-ca.crt"}, Data: map[string]string{"ca.crt": pemOf(c.cert)}}
	k := kubeCluster{labkittest.Kube(route, cert, cm)}
	hosts, err := k.RouteHostnames(context.Background())
	if err != nil || len(hosts) != 1 || hosts[0] != "harbor.lab1.example.org" {
		t.Errorf("hosts %v, err %v", hosts, err)
	}
	certs, err := k.Certificates(context.Background())
	if err != nil || len(certs) != 1 || certs[0].RenewBeforePercentage != 33 || !certs[0].Ready {
		t.Errorf("certs %+v, err %v", certs, err)
	}
	if _, err := k.ClusterCA(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
