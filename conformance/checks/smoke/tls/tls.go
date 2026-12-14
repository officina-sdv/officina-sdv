// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package tls is the smoke check smoke.tls: TLS 1.2 and 1.3 only, with
// certificates of the configured CA, on every named endpoint; the API servers
// by address with the cluster CA; pinned SSH host keys; renewal at one third
// of the lifetime; and no inter-node port reachable from outside the lab.
package tls

import (
	"context"
	"crypto/sha256"
	cryptotls "crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.tls"

// Check is the registration of smoke.tls.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// Versions are the TLS versions tried, newest first.
var Versions = []uint16{cryptotls.VersionTLS13, cryptotls.VersionTLS12, cryptotls.VersionTLS11, cryptotls.VersionTLS10}

// VersionName returns the short name of a TLS version.
func VersionName(v uint16) string {
	switch v {
	case cryptotls.VersionTLS13:
		return "1.3"
	case cryptotls.VersionTLS12:
		return "1.2"
	case cryptotls.VersionTLS11:
		return "1.1"
	case cryptotls.VersionTLS10:
		return "1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

func accepted(v uint16) bool { return v >= cryptotls.VersionTLS12 }

// AllowedPorts are the only ports that may be reachable from outside the lab.
var AllowedPorts = map[int]bool{22: true, 80: true, 443: true, 6443: true}

// ScanPorts are the ports scanned on every server and the ingress address:
// the allowed ones and the node port list (RKE2 supervisor, etcd, kubelet,
// Cilium health and VXLAN, Ceph monitors and daemons, node metrics).
func ScanPorts() []int {
	ports := []int{22, 80, 443, 6443, 9345, 2379, 2380, 10250, 4240, 8472, 3300, 6789}
	for p := 6800; p <= 7300; p++ {
		ports = append(ports, p)
	}
	for p := 10249; p <= 10259; p++ {
		if p != 10250 {
			ports = append(ports, p)
		}
	}
	return ports
}

// Handshake is a completed TLS handshake.
type Handshake struct {
	Version uint16
	Chain   []*x509.Certificate
}

// Prober makes the network probes of the check.
type Prober interface {
	// Handshake tries one TLS version; an error means the version was refused.
	Handshake(ctx context.Context, addr, sni string, version uint16) (Handshake, error)
	// HTTP sends a plain HTTP GET to the host and returns the status and
	// the Location header, without following redirects.
	HTTP(ctx context.Context, host string) (int, string, error)
	// AnonymousStatus sends an unauthenticated GET /api to an API server.
	AnonymousStatus(ctx context.Context, addr string) (int, error)
	// HostKey returns the SSH host key a server presents.
	HostKey(ctx context.Context, addr string) (ssh.PublicKey, error)
	// Reachable reports whether a TCP connection to addr succeeds.
	Reachable(ctx context.Context, addr string) bool
}

// Certificate is a cert-manager Certificate. DefaultRenewal is set when it
// has no renewBefore, renewBeforePercentage or renewal setting: cert-manager
// then renews it two thirds through its lifetime, with a third left.
type Certificate struct {
	Name                  string `json:"name"`
	RenewBeforePercentage int    `json:"renewBeforePercentage"`
	DefaultRenewal        bool   `json:"defaultRenewal,omitempty"`
	Ready                 bool   `json:"ready"`
}

// Cluster reads what the check needs from the cluster.
type Cluster interface {
	RouteHostnames(ctx context.Context) ([]string, error)
	Certificates(ctx context.Context) ([]Certificate, error)
	ClusterCA(ctx context.Context) (*x509.CertPool, error)
}

// Input is the lab under test.
type Input struct {
	Zone         string
	Ingress      string
	Servers      []string
	ConfiguredCA *x509.CertPool
	// PublicRoots are the public roots a certificate must not chain to; the
	// system roots when nil.
	PublicRoots *x509.CertPool
	// HostKeyOK reports whether a server's SSH host key is the pinned one.
	HostKeyOK func(addr string, key ssh.PublicKey) bool
	Now       time.Time
	Ports     []int
	// ExistingCluster marks a lab on an existing cluster: it has no
	// servers to reach over SSH or by address, and no api.<zone> name.
	ExistingCluster bool
}

// The parts that do not apply on an existing cluster.
var existingClusterParts = []string{"ssh", "api-by-address", "api-name"}

// Endpoint is the result of one named endpoint.
type Endpoint struct {
	Host              string   `json:"host"`
	Negotiated        string   `json:"negotiated"`
	Refused           []string `json:"refused"`
	Issuer            string   `json:"issuer"`
	Fingerprint       string   `json:"fingerprint"`
	NotAfter          string   `json:"notAfter"`
	RemainingFraction float64  `json:"remainingFraction"`
	HTTPStatus        int      `json:"httpStatus"`
}

// ByAddress is the result of one API server probe by address.
type ByAddress struct {
	Address         string   `json:"address"`
	Port            int      `json:"port"`
	SNI             string   `json:"sni"`
	Negotiated      string   `json:"negotiated"`
	Refused         []string `json:"refused"`
	Issuer          string   `json:"issuer"`
	ChainsTo        string   `json:"chainsTo"`
	AnonymousStatus int      `json:"anonymousStatus"`
	HostKeyMatches  bool     `json:"hostKeyMatches"`
}

// ExposedPort is a port found reachable from outside the lab.
type ExposedPort struct {
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Reachable bool   `json:"reachable"`
	Allowed   bool   `json:"allowed"`
}

type sources struct {
	cluster Cluster
	probe   Prober
	in      Input
}

var newSources = func(env *checks.Env) (*sources, error) {
	cfg, err := labkit.LoadLabConfig(env)
	if err != nil {
		return nil, err
	}
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	ca := env.RootCAs
	if ca == nil {
		if ca, err = cfg.CAPool(); err != nil {
			return nil, err
		}
	}
	lab, err := labkit.LabOf(context.Background(), env, k)
	if err != nil {
		return nil, err
	}
	in := Input{
		Zone: cfg.Lab.DNSZone, Ingress: cfg.Ingress.Address, ExistingCluster: lab.ExistingCluster(),
		ConfiguredCA: ca, Now: time.Now(), Ports: ScanPorts(),
	}
	if !in.ExistingCluster {
		hostKeys, err := knownhosts.New(cfg.Path(cfg.Access.KnownHosts))
		if err != nil {
			return nil, fmt.Errorf("pinned host keys: %w", err)
		}
		in.Servers, in.HostKeyOK = cfg.ServerAddresses(), knownHostsOK(hostKeys)
	}
	return &sources{cluster: kubeCluster{k}, probe: NetProber{Timeout: 5 * time.Second}, in: in}, nil
}

func knownHostsOK(cb ssh.HostKeyCallback) func(string, ssh.PublicKey) bool {
	return func(addr string, key ssh.PublicKey) bool {
		host := labkit.Host(addr)
		return cb(net.JoinHostPort(host, "22"), &net.TCPAddr{IP: net.ParseIP(host), Port: 22}, key) == nil
	}
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	s, err := newSources(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, s.in, s.cluster, s.probe)
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func chainsTo(chain []*x509.Certificate, roots *x509.CertPool, name string, now time.Time) bool {
	if len(chain) == 0 || roots == nil {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name, CurrentTime: now})
	return err == nil
}

// tryVersions handshakes at every version and returns the newest accepted
// one, its chain and the refused versions.
func tryVersions(ctx context.Context, p Prober, addr, sni string) (Handshake, []string, []string) {
	var best Handshake
	refused, acceptedOld := []string{}, []string{}
	for _, v := range Versions {
		h, err := p.Handshake(ctx, addr, sni, v)
		if err != nil {
			refused = append(refused, VersionName(v))
			continue
		}
		if best.Version == 0 {
			best = h
		}
		if !accepted(v) {
			acceptedOld = append(acceptedOld, VersionName(v))
		}
	}
	return best, refused, acceptedOld
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Evaluate probes the lab and applies the pass rules.
func Evaluate(ctx context.Context, in Input, cluster Cluster, probe Prober) (checks.Report, error) {
	var p labkit.Problems
	public := in.PublicRoots
	if public == nil {
		if sys, err := x509.SystemCertPool(); err == nil {
			public = sys
		} else {
			public = x509.NewCertPool()
		}
	}
	hosts, err := cluster.RouteHostnames(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	servers := in.Servers
	if in.ExistingCluster {
		servers = nil
	} else {
		hosts = append(hosts, "api."+in.Zone)
	}
	sort.Strings(hosts)
	endpoints := []Endpoint{}
	for i, h := range hosts {
		if i > 0 && hosts[i-1] == h {
			continue
		}
		endpoints = append(endpoints, probeEndpoint(ctx, in, probe, public, h, &p))
	}

	certs, err := cluster.Certificates(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	for _, c := range certs {
		if !c.DefaultRenewal && c.RenewBeforePercentage != 33 {
			p.Addf("Certificate %s renews at %d%% remaining, want 33", c.Name, c.RenewBeforePercentage)
		}
		if !c.Ready {
			p.Addf("Certificate %s is not Ready", c.Name)
		}
	}

	clusterCA, err := cluster.ClusterCA(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	byAddr := []ByAddress{}
	for _, a := range servers {
		host := labkit.Host(a)
		key, keyErr := probe.HostKey(ctx, net.JoinHostPort(host, "22"))
		keyOK := keyErr == nil && in.HostKeyOK != nil && in.HostKeyOK(host, key)
		if !keyOK {
			p.Addf("server %s: SSH host key does not match the pinned one", host)
		}
		status, statusErr := probe.AnonymousStatus(ctx, net.JoinHostPort(host, "6443"))
		if statusErr != nil || (status != 401 && status != 403) {
			p.Addf("server %s:6443: unauthenticated GET /api answered %d, want 401 or 403", host, status)
		}
		for _, sni := range []string{"", host} {
			best, refused, old := tryVersions(ctx, probe, net.JoinHostPort(host, "6443"), sni)
			b := ByAddress{Address: host, Port: 6443, SNI: sni, Refused: refused, AnonymousStatus: status, HostKeyMatches: keyOK, ChainsTo: "none"}
			if best.Version == 0 {
				p.Addf("server %s:6443 (sni %q): no TLS version accepted", host, sni)
			} else {
				b.Negotiated = VersionName(best.Version)
				b.Issuer = best.Chain[0].Issuer.String()
				switch {
				case chainsTo(best.Chain, in.ConfiguredCA, host, in.Now):
					b.ChainsTo = "configured-ca"
				case chainsTo(best.Chain, public, host, in.Now):
					b.ChainsTo = "public"
				case chainsTo(best.Chain, clusterCA, host, in.Now):
					b.ChainsTo = "cluster-ca"
				}
				if b.ChainsTo != "cluster-ca" {
					p.Addf("server %s:6443 (sni %q): chain validates to %s, want only the cluster CA", host, sni, b.ChainsTo)
				}
			}
			if len(old) > 0 {
				p.Addf("server %s:6443 (sni %q): TLS %v accepted", host, sni, old)
			}
			byAddr = append(byAddr, b)
		}
	}

	exposed := scan(ctx, probe, append(append([]string{}, servers...), in.Ingress), in.Ports)
	for _, e := range exposed {
		if !e.Allowed {
			p.Addf("port %d on %s is reachable from outside the lab", e.Port, e.Address)
		}
	}
	if certs == nil {
		certs = []Certificate{}
	}
	details := map[string]any{
		"endpoints":    endpoints,
		"byAddress":    byAddr,
		"certificates": certs,
		"exposedPorts": exposed,
	}
	if in.ExistingCluster {
		na := make([]checks.NotApplicablePart, 0, len(existingClusterParts))
		for _, part := range existingClusterParts {
			na = append(na, checks.NotApplicablePart{Part: part, Reason: checks.ReasonExistingCluster})
		}
		details["notApplicable"] = na
	}
	return p.Report(details), nil
}

func probeEndpoint(ctx context.Context, in Input, probe Prober, public *x509.CertPool, host string, p *labkit.Problems) Endpoint {
	best, refused, old := tryVersions(ctx, probe, net.JoinHostPort(host, "443"), host)
	e := Endpoint{Host: host, Refused: refused}
	for _, v := range []string{"1.3", "1.2"} {
		if contains(refused, v) {
			p.Addf("%s: TLS %s refused", host, v)
		}
	}
	if len(old) > 0 {
		p.Addf("%s: TLS %v accepted", host, old)
	}
	if best.Version != 0 && len(best.Chain) > 0 {
		leaf := best.Chain[0]
		e.Negotiated = VersionName(best.Version)
		e.Issuer = leaf.Issuer.String()
		e.Fingerprint = fingerprint(leaf)
		e.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 0 {
			e.RemainingFraction = float64(leaf.NotAfter.Sub(in.Now)) / float64(life)
		}
		if !chainsTo(best.Chain, in.ConfiguredCA, host, in.Now) {
			p.Addf("%s: the served chain does not validate to the configured CA", host)
		}
		if chainsTo(best.Chain, public, host, in.Now) {
			p.Addf("%s: the served chain validates to a public root", host)
		}
		if e.RemainingFraction <= 1.0/3 {
			p.Addf("%s: the certificate has %.0f%% of its lifetime left, want more than one third", host, e.RemainingFraction*100)
		}
	}
	status, loc, err := probe.HTTP(ctx, host)
	e.HTTPStatus = status
	if err != nil || (status != 301 && status != 308) || len(loc) < 8 || loc[:8] != "https://" {
		p.Addf("%s: plain HTTP answered %d (Location %q), want 301 or 308 to https://", host, status, loc)
	}
	return e
}

// scan connects to every port of every address, in parallel, and returns
// the reachable ones.
func scan(ctx context.Context, probe Prober, addrs []string, ports []int) []ExposedPort {
	type job struct {
		addr string
		port int
	}
	jobs := make(chan job)
	var mu sync.Mutex
	out := []ExposedPort{}
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if probe.Reachable(ctx, net.JoinHostPort(j.addr, strconv.Itoa(j.port))) {
					mu.Lock()
					out = append(out, ExposedPort{Address: j.addr, Port: j.port, Reachable: true, Allowed: AllowedPorts[j.port]})
					mu.Unlock()
				}
			}
		}()
	}
	for _, a := range addrs {
		if a == "" {
			continue
		}
		for _, port := range ports {
			jobs <- job{labkit.Host(a), port}
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// NetProber probes over the network from where the check runs.
type NetProber struct {
	Timeout time.Duration
}

func (n NetProber) dial(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: n.Timeout}
	return d.DialContext(ctx, "tcp", addr)
}

func allSuites() []uint16 {
	var ids []uint16
	for _, s := range cryptotls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range cryptotls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// Handshake connects and handshakes at exactly one TLS version. The chain
// is returned unverified; the check verifies it against each root set.
func (n NetProber) Handshake(ctx context.Context, addr, sni string, version uint16) (Handshake, error) {
	c, err := n.dial(ctx, addr)
	if err != nil {
		return Handshake{}, err
	}
	defer func() { _ = c.Close() }()
	cfg := &cryptotls.Config{
		ServerName: sni, MinVersion: version, MaxVersion: version, CipherSuites: allSuites(),
		InsecureSkipVerify: true, //nolint:gosec // the chain is verified by the check against each root set
	}
	tc := cryptotls.Client(c, cfg)
	hctx, cancel := context.WithTimeout(ctx, n.Timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return Handshake{}, err
	}
	st := tc.ConnectionState()
	return Handshake{Version: st.Version, Chain: st.PeerCertificates}, nil
}

// HTTP sends a plain HTTP request to the host on port 80.
func (n NetProber) HTTP(ctx context.Context, host string) (int, string, error) {
	return labkit.HTTPStatus(ctx, &cryptoClient, "GET", "http://"+host+"/")
}

var cryptoClient = newPlainClient()

// AnonymousStatus sends GET /api without credentials.
func (n NetProber) AnonymousStatus(ctx context.Context, addr string) (int, error) {
	status, _, err := labkit.HTTPStatus(ctx, &insecureClient, "GET", "https://"+addr+"/api")
	return status, err
}

var insecureClient = newInsecureClient()

// HostKey reads the host key a server presents, without authenticating.
func (n NetProber) HostKey(ctx context.Context, addr string) (ssh.PublicKey, error) {
	c, err := n.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	var key ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:    "officina-smoke",
		Timeout: n.Timeout,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errors.New("host key read")
		},
	}
	_, _, _, _ = ssh.NewClientConn(c, addr, cfg)
	if key == nil {
		return nil, fmt.Errorf("%s presented no host key", addr)
	}
	return key, nil
}

// Reachable reports whether a TCP connection succeeds.
func (n NetProber) Reachable(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
