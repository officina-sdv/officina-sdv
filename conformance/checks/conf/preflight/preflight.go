// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package preflight is the conformance scenario conf.preflight: injected
// faults (a stopped server, wrong DNS, an expired CA, clock offsets, a
// stopped time service) are each reported with the server and the measured
// value; a 3 s offset only warns, while a 6 s offset and a stopped time
// service block apply. On VMs the non-NVMe data disk only warns.
package preflight

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// Name is the public name of the scenario.
const Name = "conf.preflight"

// Check is the registration of conf.preflight.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// Variant names a configuration variant of a fault.
type Variant string

// Configuration variants.
const (
	WrongDNS  Variant = "wrong-dns"
	ExpiredCA Variant = "expired-ca"
)

// Source drives the lab.
type Source interface {
	confkit.Commands
	Driver() driver.Driver
	Servers() []string
	// Variant returns deployer commands that read a variant configuration.
	Variant(v Variant) (confkit.Commands, func(), error)
	// WaitReachable waits until the server answers over SSH again.
	WaitReachable(ctx context.Context, server string) error
	VMLab() bool
	// ServerAddresses are the addresses of the lab's servers, in order.
	ServerAddresses() []string
	// AccessUser is the SSH user of the servers.
	AccessUser() string
	// RunDocumented runs the documented lab-preparation commands.
	confkit.Documented
}

// The documented commands that prepare the lab files: the disk layout
// check, the SSH key and known hosts, and a lab CA under a root CA.
const (
	FormLsblk       = "ssh <user>@<server address> lsblk -o NAME,SIZE,PARTLABEL,FSTYPE,MOUNTPOINT"
	FormSSHKey      = "ssh-keygen -t ed25519 -N '' -C officina-deployer -f secrets/ssh-key"
	FormKeyscan     = "ssh-keyscan -t ed25519 <first server address> <second server address> <third server address> > config/known_hosts"
	FormFingerprint = "ssh-keygen -lf config/known_hosts"
	FormRootKey     = "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out lab-root-ca.key"
	FormRootCert    = `openssl req -x509 -new -key lab-root-ca.key -sha256 -days 3650 -subj "/CN=<lab name> root CA" ` +
		`-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out lab-root-ca.crt`
	FormLabKey   = "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out secrets/lab-ca.key"
	FormLabCSR   = `openssl req -new -key secrets/lab-ca.key -subj "/CN=<lab name> lab CA" -out lab-ca.csr`
	FormLabExt   = `printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > lab-ca.ext`
	FormLabCert  = "openssl x509 -req -in lab-ca.csr -CA lab-root-ca.crt -CAkey lab-root-ca.key -CAcreateserial -sha256 -days 1825 -extfile lab-ca.ext -out lab-ca.crt"
	FormLabChain = "cat lab-ca.crt lab-root-ca.crt > config/lab-ca-chain.crt"
)

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormLsblk, FormSSHKey, FormKeyscan, FormFingerprint, FormRootKey, FormRootCert,
	FormLabKey, FormLabCSR, FormLabExt, FormLabCert, FormLabChain}

// checkChain checks the documented lab CA chain: the lab CA, with path
// length 0, signed by a self-signed root CA.
func checkChain(path string) error {
	data, err := os.ReadFile(path) //nolint:gosec // written by the documented commands
	if err != nil {
		return err
	}
	var certs []*x509.Certificate
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return err
		}
		certs = append(certs, c)
	}
	switch {
	case len(certs) != 2:
		return fmt.Errorf("%d certificates, want the lab CA and the root CA", len(certs))
	case !certs[0].IsCA || !certs[1].IsCA:
		return errors.New("a certificate of the chain is not a CA")
	case certs[0].MaxPathLen != 0 || !certs[0].MaxPathLenZero:
		return fmt.Errorf("the lab CA has path length %d, want 0", certs[0].MaxPathLen)
	case certs[0].CheckSignatureFrom(certs[1]) != nil:
		return errors.New("the lab CA is not signed by the root CA")
	case certs[1].CheckSignatureFrom(certs[1]) != nil:
		return errors.New("the root CA is not self-signed")
	}
	return nil
}

// labFiles prepares the lab files with the documented commands in a new
// working directory and checks what they produced.
func labFiles(ctx context.Context, src Source, docs *confkit.Docs, p *labkit.Problems) error {
	addrs := src.ServerAddresses()
	if len(addrs) < 3 {
		return fmt.Errorf("the lab has %d server addresses, want 3", len(addrs))
	}
	dir, err := os.MkdirTemp("", "officina-conf-labfiles-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for _, sub := range []string{"config", "secrets"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return err
		}
	}
	in := confkit.DocsInput{Dir: dir, Values: map[string]string{
		"<user>": src.AccessUser(), "<server address>": addrs[0],
		"<first server address>": addrs[0], "<second server address>": addrs[1], "<third server address>": addrs[2],
	}}
	res, err := src.RunDocumented(ctx, FormLsblk, in)
	if err != nil {
		return err
	}
	out := string(res.Stdout) + string(res.Stderr)
	if res.ExitCode == 0 && strings.Contains(out, "officina-data") && strings.Contains(out, "officina-ceph") {
		docs.Ran(FormLsblk)
	} else {
		p.Addf("the documented lsblk on %s does not show the partitions officina-data and officina-ceph (exit %d)", addrs[0], res.ExitCode)
	}
	for _, f := range []string{FormSSHKey, FormKeyscan, FormRootKey, FormRootCert, FormLabKey, FormLabCSR, FormLabExt, FormLabCert} {
		if res, ok, err := docs.Run(ctx, src, f, in); err != nil {
			return err
		} else if !ok {
			p.Addf("the documented command %q exited %d", f, res.ExitCode)
		}
	}
	res, err = src.RunDocumented(ctx, FormFingerprint, in)
	if err != nil {
		return err
	}
	if lines := bytes.Count(bytes.TrimSpace(res.Stdout), []byte("\n")) + 1; res.ExitCode == 0 && len(bytes.TrimSpace(res.Stdout)) > 0 && lines >= 3 {
		docs.Ran(FormFingerprint)
	} else {
		p.Addf("the documented fingerprint listing shows no key for every server (exit %d)", res.ExitCode)
	}
	res, err = src.RunDocumented(ctx, FormLabChain, in)
	switch {
	case err != nil:
		return err
	case res.ExitCode != 0:
		p.Addf("the documented command %q exited %d", FormLabChain, res.ExitCode)
	default:
		if err := checkChain(filepath.Join(dir, "config", "lab-ca-chain.crt")); err != nil {
			p.Addf("the documented lab CA chain: %v", err)
		} else {
			docs.Ran(FormLabChain)
		}
	}
	return nil
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

// Fault is the result of one injected fault.
type Fault struct {
	Fault      string `json:"fault"`
	Server     string `json:"server,omitempty"`
	Check      string `json:"check"`
	Verdict    string `json:"verdict"`
	PlanExit   int    `json:"planExit"`
	ApplyExit  *int   `json:"applyExit,omitempty"`
	NamesValue bool   `json:"namesServerAndValue"`
}

func names(r *confkit.PreflightResult, server string, value string) bool {
	if r == nil {
		return false
	}
	b, _ := json.Marshal(r)
	s := string(b)
	return (server == "" || strings.Contains(s, server)) && (value == "" || strings.Contains(strings.ToLower(s), value))
}

type step struct {
	fault   string
	server  string
	check   string
	verdict string // fail, warn or block
	value   string // a word the result must contain besides the server
	blocks  bool   // apply must exit 3
	cmds    confkit.Commands
	inject  func(ctx context.Context) error
	restore func(ctx context.Context) error
}

// Evaluate injects each fault, runs plan (and apply for blocking faults)
// and restores the lab.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	servers := src.Servers()
	if len(servers) < 3 {
		return checks.Report{}, fmt.Errorf("the lab has %d servers, want 3", len(servers))
	}
	target := servers[len(servers)-1]
	d := src.Driver()
	noop := func(context.Context) error { return nil }
	dnsCmds, dnsDone, err := src.Variant(WrongDNS)
	if err != nil {
		return checks.Report{}, err
	}
	defer dnsDone()
	caCmds, caDone, err := src.Variant(ExpiredCA)
	if err != nil {
		return checks.Report{}, err
	}
	defer caDone()

	steps := []step{
		{fault: "server stopped", server: target, check: "preflight.reachability", verdict: "fail", blocks: true, cmds: src,
			inject: func(ctx context.Context) error { return d.PowerOff(ctx, target) },
			restore: func(ctx context.Context) error {
				if err := d.PowerOn(ctx, target); err != nil {
					return err
				}
				return src.WaitReachable(ctx, target)
			}},
		{fault: "wrong DNS", check: "preflight.dns", verdict: "fail", blocks: true, cmds: dnsCmds, inject: noop, restore: noop},
		{fault: "expired CA", check: "preflight.ca", verdict: "fail", value: "expired", blocks: true, cmds: caCmds, inject: noop, restore: noop},
		{fault: "clock +3 s", server: target, check: "preflight.clock", verdict: "warn", value: "offset", cmds: src,
			inject:  func(ctx context.Context) error { return d.SkewClock(ctx, target, 3*time.Second) },
			restore: func(ctx context.Context) error { return d.SkewClock(ctx, target, -3*time.Second) }},
		{fault: "clock +6 s", server: target, check: "preflight.clock", verdict: "block", value: "offset", blocks: true, cmds: src,
			inject:  func(ctx context.Context) error { return d.SkewClock(ctx, target, 6*time.Second) },
			restore: func(ctx context.Context) error { return d.SkewClock(ctx, target, -6*time.Second) }},
		{fault: "time service stopped", server: target, check: "preflight.timesync", verdict: "block", blocks: true, cmds: src,
			inject:  func(ctx context.Context) error { return d.StopTimeService(ctx, target) },
			restore: func(ctx context.Context) error { return d.StartTimeService(ctx, target) }},
	}
	faults := []Fault{}
	for _, s := range steps {
		f, err := runStep(ctx, s, &p)
		if err != nil {
			return checks.Report{}, err
		}
		faults = append(faults, f)
	}

	// On VMs the data disks are not NVMe: a hardware warning that does not block.
	if src.VMLab() {
		res, plan, err := confkit.RunPlan(ctx, src)
		if err != nil {
			return checks.Report{}, err
		}
		hw := (*confkit.PreflightResult)(nil)
		if plan != nil {
			hw = plan.PreflightNamed("preflight.hardware")
		}
		f := Fault{Fault: "data disk not NVMe", Check: "preflight.hardware", PlanExit: res.ExitCode}
		if hw != nil {
			f.Verdict = hw.Verdict
			f.NamesValue = names(hw, "", "nvme")
		}
		if f.Verdict != "warn" || res.ExitCode != confkit.ExitOK || !f.NamesValue {
			p.Addf("data disk not NVMe: preflight.hardware %q, plan exit %d, want a warning naming the disk and exit 0", f.Verdict, res.ExitCode)
		}
		faults = append(faults, f)
	}
	docs := &confkit.Docs{}
	if err := labFiles(ctx, src, docs, &p); err != nil {
		return checks.Report{}, err
	}
	details := map[string]any{"faults": faults}
	docs.Into(details)
	return p.Report(details), nil
}

// ServerAddresses implements Source.
func (s *LabSource) ServerAddresses() []string {
	var out []string
	for _, srv := range labkit.ActiveServers(s.Lab.File) {
		out = append(out, labkit.Host(srv.Address))
	}
	return out
}

// AccessUser implements Source.
func (s *LabSource) AccessUser() string { return s.Lab.File.Access.User }

// RunDocumented implements Source.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

func runStep(ctx context.Context, s step, p *labkit.Problems) (Fault, error) {
	f := Fault{Fault: s.fault, Server: s.server, Check: s.check}
	if err := s.inject(ctx); err != nil {
		return f, fmt.Errorf("inject %s: %w", s.fault, err)
	}
	res, plan, err := confkit.RunPlan(ctx, s.cmds)
	if err == nil && s.blocks {
		var ares labkit.DeployerResult
		if ares, err = s.cmds.Run(ctx, nil, "apply"); err == nil {
			f.ApplyExit = &ares.ExitCode
		}
	}
	if rerr := s.restore(ctx); rerr != nil {
		return f, fmt.Errorf("restore after %s: %w", s.fault, rerr)
	}
	if err != nil {
		return f, err
	}
	f.PlanExit = res.ExitCode
	var r *confkit.PreflightResult
	if plan != nil {
		r = plan.PreflightNamed(s.check)
	}
	if r != nil {
		f.Verdict = r.Verdict
	}
	f.NamesValue = names(r, s.server, s.value)
	if f.Verdict != s.verdict {
		p.Addf("%s: %s is %q, want %q", s.fault, s.check, f.Verdict, s.verdict)
	}
	if !f.NamesValue {
		p.Addf("%s: %s does not name the server and the measured value", s.fault, s.check)
	}
	switch {
	case s.blocks && (f.ApplyExit == nil || *f.ApplyExit != confkit.ExitPreflight):
		p.Addf("%s: apply was not refused with exit 3", s.fault)
	case !s.blocks && f.PlanExit != confkit.ExitOK:
		p.Addf("%s: plan exited %d, a warning must not block", s.fault, f.PlanExit)
	}
	return f, nil
}

// LabSource drives a lab.
type LabSource struct {
	Lab *confkit.Lab
}

// Run runs a deployer command.
func (s *LabSource) Run(ctx context.Context, stdin io.Reader, args ...string) (labkit.DeployerResult, error) {
	return s.Lab.Run(ctx, stdin, args...)
}

// Driver returns the lab driver.
func (s *LabSource) Driver() driver.Driver { return s.Lab.Driver }

// Servers returns the server names.
func (s *LabSource) Servers() []string { return s.Lab.Servers() }

// VMLab reports whether the lab is a VM test lab: the small profile on
// (virtual) servers.
func (s *LabSource) VMLab() bool {
	return s.Lab.Env.Lab.Profile == checksSmallProfile && !s.Lab.Env.Lab.ExistingCluster()
}

// checksSmallProfile is the profile of the workstation test labs.
const checksSmallProfile = "small"

// WaitReachable polls the server over SSH for up to ten minutes.
func (s *LabSource) WaitReachable(ctx context.Context, server string) error {
	srv, err := s.Lab.File.Server(server)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Minute)
	for {
		if _, err := s.Lab.Remote.Run(ctx, srv.Address, []string{"true"}); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("server %s is not reachable again", server)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
		}
	}
}

// Variant writes a variant of the lab's configuration to a temporary copy.
func (s *LabSource) Variant(v Variant) (confkit.Commands, func(), error) {
	dir, err := os.MkdirTemp("", "officina-conf-preflight-")
	if err != nil {
		return nil, nil, err
	}
	done := func() { _ = os.RemoveAll(dir) }
	if err := copyTree(s.Lab.ConfigDir(), dir); err != nil {
		done()
		return nil, nil, err
	}
	cfgPath := filepath.Join(dir, "lab.yaml")
	data, err := os.ReadFile(cfgPath) //nolint:gosec // the copied configuration
	if err != nil {
		done()
		return nil, nil, err
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		done()
		return nil, nil, err
	}
	switch v {
	case WrongDNS:
		// An address no lab name resolves to (TEST-NET-1).
		cfg["ingress"] = map[string]any{"address": "192.0.2.254"}
	case ExpiredCA:
		if err := writeExpiredCA(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "secrets", "ca.key")); err != nil {
			done()
			return nil, nil, err
		}
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		done()
		return nil, nil, err
	}
	if err := os.WriteFile(cfgPath, out, 0o600); err != nil {
		done()
		return nil, nil, err
	}
	return s.Lab.WithConfigDir(dir), done, nil
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		b, err := os.ReadFile(p) //nolint:gosec // the lab's configuration directory
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
}

// writeExpiredCA writes a CA certificate that expired yesterday, with its key.
func writeExpiredCA(certPath, keyPath string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.Unix()), Subject: pkix.Name{CommonName: "Officina SDV expired test CA"},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(0, 0, -1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
}
