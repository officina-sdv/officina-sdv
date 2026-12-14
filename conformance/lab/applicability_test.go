// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// repoProfiles is the profile directory of this checkout.
const repoProfiles = "../../charts/officina-sdv/profiles"

// existingClusterScenarios are the scenarios of the contract that need the
// servers (the lab driver): not applicable on an existing cluster.
var existingClusterScenarios = []string{
	"conf.artefact-mismatch", "conf.destroy-guard", "conf.evidence-unavailable", "conf.interrupted",
	"conf.node-remove", "conf.plan-readonly", "conf.pools", "conf.preflight", "conf.restart-all", "conf.unseal-recovery",
}

// applicabilityHarness is a runner whose registry also holds the checks
// whose applicability depends on the profile and the target.
func applicabilityHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.app.profilesDir = repoProfiles
	for _, c := range []struct {
		name    string
		servers bool
	}{
		{"conf.install-time", false}, {"conf.ceph-node-loss", false}, {"conf.test-lab", false}, {"conf.preflight", true},
	} {
		name := c.name
		h.verdicts[name] = checks.Pass
		h.app.registry.MustRegister(checks.Check{Name: name, Suite: checks.SuiteConformance, NeedsServers: c.servers,
			Run: func(_ context.Context, env *checks.Env) (checks.Report, error) {
				h.ran[name]++
				h.options[name] = env.Options
				h.labs = append(h.labs, env.Lab)
				h.kubeconfigs[name] = env.Kube.Kubeconfig
				if data, err := os.ReadFile(env.Kube.Kubeconfig); err == nil {
					h.kubeconfigData[name] = data
				}
				return checks.Report{Verdict: h.verdicts[name]}, nil
			}})
	}
	return h
}

// profileLabFile writes a lab file of the given target whose lab
// configuration names the profile ("" for none: the default minimum).
func (h *harness) profileLabFile(registryHost, profile, target string) string {
	h.t.Helper()
	dir := h.t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	content := "apiVersion: bootloader.officina-sdv.github.io/v1alpha1\nkind: LabConfig\nlab: {name: lab1, dnsZone: lab1.example.org}\n" +
		"git:\n  revision: " + h.head + "\n"
	if profile != "" {
		content += "profile: " + profile + "\n"
	}
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
	p := filepath.Join(dir, "lab.yaml")
	var lab string
	switch target {
	case "kind":
		lab = "name: lab1\ndnsZone: lab1.example.org\ntarget: kind\nconfig: " + cfg + "\n" +
			"kind:\n  cluster: officina-lab1\n  nodeImage: kind-node\n  binary: kind\n" +
			"  stateDir: " + filepath.Join(dir, "state") + "\n  kubeconfig: " + filepath.Join(dir, "kubeconfig") + "\n" +
			"  labCA: " + filepath.Join(dir, "ca.crt") + "\n"
	default:
		if registryHost == "" {
			registryHost = "registry.lab1.example.org:5000"
		}
		lab = "name: lab1\ndnsZone: lab1.example.org\nconfig: " + cfg + "\nregistry: " + registryHost + "\n" +
			"access: {user: officina, sshPrivateKey: /run/secrets/officina/ssh-key, knownHosts: /etc/officina/known_hosts}\n" +
			"servers:\n  - {name: node1, address: 192.0.2.11, vm: vm1}\n  - {name: node2, address: 192.0.2.12, vm: vm2}\n" +
			"  - {name: node3, address: 192.0.2.13, vm: vm3}\nsnapshot: empty\n" +
			"power: {powerOff: [true], powerOn: [true], revertSnapshot: [true]}\n"
	}
	if err := os.WriteFile(p, []byte(lab), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// labRun runs the conformance suite against a lab with a resolvable
// deployer image.
func (h *harness) labRun(t *testing.T, lab string, args ...string) int {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	digest := pushDeployer(t, host, deployerLabels())
	// The lab's registry is the test registry.
	data, err := os.ReadFile(lab)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lab, []byte(strings.ReplaceAll(string(data), "registry.lab1.example.org:5000", host)), 0o600); err != nil {
		t.Fatal(err)
	}
	all := append([]string{"run", "--lab", lab, "--deployer-image", host + "/officina-sdv/officina-bootloader@" + digest, "--state", h.state}, args...)
	return h.run(all...)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func notApplicable(r *Record) map[string]string {
	out := map[string]string{}
	for _, n := range r.NotApplicable {
		out[n.Name] = n.Reason
	}
	return out
}

func TestProfileFlagIsUnknown(t *testing.T) {
	h := applicabilityHarness(t)
	lab := h.profileLabFile("", "small", "servers")
	if code := h.run("run", "--lab", lab, "--suite", "offline", "--profile", "small", "--state", h.state); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(h.err.String(), "unknown option --profile") || len(h.ran) != 0 {
		t.Errorf("stderr %q, checks run %v", h.err.String(), h.ran)
	}
}

func TestRecordCarriesProfileAndTarget(t *testing.T) {
	h := applicabilityHarness(t)
	if code := h.run("run", "--lab", h.profileLabFile("", "small", "servers"), "--suite", "offline", "--state", h.state); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	r := h.records()[0]
	if r.LabProfile != "small" || r.LabTarget != "servers" {
		t.Errorf("record profile %q target %q", r.LabProfile, r.LabTarget)
	}
	// Without profile in the configuration, the lab is on the default.
	h2 := applicabilityHarness(t)
	if code := h2.run("run", "--lab", h2.profileLabFile("", "", "servers"), "--suite", "offline", "--state", h2.state); code != 0 {
		t.Fatalf("exit %d\n%s", code, h2.err.String())
	}
	if r := h2.records()[0]; r.LabProfile != "minimum" || r.LabTarget != "servers" {
		t.Errorf("record profile %q target %q, want minimum and servers", r.LabProfile, r.LabTarget)
	}
}

// The profile and target the lab was installed with must be those of the
// configuration and the lab file.
func TestRecordedProfileMustMatch(t *testing.T) {
	cases := map[string][3]string{ // recorded profile, recorded target, what the message names
		"other profile": {"minimum", "servers", "minimum"},
		"other target":  {"small", "kind", "kind"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := applicabilityHarness(t)
			h.app.recordedProfile = func(context.Context, *checks.Env) (string, string, bool, error) { return c[0], c[1], true, nil }
			code := h.labRun(t, h.profileLabFile("", "small", "servers"), "--suite", "conformance")
			if code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			if !strings.Contains(h.err.String(), c[2]) || len(h.ran) != 0 || len(h.records()) != 0 {
				t.Errorf("stderr %q, checks run %v", h.err.String(), h.ran)
			}
		})
	}
	h := applicabilityHarness(t)
	h.app.recordedProfile = func(context.Context, *checks.Env) (string, string, bool, error) { return "small", "servers", true, nil }
	if code := h.labRun(t, h.profileLabFile("", "small", "servers"), "conf.fake"); code != 0 {
		t.Fatalf("matching record: exit %d\n%s", code, h.err.String())
	}
}

func TestSuiteSkipsWhatDoesNotApply(t *testing.T) {
	cases := []struct {
		profile, target string
		skipped         map[string]string
		ran             []string
	}{
		{"small", "servers", map[string]string{"conf.install-time": "profile", "conf.ceph-node-loss": "profile"},
			[]string{"conf.test-lab", "conf.preflight", "conf.fake"}},
		{"minimum", "servers", map[string]string{"conf.test-lab": "profile"},
			[]string{"conf.install-time", "conf.ceph-node-loss", "conf.preflight", "conf.fake"}},
		{"", "servers", map[string]string{"conf.test-lab": "profile"},
			[]string{"conf.install-time", "conf.ceph-node-loss", "conf.preflight", "conf.fake"}},
	}
	for _, c := range cases {
		t.Run(c.profile+"/"+c.target, func(t *testing.T) {
			h := applicabilityHarness(t)
			if code := h.labRun(t, h.profileLabFile("", c.profile, c.target), "--suite", "conformance"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.err.String())
			}
			for n := range c.skipped {
				if h.ran[n] != 0 {
					t.Errorf("%s ran", n)
				}
			}
			for _, n := range c.ran {
				if h.ran[n] != 1 {
					t.Errorf("%s did not run", n)
				}
			}
			if got := notApplicable(h.records()[0]); !reflect.DeepEqual(got, c.skipped) {
				t.Errorf("notApplicable %v, want %v", got, c.skipped)
			}
		})
	}
}

func TestNamingANonApplicableCheckIsRefused(t *testing.T) {
	h := applicabilityHarness(t)
	if code := h.labRun(t, h.profileLabFile("", "small", "servers"), "conf.install-time"); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(h.err.String(), "conf.install-time") || !strings.Contains(h.err.String(), "profile small") || len(h.ran) != 0 {
		t.Errorf("stderr %q, checks run %v", h.err.String(), h.ran)
	}
	h = applicabilityHarness(t)
	if code := h.labRun(t, h.profileLabFile("", "minimum", "servers"), "conf.test-lab", "--expect-red"); code != 2 {
		t.Fatalf("expect-red: exit %d, want 2", code)
	}
}

// A red run skips the same checks, and its verdict counts only the checks
// that ran.
func TestExpectRedFollowsTheSameRules(t *testing.T) {
	h := applicabilityHarness(t)
	for _, n := range []string{"conf.test-lab", "conf.preflight", "conf.fake"} {
		h.verdicts[n] = checks.Fail
	}
	if code := h.labRun(t, h.profileLabFile("", "small", "servers"), "--suite", "conformance", "--expect-red"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	r := h.records()[0]
	if r.Mode != ModeExpectRed || h.ran["conf.install-time"] != 0 || notApplicable(r)["conf.install-time"] != "profile" {
		t.Errorf("record %+v ran %v", r, h.ran)
	}
}

// kindAdmin is the kind cluster as its administrator kubeconfig reaches it:
// it signs every approved CSR.
func kindAdmin(t *testing.T) (*fake.Clientset, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kind-ca"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ca, _ := x509.ParseCertificate(der)
	admin := fake.NewClientset()
	admin.PrependReactor("update", "certificatesigningrequests", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ua, ok := a.(k8stesting.UpdateAction)
		if !ok || ua.GetSubresource() != "approval" {
			return false, nil, nil
		}
		csr := ua.GetObject().(*certv1.CertificateSigningRequest).DeepCopy()
		for _, c := range csr.Status.Conditions {
			if c.Type == certv1.CertificateApproved && c.Status == corev1.ConditionTrue {
				block, _ := pem.Decode(csr.Spec.Request)
				req, err := x509.ParseCertificateRequest(block.Bytes)
				if err != nil {
					return true, nil, err
				}
				leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: req.Subject, NotBefore: time.Now(),
					NotAfter:    time.Now().Add(time.Duration(*csr.Spec.ExpirationSeconds) * time.Second),
					ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
				d, err := x509.CreateCertificate(rand.Reader, leaf, ca, req.PublicKey, key)
				if err != nil {
					return true, nil, err
				}
				csr.Status.Certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})
			}
		}
		if err := admin.Tracker().Update(certv1.SchemeGroupVersion.WithResource("certificatesigningrequests"), csr, ""); err != nil {
			return true, nil, err
		}
		return true, csr, nil
	})
	return admin, ca
}

func TestExistingClusterLab(t *testing.T) {
	h := applicabilityHarness(t)
	admin, ca := kindAdmin(t)
	lab := h.profileLabFile("", "small", "kind")
	adminKubeconfig := filepath.Join(filepath.Dir(lab), "kubeconfig")
	kc := "apiVersion: v1\nkind: Config\nclusters:\n- name: kind\n  cluster:\n    server: https://127.0.0.1:6443\n" +
		"    certificate-authority-data: " + b64(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})) + "\n" +
		"users:\n- name: admin\n  user: {token: admin-only}\ncontexts:\n- name: kind\n  context: {cluster: kind, user: admin}\ncurrent-context: kind\n"
	if err := os.WriteFile(adminKubeconfig, []byte(kc), 0o600); err != nil {
		t.Fatal(err)
	}
	var usedKubeconfig []string
	h.app.kubeClient = func(path string) (kubernetes.Interface, error) {
		usedKubeconfig = append(usedKubeconfig, path)
		return admin, nil
	}
	if code := h.labRun(t, lab, "--suite", "conformance"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	r := h.records()[0]
	if r.LabProfile != "small" || r.LabTarget != "kind" {
		t.Errorf("record profile %q target %q", r.LabProfile, r.LabTarget)
	}
	want := map[string]string{"conf.install-time": "profile", "conf.ceph-node-loss": "profile", "conf.preflight": "existing-cluster"}
	if got := notApplicable(r); !reflect.DeepEqual(got, want) {
		t.Errorf("notApplicable %v, want %v", got, want)
	}
	if h.ran["conf.test-lab"] != 1 || h.ran["conf.fake"] != 1 {
		t.Errorf("checks run %v", h.ran)
	}
	// The administrator kubeconfig serves the CSR only: once.
	if n := len(slices.DeleteFunc(slices.Clone(usedKubeconfig), func(p string) bool { return p != adminKubeconfig })); n != 1 {
		t.Errorf("administrator kubeconfig used %d times (%v), want once for the CSR", n, usedKubeconfig)
	}
	// The checks get the run's own certificate: O=officina:conformance, one hour.
	var lab0 checks.Lab
	for _, l := range h.labs {
		lab0 = l
	}
	if lab0.Target != checks.TargetKind || lab0.Profile != "small" {
		t.Errorf("checks see lab %+v", lab0)
	}
	runKC := h.kubeconfigs["conf.test-lab"]
	if runKC == "" || runKC == adminKubeconfig {
		t.Fatalf("checks got kubeconfig %q, want the run's own", runKC)
	}
	if _, err := os.Stat(runKC); !os.IsNotExist(err) {
		t.Errorf("the run kubeconfig %s is left after the run: %v", runKC, err)
	}
	cfg, err := clientcmd.Load(h.kubeconfigData["conf.test-lab"])
	if err != nil {
		t.Fatal(err)
	}
	for _, ai := range cfg.AuthInfos {
		if ai.Token != "" {
			t.Error("the run kubeconfig carries a token")
		}
		block, _ := pem.Decode(ai.ClientCertificateData)
		if block == nil {
			t.Fatal("no client certificate in the run kubeconfig")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cert.Subject.Organization, []string{"officina:conformance"}) || time.Until(cert.NotAfter) > time.Hour+time.Minute {
			t.Errorf("run certificate subject %v not after %v", cert.Subject, cert.NotAfter)
		}
	}
	// No lab driver: naming a scenario that needs the servers is refused.
	h2 := applicabilityHarness(t)
	h2.app.kubeClient = func(string) (kubernetes.Interface, error) { a, _ := kindAdmin(t); return a, nil }
	if code := h2.labRun(t, h2.profileLabFile("", "small", "kind"), "conf.preflight"); code != 2 {
		t.Fatalf("conf.preflight on kind: exit %d, want 2", code)
	}
	if !strings.Contains(h2.err.String(), "existing cluster") {
		t.Errorf("stderr %q does not give the reason", h2.err.String())
	}
}

// The list of scenarios that need the servers is derived from each check's
// declaration and equals the contract's list.
func TestExistingClusterListMatchesTheContract(t *testing.T) {
	var got []string
	for _, c := range checks.Default.All() {
		if c.NeedsServers && c.Suite == checks.SuiteConformance {
			got = append(got, c.Name)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, existingClusterScenarios) {
		t.Errorf("scenarios that need the servers %v, want %v", got, existingClusterScenarios)
	}
}
