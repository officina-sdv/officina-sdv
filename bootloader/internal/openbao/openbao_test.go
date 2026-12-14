// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

const caKeyPEM = "-----BEGIN EC PRIVATE KEY-----\nTESTCAKEYcanaryCANARY0123456789\n-----END EC PRIVATE KEY-----\n"

// scriptedShares is a ShareReader that returns fixed answers and records
// every request.
type scriptedShares struct {
	answers [][]string
	asked   []openbao.ShareSet
}

func (s *scriptedShares) ReadShares(_ context.Context, set openbao.ShareSet, n int) ([]string, error) {
	s.asked = append(s.asked, set)
	if len(s.answers) == 0 {
		return nil, fmt.Errorf("no answer scripted for %d %s shares", n, set)
	}
	a := s.answers[0]
	s.answers = s.answers[1:]
	return a, nil
}

type setupEnv struct {
	bao      *fakeBao
	kube     *fake.Clientset
	state    string
	terminal *bytes.Buffer
	log      *bytes.Buffer
	shares   *scriptedShares
	audits   []string
	resets   int
	key      []byte
	// prepared is set once stage 1 has written the unseal-key shares.
	prepared bool
}

func newSetupEnv(t *testing.T) *setupEnv {
	t.Helper()
	e := &setupEnv{
		bao:      newFakeBao(t),
		kube:     fake.NewClientset(),
		state:    t.TempDir(),
		terminal: &bytes.Buffer{},
		log:      &bytes.Buffer{},
		shares:   &scriptedShares{},
		key:      make([]byte, 32),
	}
	if _, err := rand.Read(e.key); err != nil {
		t.Fatal(err)
	}
	return e
}

// setup returns the stage-3 setup of a run. As stage 1 of the first run
// would, the first call writes the unseal-key shares of the generated key
// to the hand-over file before OpenBao exists; the setup itself never sees
// the unseal key.
func (e *setupEnv) setup(runID string) *openbao.Setup {
	if !e.prepared {
		if _, err := openbao.WriteUnsealShares(e.state, runID, e.key, e.terminal); err != nil {
			panic(err)
		}
		e.prepared = true
	}
	return &openbao.Setup{
		Client:   openbao.NewClient(e.bao.srv.URL, e.bao.srv.Client()),
		Kube:     e.kube,
		StateDir: e.state,
		RunID:    runID,
		CAKeyPEM: []byte(caKeyPEM),
		Terminal: e.terminal,
		Log:      e.log,
		Shares:   e.shares,
		ResetStorage: func(context.Context) error {
			e.resets++
			e.bao.mu.Lock()
			defer e.bao.mu.Unlock()
			e.bao.reset()
			return nil
		},
		Audit: func(_ context.Context, action string) error {
			e.audits = append(e.audits, action)
			return nil
		},
	}
}

func (e *setupEnv) configMap(t *testing.T, name string) map[string]string {
	t.Helper()
	cm, err := e.kube.CoreV1().ConfigMaps(openbao.SystemNamespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		return nil
	}
	return cm.Data
}

func runSetup(t *testing.T, e *setupEnv, runID string) openbao.Result {
	t.Helper()
	res, err := e.setup(runID).Run(context.Background())
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	return res
}

func TestShareSplitAndCombine(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	shares, err := openbao.SplitUnsealKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 5 {
		t.Fatalf("got %d unseal-key shares, want 5", len(shares))
	}
	var lines []string
	for _, s := range shares {
		if s.Set != openbao.UnsealKeySet {
			t.Errorf("share %d has set %q", s.Index, s.Set)
		}
		line := s.String()
		if !strings.Contains(line, string(openbao.UnsealKeySet)) {
			t.Errorf("share line %q carries no set tag", line)
		}
		back, err := openbao.ParseShare(line)
		if err != nil || back != s {
			t.Errorf("round trip of %q: %+v %v", line, back, err)
		}
		lines = append(lines, line)
	}
	// Any three shares rebuild the key.
	for _, pick := range [][]int{{0, 1, 2}, {0, 2, 4}, {1, 3, 4}, {4, 3, 2}} {
		got, err := openbao.CombineShares(openbao.UnsealKeySet, []string{lines[pick[0]], lines[pick[1]], lines[pick[2]]})
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("shares %v: %x %v", pick, got, err)
		}
	}
	// Two do not.
	if _, err := openbao.CombineShares(openbao.UnsealKeySet, lines[:2]); err == nil {
		t.Error("two shares rebuilt the key")
	}
	// A share of the other set is refused with a message naming its set.
	rec := openbao.NewShare(openbao.RecoverySet, 1, "cmVjb3Zlcnk=").String()
	_, err = openbao.CombineShares(openbao.UnsealKeySet, []string{lines[0], lines[1], rec})
	if err == nil || !strings.Contains(err.Error(), "recovery") {
		t.Errorf("recovery share accepted as an unseal-key share: %v", err)
	}
	if strings.Contains(fmt.Sprint(err), "cmVjb3Zlcnk=") {
		t.Error("error message shows share material")
	}
}

func TestHandoverPath(t *testing.T) {
	got := openbao.HandoverPath(openbao.DefaultStateDir, "01JBQ5X3Z9K8M2N4P6R7T0V1W2")
	want := "/var/lib/officina-bootloader/handover/recovery-shares-01JBQ5X3Z9K8M2N4P6R7T0V1W2.txt"
	if got != want {
		t.Errorf("hand-over path %q, want %q", got, want)
	}
}

func TestFirstInstall(t *testing.T) {
	e := newSetupEnv(t)
	authenticated := 0
	e.bao.onRequest = func(r baoRequest) {
		if r.Token == "" {
			return
		}
		authenticated++
		if authenticated == 1 && (r.Method != http.MethodGet || r.Path != "sys/audit") {
			t.Errorf("first authenticated request is %s %s, want the check of the declared audit devices", r.Method, r.Path)
		}
	}
	res := runSetup(t, e, "run1")
	b := e.bao

	// init ran once, with the static seal's recovery shares 5/3.
	if len(b.initBodies) != 1 {
		t.Fatalf("init ran %d times", len(b.initBodies))
	}
	ib := b.initBodies[0]
	if ib["recovery_shares"] != float64(5) || ib["recovery_threshold"] != float64(3) {
		t.Errorf("init request %v, want recovery_shares 5 and recovery_threshold 3", ib)
	}

	// The file audit device writes to the persistent audit volume.
	var dev map[string]any
	for _, d := range b.audits {
		if d["type"] == "file" {
			dev = d
		}
	}
	if dev == nil {
		t.Fatal("no file audit device")
	}
	opts, _ := dev["options"].(map[string]any)
	if fp, _ := opts["file_path"].(string); fp != openbao.AuditFilePath || !strings.HasPrefix(fp, "/openbao/audit/") {
		t.Errorf("audit file path %q, want %q on the audit volume", fp, openbao.AuditFilePath)
	}

	// KV version 2 at kv/, transit with a non-exportable ECDSA P-256 key.
	kv := b.mounts["kv/"]
	if kv == nil || kv["type"] != "kv" {
		t.Fatalf("kv mount %v", kv)
	}
	if o, _ := kv["options"].(map[string]any); o["version"] != "2" {
		t.Errorf("kv mount options %v, want version 2", kv["options"])
	}
	if b.mounts["transit/"] == nil || b.mounts["transit/"]["type"] != "transit" {
		t.Errorf("transit mount %v", b.mounts["transit/"])
	}
	key := b.transit[openbao.SigningKey]
	if key == nil || key["type"] != "ecdsa-p256" || key["exportable"] == true || key["allow_plaintext_backup"] == true {
		t.Errorf("signing key %s: %v", openbao.SigningKey, key)
	}

	// Kubernetes auth with one role per consumer, each bound to its own
	// service account and its own policy.
	if b.auths["kubernetes/"] == nil || b.auths["kubernetes/"]["type"] != "kubernetes" {
		t.Errorf("kubernetes auth %v", b.auths["kubernetes/"])
	}
	// officina-handshake's service accounts are checked by
	// TestRotationWorkflowSharesTheHandshakeRole.
	wantSA := map[string][2]string{
		"external-secrets":    {"external-secrets", "external-secrets"},
		"officina-bootloader": {"officina-bootloader", "officina-system"},
	}
	for role, sa := range wantSA {
		r := b.roles[role]
		if r == nil {
			t.Errorf("role %s missing", role)
			continue
		}
		if got := strList(r["bound_service_account_names"]); !slices.Equal(got, []string{sa[0]}) {
			t.Errorf("role %s service accounts %v", role, got)
		}
		if got := strList(r["bound_service_account_namespaces"]); !slices.Equal(got, []string{sa[1]}) {
			t.Errorf("role %s namespaces %v", role, got)
		}
		pols := strList(r["policies"])
		if r["token_policies"] != nil {
			pols = strList(r["token_policies"])
		}
		if !slices.Equal(pols, []string{role}) {
			t.Errorf("role %s policies %v, want [%s]", role, pols, role)
		}
		if b.policies[role] != openbao.Policies()[role] || b.policies[role] == "" {
			t.Errorf("installed policy %s differs from Policies()", role)
		}
	}
	checkPolicies(t, b.policies)

	// CA key and generated STS key in KV.
	if !mapHasValue(b.kvData("officina/pki/ca"), caKeyPEM) {
		t.Errorf("CA key not stored at kv/officina/pki/ca: %v", keysOf(b.kvData("officina/pki/ca")))
	}
	sts := b.kvData("officina/rgw/sts-key")
	if len(sts) == 0 {
		t.Fatal("no STS key at kv/officina/rgw/sts-key")
	}
	for _, v := range sts {
		if s, _ := v.(string); len(s) < 16 {
			t.Errorf("STS key too short: %d characters", len(s))
		}
	}

	// Public key published.
	cm := e.configMap(t, openbao.SigningKeyConfigMap)
	if cm["cosign.pub"] != fakePublicKey || res.PublicKeyPEM != fakePublicKey {
		t.Errorf("published public key %q, result %q", cm["cosign.pub"], res.PublicKeyPEM)
	}

	// Every root token is revoked.
	for _, tok := range b.liveTokens() {
		if strings.HasPrefix(tok, "root-") {
			t.Errorf("root token %s not revoked", tok)
		}
	}

	// No secret value in the log.
	logText := e.log.String()
	for _, secret := range append([]string{caKeyPEM, "root-init-1", string(e.key)}, b.recoveryKeys...) {
		if strings.Contains(logText, secret) {
			t.Errorf("log contains secret material %q", secret[:8])
		}
	}
	for _, v := range sts {
		if s, _ := v.(string); s != "" && strings.Contains(logText, s) {
			t.Error("log contains the STS key")
		}
	}
}

func TestInitOnlyWhenUninitialised(t *testing.T) {
	e := newSetupEnv(t)
	runSetup(t, e, "run1")
	before := len(e.bao.initBodies)
	runSetup(t, e, "run2")
	if len(e.bao.initBodies) != before {
		t.Error("init ran on an initialised OpenBao")
	}
	for _, r := range e.bao.reqs() {
		if r.Path == "sys/init" && r.Method != http.MethodGet && len(e.bao.initBodies) > 1 {
			t.Errorf("second init request")
		}
	}
	entries, _ := os.ReadDir(filepath.Join(e.state, "handover"))
	if len(entries) != 1 {
		t.Errorf("hand-over files after two runs: %d, want 1", len(entries))
	}
}

// checkPolicies asserts least privilege on the three role policies.
func checkPolicies(t *testing.T, p map[string]string) {
	t.Helper()
	es, hs, bl := p["external-secrets"], p["officina-handshake"], p["officina-bootloader"]
	type rule struct {
		policy, name, path, capability string
		want                           bool
	}
	rules := []rule{
		// Break-glass passwords: readable only by the handshake. Harbor's
		// admin password is created once by the deployer, which can never
		// read it back.
		{hs, "handshake", "kv/data/officina/harbor/admin", "read", true},
		{hs, "handshake", "kv/data/officina/harbor/admin", "update", true},
		{hs, "handshake", "kv/data/officina/keycloak/break-glass", "read", true},
		{bl, "bootloader", "kv/data/officina/harbor/admin", "read", false},
		{bl, "bootloader", "kv/data/officina/harbor/admin", "create", true},
		{bl, "bootloader", "kv/data/officina/harbor/admin", "update", false},
		{bl, "bootloader", "kv/metadata/officina/harbor/admin", "update", true},
		{bl, "bootloader", "kv/data/officina/keycloak/break-glass", "read", false},
		{es, "external-secrets", "kv/data/officina/harbor/admin", "read", false},
		{es, "external-secrets", "kv/data/officina/keycloak/break-glass", "read", false},
		// First administrator's password: created by the handshake only,
		// read and destroyed by the deployer only.
		{hs, "handshake", "kv/data/officina/handover/first-admin", "create", true},
		{hs, "handshake", "kv/data/officina/handover/first-admin", "read", false},
		{bl, "bootloader", "kv/data/officina/handover/first-admin", "read", true},
		{bl, "bootloader", "kv/data/officina/handover/first-admin", "create", false},
		{bl, "bootloader", "kv/metadata/officina/handover/first-admin", "delete", true},
		{es, "external-secrets", "kv/data/officina/handover/first-admin", "read", false},
		{es, "external-secrets", "kv/data/officina/handover/first-admin", "create", false},
		// The smoke users' passwords (test labs): written by the handshake,
		// which also writes the one Secret the conformance runner reads;
		// nothing syncs them elsewhere.
		{hs, "handshake", "kv/data/officina/sso/smoke-users", "update", true},
		{es, "external-secrets", "kv/data/officina/sso/smoke-users", "read", false},
		{bl, "bootloader", "kv/data/officina/sso/smoke-users", "read", false},
		{es, "external-secrets", "kv/data/officina/sso/harbor", "read", true},
		// External Secrets reads, never writes.
		{es, "external-secrets", "kv/data/officina/pki/ca", "read", true},
		{es, "external-secrets", "kv/data/officina/pki/ca", "update", false},
		{es, "external-secrets", "transit/sign/officina-platform-signing", "update", false},
		// The deployer signs; nobody but the deployer does.
		{bl, "bootloader", "transit/sign/officina-platform-signing", "update", true},
		{hs, "handshake", "transit/sign/officina-platform-signing", "update", false},
	}
	for _, r := range rules {
		if got := policyAllows(r.policy, r.path, r.capability); got != r.want {
			t.Errorf("policy %s: %s on %s = %v, want %v", r.name, r.capability, r.path, got, r.want)
		}
	}
	for name, text := range p {
		if strings.Contains(text, "sudo") {
			t.Errorf("policy %s grants sudo", name)
		}
		for _, path := range []string{"sys/policies/acl/x", "sys/auth/x", "sys/mounts/x", "auth/token/create"} {
			if policyAllows(text, path, "update") || policyAllows(text, path, "create") {
				t.Errorf("policy %s can write %s", name, path)
			}
		}
	}
}

func strList(v any) []string {
	switch t := v.(type) {
	case string:
		var out []string
		for _, s := range strings.Split(t, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		var out []string
		for _, s := range t {
			out = append(out, fmt.Sprint(s))
		}
		return out
	}
	return nil
}

func mapHasValue(m map[string]any, want string) bool {
	for _, v := range m {
		if v == want {
			return true
		}
	}
	return false
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
