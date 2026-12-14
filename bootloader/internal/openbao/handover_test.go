// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// section returns the lines of text that follow heading, up to the next of
// the two share headings.
func section(text, heading string) []string {
	headings := []string{"unseal-key shares", "recovery shares"}
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.ToLower(strings.TrimSpace(strings.Trim(line, "#= -")))
		isHeading := false
		for _, h := range headings {
			if strings.HasSuffix(trimmed, h) && len(trimmed) < len(h)+20 {
				isHeading = true
				in = h == heading
			}
		}
		if !isHeading && in && strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// sharesIn parses every share in lines; lines that are not shares are skipped.
func sharesIn(lines []string) []openbao.Share {
	var out []openbao.Share
	for _, l := range lines {
		for _, field := range strings.Fields(l) {
			if s, err := openbao.ParseShare(field); err == nil {
				out = append(out, s)
			}
		}
		if s, err := openbao.ParseShare(strings.TrimSpace(l)); err == nil && (len(out) == 0 || out[len(out)-1] != s) {
			out = append(out, s)
		}
	}
	return out
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestHandoverOrderAndContent(t *testing.T) {
	e := newSetupEnv(t)
	path := openbao.HandoverPath(e.state, "run1")
	inited := false
	e.bao.onRequest = func(r baoRequest) {
		cm := e.configMap(t, openbao.HandoverConfigMap)
		if r.Path == "sys/init" && r.Method != http.MethodGet {
			if cm["state"] != openbao.StateInitialising {
				t.Errorf("init with hand-over state %q, want %q", cm["state"], openbao.StateInitialising)
			}
			inited = true
			return
		}
		if !inited || r.Token == "" || strings.HasPrefix(r.Path, "sys/audit") {
			return
		}
		// Every other request after init comes after the file is written
		// and the state is handed-over.
		data, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%s %s before the hand-over file exists", r.Method, r.Path)
			return
		}
		if r.Path == "auth/token/revoke-self" || cm["state"] != openbao.StateConfigured {
			if cm["state"] != openbao.StateHandedOver {
				t.Errorf("%s %s with state %q, want %q", r.Method, r.Path, cm["state"], openbao.StateHandedOver)
			}
			if cm["handoverRunId"] != "run1" || cm["handoverSha256"] != sha(data) {
				t.Errorf("hand-over ConfigMap %v does not match the file", cm)
			}
		}
	}
	res := runSetup(t, e, "run1")
	if res.HandoverPath != path {
		t.Errorf("hand-over path %q, want %q", res.HandoverPath, path)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("hand-over file mode %o, want 600", st.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	text := string(data)

	unseal := sharesIn(section(text, "unseal-key shares"))
	recovery := sharesIn(section(text, "recovery shares"))
	if len(unseal) != 5 || len(recovery) != 5 {
		t.Fatalf("file holds %d unseal-key and %d recovery shares, want 5 and 5:\n%s", len(unseal), len(recovery), text)
	}
	var lines []string
	for _, s := range unseal {
		if s.Set != openbao.UnsealKeySet {
			t.Errorf("share %v under the unseal-key heading", s)
		}
		lines = append(lines, s.String())
	}
	key, err := openbao.CombineShares(openbao.UnsealKeySet, lines[2:])
	if err != nil || !bytes.Equal(key, e.key) {
		t.Errorf("unseal-key shares do not rebuild the unseal key: %v", err)
	}
	for i, s := range recovery {
		if s.Set != openbao.RecoverySet || s.Value != e.bao.recoveryKeys[i] {
			t.Errorf("recovery share %d is %+v, want OpenBao's recovery key %d", i, s, i+1)
		}
	}

	// The terminal shows the same material once.
	term := e.terminal.String()
	for _, s := range append(unseal, recovery...) {
		if n := strings.Count(term, s.Value); n != 1 {
			t.Errorf("share %s shown %d times on the terminal", s, n)
		}
	}
	if !strings.Contains(term, "unseal-key shares") || !strings.Contains(term, "recovery shares") {
		t.Error("terminal output lacks the share set headings")
	}

	// The ConfigMap ends configured and holds no share material.
	cm := e.configMap(t, openbao.HandoverConfigMap)
	if cm["state"] != openbao.StateConfigured {
		t.Errorf("final state %q", cm["state"])
	}
	for k, v := range cm {
		for _, s := range append(unseal, recovery...) {
			if strings.Contains(v, s.Value) {
				t.Errorf("ConfigMap key %s holds share material", k)
			}
		}
	}
	// Nowhere else under the state directory.
	_ = filepath.WalkDir(e.state, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == path {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, s := range recovery {
			if bytes.Contains(b, []byte(s.Value)) {
				t.Errorf("%s holds a recovery share", p)
			}
		}
		return nil
	})
}

func setHandoverState(t *testing.T, e *setupEnv, state, runID, sum string) {
	t.Helper()
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: openbao.HandoverConfigMap, Namespace: openbao.SystemNamespace},
		Data:       map[string]string{"state": state, "handoverRunId": runID, "handoverSha256": sum},
	}
	ctx := context.Background()
	_ = e.kube.CoreV1().ConfigMaps(openbao.SystemNamespace).Delete(ctx, cm.Name, metav1.DeleteOptions{})
	if _, err := e.kube.CoreV1().ConfigMaps(openbao.SystemNamespace).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// interruptAfterHandover runs a first install that stops after the
// hand-over file is written: the run fails, the root token is lost.
func interruptAfterHandover(t *testing.T, e *setupEnv) (path string) {
	t.Helper()
	path = openbao.HandoverPath(e.state, "run1")
	e.bao.onRequest = func(r baoRequest) {
		if strings.HasPrefix(r.Path, "sys/mounts/kv") {
			// Simulate the interruption: the server loses the root token.
			e.bao.mu.Lock()
			for tok := range e.bao.tokens {
				delete(e.bao.tokens, tok)
			}
			e.bao.mu.Unlock()
		}
	}
	if _, err := e.setup("run1").Run(context.Background()); err == nil {
		t.Fatal("interrupted run reported success")
	}
	e.bao.onRequest = nil
	if got := e.configMap(t, openbao.HandoverConfigMap)["state"]; got != openbao.StateHandedOver {
		t.Fatalf("state after interruption %q, want %q", got, openbao.StateHandedOver)
	}
	return path
}

func generateRootUpdates(b *fakeBao) []string {
	var keys []string
	for _, r := range b.reqs() {
		if r.Path == "sys/generate-root/update" {
			k, _ := r.Body["key"].(string)
			keys = append(keys, k)
		}
	}
	return keys
}

func requireConfiguredWithoutRoot(t *testing.T, e *setupEnv) {
	t.Helper()
	if got := e.configMap(t, openbao.HandoverConfigMap)["state"]; got != openbao.StateConfigured {
		t.Errorf("state %q, want %q", got, openbao.StateConfigured)
	}
	if e.bao.mounts["kv/"] == nil || e.bao.policies["officina-bootloader"] == "" {
		t.Error("configuration not completed")
	}
	for _, tok := range e.bao.liveTokens() {
		if strings.HasPrefix(tok, "root-") {
			t.Errorf("root token %s not revoked", tok)
		}
	}
}

func TestResumeInitialising(t *testing.T) {
	e := newSetupEnv(t)
	// OpenBao was initialised by a run that stopped before the file existed.
	e.bao.mu.Lock()
	e.bao.initialised = true
	e.bao.recoveryKeys = []string{"bG9zdA=="}
	e.bao.mu.Unlock()
	setHandoverState(t, e, openbao.StateInitialising, "run0", "")

	res := runSetup(t, e, "run1")
	if e.resets != 1 {
		t.Errorf("Raft storage deleted %d times, want 1", e.resets)
	}
	if len(e.bao.initBodies) != 1 {
		t.Errorf("init ran %d times after the reset, want 1", len(e.bao.initBodies))
	}
	if !res.Reinitialised {
		t.Error("result does not report the re-initialisation")
	}
	found := false
	for _, a := range e.audits {
		found = found || a == "deployer.openbao-reinit"
	}
	if !found {
		t.Errorf("audit events %v lack deployer.openbao-reinit", e.audits)
	}
	data, err := os.ReadFile(openbao.HandoverPath(e.state, "run1"))
	if err != nil {
		t.Fatal("no new hand-over file")
	}
	if rec := sharesIn(section(string(data), "recovery shares")); len(rec) != 5 || rec[0].Value != e.bao.recoveryKeys[0] {
		t.Error("new hand-over file does not hold the new recovery shares")
	}
	requireConfiguredWithoutRoot(t, e)
}

func TestResumeHandedOverWithFile(t *testing.T) {
	e := newSetupEnv(t)
	path := interruptAfterHandover(t, e)
	before, _ := os.ReadFile(path)
	e.terminal.Reset()

	res := runSetup(t, e, "run2")
	if !res.RootGenerated {
		t.Error("result does not report generate-root")
	}
	if len(e.bao.initBodies) != 1 || e.resets != 0 {
		t.Error("resume re-initialised OpenBao")
	}
	if keys := generateRootUpdates(e.bao); len(keys) != 3 {
		t.Errorf("generate-root used %d shares, want 3", len(keys))
	}
	if len(e.shares.asked) != 0 {
		t.Error("shares read from the terminal although the file matches")
	}
	requireConfiguredWithoutRoot(t, e)

	// No second hand-over.
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Error("hand-over file changed")
	}
	entries, _ := os.ReadDir(filepath.Join(e.state, "handover"))
	if len(entries) != 1 {
		t.Errorf("%d hand-over files, want 1", len(entries))
	}
	for _, k := range e.bao.recoveryKeys {
		if strings.Contains(e.terminal.String(), k) {
			t.Error("recovery share shown again")
		}
	}
}

func TestResumeHandedOverFromTerminal(t *testing.T) {
	for _, variant := range []string{"absent", "changed"} {
		t.Run(variant, func(t *testing.T) {
			e := newSetupEnv(t)
			path := interruptAfterHandover(t, e)
			if variant == "absent" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte("edited\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var typed []string
			for _, k := range e.bao.recoveryKeys[1:4] {
				typed = append(typed, openbao.NewShare(openbao.RecoverySet, 0, k).String())
			}
			e.shares.answers = [][]string{typed}

			runSetup(t, e, "run2")
			if len(e.shares.asked) != 1 || e.shares.asked[0] != openbao.RecoverySet {
				t.Errorf("terminal asked for %v, want one recovery shares prompt", e.shares.asked)
			}
			if keys := generateRootUpdates(e.bao); len(keys) != 3 || keys[0] != e.bao.recoveryKeys[1] {
				t.Errorf("generate-root keys %v", keys)
			}
			requireConfiguredWithoutRoot(t, e)
		})
	}
}

func TestResumeRefusesUnsealKeyShareForRecovery(t *testing.T) {
	e := newSetupEnv(t)
	path := interruptAfterHandover(t, e)
	_ = os.Remove(path)
	unseal, err := openbao.SplitUnsealKey(e.key)
	if err != nil {
		t.Fatal(err)
	}
	e.shares.answers = [][]string{{
		unseal[0].String(),
		openbao.NewShare(openbao.RecoverySet, 0, e.bao.recoveryKeys[0]).String(),
		openbao.NewShare(openbao.RecoverySet, 0, e.bao.recoveryKeys[1]).String(),
	}}
	_, err = e.setup("run2").Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unseal-key") {
		t.Fatalf("an unseal-key share was not refused by name: %v", err)
	}
	for _, k := range generateRootUpdates(e.bao) {
		if k == unseal[0].Value {
			t.Error("unseal-key share sent to generate-root")
		}
	}
}

func TestResumeConfiguredDoesNothing(t *testing.T) {
	e := newSetupEnv(t)
	runSetup(t, e, "run1")
	writes := len(e.bao.writes())
	e.terminal.Reset()
	runSetup(t, e, "run2")
	if got := e.bao.writes()[writes:]; len(got) != 0 {
		t.Errorf("configured OpenBao received writes: %+v", got)
	}
	if e.terminal.Len() != 0 && strings.Contains(e.terminal.String(), "shares") {
		t.Error("hand-over shown again")
	}
}

func readHandover(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, _ := os.ReadDir(filepath.Join(dir, "handover"))
	for _, en := range entries {
		b, err := os.ReadFile(filepath.Join(dir, "handover", en.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[en.Name()] = string(b)
	}
	return out
}

func TestFirstAdminPassword(t *testing.T) {
	const pw = "one-time-Passw0rd-canary"
	const kvPath = "officina/handover/first-admin"

	t.Run("appended to the existing file, then destroyed", func(t *testing.T) {
		e := newSetupEnv(t)
		runSetup(t, e, "run1")
		e.bao.putKV(kvPath, map[string]any{"password": pw})
		e.bao.putKV(kvPath, map[string]any{"password": pw})
		e.bao.addToken("bootloader-token")
		c := openbao.NewClient(e.bao.srv.URL, e.bao.srv.Client())
		c.SetToken("bootloader-token")
		term := &bytes.Buffer{}
		if err := openbao.HandOverFirstAdmin(context.Background(), c, e.state, "run2", term); err != nil {
			t.Fatal(err)
		}
		files := readHandover(t, e.state)
		if len(files) != 1 || strings.Count(files["recovery-shares-run1.txt"], pw) != 1 {
			t.Errorf("password not appended once to the first file: %v", keysOfStr(files))
		}
		if strings.Count(term.String(), pw) != 1 {
			t.Error("password not shown exactly once")
		}
		if !e.bao.kvGone(kvPath) {
			t.Error("a version of the first-admin entry is still readable")
		}
	})

	t.Run("new file when the first one was removed", func(t *testing.T) {
		e := newSetupEnv(t)
		runSetup(t, e, "run1")
		_ = os.Remove(openbao.HandoverPath(e.state, "run1"))
		e.bao.putKV(kvPath, map[string]any{"password": pw})
		e.bao.addToken("bootloader-token")
		c := openbao.NewClient(e.bao.srv.URL, e.bao.srv.Client())
		c.SetToken("bootloader-token")
		if err := openbao.HandOverFirstAdmin(context.Background(), c, e.state, "run2", &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		p := openbao.HandoverPath(e.state, "run2")
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), pw) {
			t.Fatalf("no new hand-over file with the password: %v", err)
		}
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Errorf("mode %o", st.Mode().Perm())
		}
	})

	t.Run("interrupted before the destroy", func(t *testing.T) {
		e := newSetupEnv(t)
		runSetup(t, e, "run1")
		e.bao.putKV(kvPath, map[string]any{"password": pw})
		e.bao.addToken("bootloader-token")
		c := openbao.NewClient(e.bao.srv.URL, e.bao.srv.Client())
		c.SetToken("bootloader-token")
		e.bao.failDestroy = true
		err := openbao.HandOverFirstAdmin(context.Background(), c, e.state, "run2", &bytes.Buffer{})
		if err == nil {
			t.Fatal("failed destroy reported success")
		}
		if strings.Contains(err.Error(), pw) {
			t.Error("error shows the password")
		}
		e.bao.failDestroy = false
		if err := openbao.HandOverFirstAdmin(context.Background(), c, e.state, "run3", &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		files := readHandover(t, e.state)
		total := 0
		for _, v := range files {
			total += strings.Count(v, pw)
		}
		if total != 1 {
			t.Errorf("password written %d times, want 1", total)
		}
		if !e.bao.kvGone(kvPath) {
			t.Error("entry not destroyed on the second run")
		}
	})

	t.Run("absent entry is skipped", func(t *testing.T) {
		e := newSetupEnv(t)
		runSetup(t, e, "run1")
		before := readHandover(t, e.state)
		e.bao.addToken("bootloader-token")
		c := openbao.NewClient(e.bao.srv.URL, e.bao.srv.Client())
		c.SetToken("bootloader-token")
		if err := openbao.HandOverFirstAdmin(context.Background(), c, e.state, "run2", &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		after := readHandover(t, e.state)
		if len(after) != len(before) || after["recovery-shares-run1.txt"] != before["recovery-shares-run1.txt"] {
			t.Error("hand-over files changed although no password exists")
		}
	})
}

func keysOfStr(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
