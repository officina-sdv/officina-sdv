// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
)

// uploadedEvents returns the uploaded audit events of an action.
func uploadedEvents(t *testing.T, e *labEnv, action string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, w := range e.store.Writes() {
		sc := bufio.NewScanner(strings.NewReader(string(w.Body)))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var ev map[string]any
			if json.Unmarshal(sc.Bytes(), &ev) != nil {
				continue
			}
			if what, _ := ev["what"].(map[string]any); what["action"] == action {
				out = append(out, ev)
			}
		}
	}
	return out
}

// A run accepted with --unverified-identity goes through the guard: one
// client certificate over SSH as its only cluster credential, requested
// after the identity-provider check and before any other SSH call; one
// deployer.unverified-identity event; one alert that names that event.
func TestUnverifiedRunUsesTheGuardAndTheCertificatePath(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.signInErr = fmt.Errorf("device sign-in: %w", errIdentityUnavailable)
	r := e.run("plan", "--unverified-identity", "--operator", "jdoe",
		"--reason", "identity provider down during the storage repair", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitOK, r.stderr)
	}
	if e.certCalls != 1 {
		t.Errorf("%d client certificates requested, want exactly one", e.certCalls)
	}
	if e.sshCallsAtCert != 0 {
		t.Errorf("%d SSH calls before the client certificate, want none", e.sshCallsAtCert)
	}
	evs := uploadedEvents(t, e, "deployer.unverified-identity")
	if len(evs) != 1 {
		t.Fatalf("%d deployer.unverified-identity events, want exactly one", len(evs))
	}
	if evs[0]["result"] != "success" {
		t.Errorf("unverified-identity event result %v, want success", evs[0]["result"])
	}
	cm, err := e.kube.CoreV1().ConfigMaps(systemNS).Get(context.Background(), "break-glass-alerts", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cm.Data) != 1 {
		t.Fatalf("break-glass-alerts holds %d entries, want one", len(cm.Data))
	}
	for _, v := range cm.Data {
		var a map[string]any
		if err := json.Unmarshal([]byte(v), &a); err != nil {
			t.Fatal(err)
		}
		if a["auditEventId"] != evs[0]["id"] {
			t.Errorf("alert names audit event %v, want the unverified-identity event %v", a["auditEventId"], evs[0]["id"])
		}
		op, _ := a["operator"].(map[string]any)
		if op["declaredName"] != "jdoe" || op["reason"] == "" || op["runId"] == "" {
			t.Errorf("alert operator %v", op)
		}
		if rot, _ := a["rotation"].(map[string]any); rot["status"] != "not-applicable" {
			t.Errorf("alert rotation %v, want not-applicable", rot)
		}
	}
}

// While the identity provider answers, the guard refuses with the message
// of the contract, before any certificate, SSH call or cluster request.
func TestUnverifiedRefusalComesFromTheGuard(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	r := e.run("plan", "--unverified-identity", "--operator", "jdoe", "--reason", "trying to skip the sign-in")
	if r.code != exitNotAuthorised {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitNotAuthorised, r.stderr)
	}
	if !strings.Contains(r.stderr, identity.MsgUnverifiedRefused) {
		t.Errorf("stderr %q lacks the refusal %q", r.stderr, identity.MsgUnverifiedRefused)
	}
	if e.certCalls != 0 || len(e.ssh.Calls()) != 0 || e.kubeCalls != 0 {
		t.Errorf("a refused run requested %d certificates, made %d SSH calls and %d cluster requests", e.certCalls, len(e.ssh.Calls()), e.kubeCalls)
	}
	// The denied event is kept on the state volume for the next run.
	var spool strings.Builder
	entries, _ := os.ReadDir(filepath.Join(e.state, "audit-spool"))
	for _, en := range entries {
		b, _ := os.ReadFile(filepath.Join(e.state, "audit-spool", en.Name()))
		spool.Write(b)
	}
	if !strings.Contains(spool.String(), `"deployer.unverified-identity"`) || !strings.Contains(spool.String(), `"denied"`) {
		t.Error("the denied deployer.unverified-identity event was not spooled")
	}
}
