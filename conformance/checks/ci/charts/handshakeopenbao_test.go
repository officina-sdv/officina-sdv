// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import "testing"

// runsSubcommand reports whether a rendered value holds a container whose
// arguments start with the subcommand, at any depth.
func runsSubcommand(v any, sub string) bool {
	switch t := v.(type) {
	case map[string]any:
		if a, ok := t["args"].([]any); ok && len(a) > 0 && a[0] == sub {
			return true
		}
		for _, e := range t {
			if runsSubcommand(e, sub) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if runsSubcommand(e, sub) {
				return true
			}
		}
	}
	return false
}

// The handshake's role in the secret store reads and writes only its KV
// entries: it may not enable or configure an auth method, write a policy or
// list the audit devices. The Application handshake therefore runs no job
// that configures the secret store's sign-on: no Job, no hook digest and no
// container of the chart runs the handshake's openbao subcommand.
func TestHandshakeDoesNotConfigureTheSecretStore(t *testing.T) {
	docs, _ := renderClients(t)
	if named(docs, "Job", "officina-handshake-openbao") != nil {
		t.Error("the Application handshake renders the Job officina-handshake-openbao")
	}
	cm := named(docs, "ConfigMap", "handshake-hook-jobs")
	if cm == nil {
		t.Fatal("no ConfigMap handshake-hook-jobs")
	}
	if data, _ := cm["data"].(map[string]any); data["officina-handshake-openbao"] != nil {
		t.Error("the hook digests still name officina-handshake-openbao")
	}
	for _, d := range docs {
		if runsSubcommand(d, "openbao") {
			t.Errorf("%v %v runs the subcommand openbao", d["kind"], dig(d, "metadata", "name"))
		}
	}
}
