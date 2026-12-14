// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/openbao"
)

// Both audit devices are declared in the secret store's server
// configuration; the job creates none and only checks that the file device
// and the http device to the collector are there.
func TestRunCreatesNoAuditDevice(t *testing.T) {
	b := newBao()
	run(t, b)
	if len(b.auditWrites) != 0 {
		t.Errorf("audit devices created through the API: %v", b.auditWrites)
	}
}

// A missing device, or an http device to another target, stops the job and
// names the server configuration.
func TestRunRefusesAuditDevicesOtherThanDeclared(t *testing.T) {
	cases := map[string]func(b *fakeBao){
		"file/ missing": func(b *fakeBao) { delete(b.audits, "file/") },
		"http/ missing": func(b *fakeBao) { delete(b.audits, "http/") },
		"http/ elsewhere": func(b *fakeBao) {
			b.audits["http/"] = openbao.AuditDevice{Type: "http", Options: map[string]string{"uri": "https://elsewhere.example:9880/openbao", "skip_test": "true"}}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBao()
			change(b)
			b.store = store()
			_, err := openbao.Run(context.Background(), cfg(), b, b.store)
			if err == nil || !strings.Contains(err.Error(), "server configuration") {
				t.Fatalf("run: %v, want an error naming the server configuration", err)
			}
			if len(b.auditWrites) != 0 {
				t.Errorf("audit devices created through the API: %v", b.auditWrites)
			}
		})
	}
}
