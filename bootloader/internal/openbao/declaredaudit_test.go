// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"context"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// OpenBao refuses audit devices created through its API unless the server
// configuration allows it, which the platform does not. Both audit devices,
// file and http, are declared in the server configuration and exist from
// the first start. The setup creates none: it writes the hand-over right
// after init, then checks that the declared devices are there.
func TestSetupCreatesNoAuditDevice(t *testing.T) {
	e := newSetupEnv(t)
	checked := false
	e.bao.onRequest = func(r baoRequest) {
		if r.Token != "" && r.Method == http.MethodGet && r.Path == "sys/audit" {
			if _, err := os.Stat(openbao.HandoverPath(e.state, "run1")); err != nil {
				t.Errorf("audit devices checked before the hand-over file exists: %v", err)
			}
			checked = true
		}
	}
	runSetup(t, e, "run1")
	if len(e.bao.auditWrites) != 0 {
		t.Errorf("audit device requests %v, want none", e.bao.auditWrites)
	}
	if !checked {
		t.Error("the setup never checked the declared audit devices")
	}
}

// Without a declared device the setup stops and names the server
// configuration, and the recovery shares are already in the hand-over file.
func TestSetupRefusesMissingDeclaredAuditDevices(t *testing.T) {
	for _, missing := range []string{"file", "http"} {
		t.Run(missing, func(t *testing.T) {
			e := newSetupEnv(t)
			delete(e.bao.audits, missing)
			_, err := e.setup("run1").Run(context.Background())
			if err == nil || !strings.Contains(err.Error(), missing+"/") || !strings.Contains(err.Error(), "server configuration") {
				t.Fatalf("setup: %v, want an error naming %s/ and the server configuration", err, missing)
			}
			if len(e.bao.auditWrites) != 0 {
				t.Errorf("audit device requests %v, want none", e.bao.auditWrites)
			}
			data, rerr := os.ReadFile(openbao.HandoverPath(e.state, "run1")) //nolint:gosec // the test's state directory
			if rerr != nil {
				t.Fatal(rerr)
			}
			for _, k := range e.bao.recoveryKeys {
				if !strings.Contains(string(data), k) {
					t.Errorf("recovery share %s missing from the hand-over file", k)
				}
			}
		})
	}
}

// The stage-3 server configuration declares both devices with the values
// the setup and officina-handshake check: the file device on the audit
// volume, and the http device to the audit collector, which the waves
// install after stage 3. OpenBao sends a test record when it sets up a
// device and fails init and every unseal when that record is refused, so
// the http device skips the test; the file device keeps serving the audit
// requirement while the collector is not running. API creation stays off.
func TestServerConfigurationDeclaresTheAuditDevices(t *testing.T) {
	data, err := os.ReadFile("../../tofu/stage3-foundation/values/openbao.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Server struct {
			HA struct {
				Raft struct {
					Config string `json:"config"`
				} `json:"raft"`
			} `json:"ha"`
		} `json:"server"`
	}
	if err := yaml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	cfg := v.Server.HA.Raft.Config
	if strings.Contains(cfg, "unsafe_allow_api_audit_creation") {
		t.Error("the server configuration allows audit devices created through the API")
	}
	block := func(kind string) string {
		m := regexp.MustCompile(`(?s)audit "` + kind + `" "` + kind + `" \{(.*?)\n\}`).FindStringSubmatch(cfg)
		if m == nil {
			t.Fatalf("no audit %q %q stanza in the server configuration:\n%s", kind, kind, cfg)
		}
		return m[1]
	}
	attr := func(b, name string) string {
		m := regexp.MustCompile(`(?m)^\s*` + name + `\s*=\s*"([^"]*)"`).FindStringSubmatch(b)
		if m == nil {
			return ""
		}
		return m[1]
	}
	file := block("file")
	if got := attr(file, "file_path"); got != openbao.AuditFilePath {
		t.Errorf("file device file_path %q, want %q", got, openbao.AuditFilePath)
	}
	if got := attr(file, "mode"); got != "0600" {
		t.Errorf("file device mode %q, want 0600", got)
	}
	if got := attr(file, "skip_test"); got != "" {
		t.Errorf("file device skip_test %q, want the test record", got)
	}
	h := block("http")
	if got := attr(h, "uri"); got != openbao.AuditCollectorURL {
		t.Errorf("http device uri %q, want %q", got, openbao.AuditCollectorURL)
	}
	if got := attr(h, "skip_test"); got != "true" {
		t.Errorf("http device skip_test %q, want \"true\"", got)
	}

	hs, err := os.ReadFile("../../../charts/platform/handshake/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hs), "collectorURL: "+openbao.AuditCollectorURL+"\n") {
		t.Errorf("officina-handshake's collectorURL is not %s", openbao.AuditCollectorURL)
	}
}
