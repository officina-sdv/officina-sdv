// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package operatorauth

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// contractLab answers every command as the command-line contract says.
type contractLab struct {
	keycloakUp bool
	alerts     []string
	acked      map[string]bool
	breakIt    func(user string, args []string, o *Outcome)
	stsTTL     time.Duration
	kubeTTL    time.Duration
	creds      []string
}

func newLab() *contractLab {
	return &contractLab{keycloakUp: true, acked: map[string]bool{}, stsTTL: time.Hour, kubeTTL: time.Hour}
}

var roleOf = map[string]string{Admin: "officina-admin", Auditor: "officina-auditor", Viewer: "officina-viewer", NoRole: ""}

func allowed(role, cmd string) bool {
	switch cmd {
	case "versions", "alerts list", "login":
		return role == "officina-admin" || role == "officina-auditor"
	default:
		return role == "officina-admin"
	}
}

func (l *contractLab) InstallUpToIdentity(context.Context) (Outcome, error) {
	return Outcome{Events: []Event{{Action: "deployer.apply", Result: "success", OSUser: "root", DeclaredName: "conformance"}}}, nil
}

func (l *contractLab) Command(_ context.Context, user string, args ...string) (Outcome, error) {
	o := l.answer(user, args)
	if l.breakIt != nil {
		l.breakIt(user, args, &o)
	}
	return o, nil
}

func (l *contractLab) answer(user string, args []string) Outcome {
	cmd := args[0]
	if cmd == "alerts" {
		cmd = "alerts " + args[1]
	}
	unverified := slices.Contains(args, "--unverified-identity")
	if unverified {
		hasOp, hasReason := slices.Contains(args, "--operator"), slices.Contains(args, "--reason")
		switch {
		case !hasOp || !hasReason:
			return Outcome{ExitCode: ExitUsage}
		case cmd == "alerts ack":
			return Outcome{ExitCode: ExitRefused}
		case l.keycloakUp:
			return Outcome{ExitCode: ExitRefused, Stderr: UnverifiedNo, Events: []Event{{Action: "deployer.unverified-identity", Result: "denied"}}}
		}
		id := "01JALERT" + string(rune('A'+len(l.alerts)))
		l.alerts = append(l.alerts, id)
		return Outcome{CertificateOnly: true, UnverifiedAlerts: 1, Events: []Event{
			{Action: "deployer.unverified-identity", Result: "success", BreakGlass: true, Reason: "outage"},
			{Action: "deployer." + cmd, Result: "success", BreakGlass: true, Reason: "outage"},
		}}
	}
	if !l.keycloakUp || user == Nobody {
		return Outcome{ExitCode: ExitRefused}
	}
	role := roleOf[user]
	username := "conf-" + user
	if !allowed(role, cmd) {
		o := Outcome{ExitCode: ExitRefused, Username: username, Events: []Event{{Action: "deployer." + strings.ReplaceAll(cmd, " ", "-"), Result: "denied", Verified: true}}}
		if cmd == "login" {
			roles := role
			if roles == "" {
				roles = "none"
			}
			o.Stderr = loginMsgPrefix + username + " with roles: " + roles
		} else if role == "officina-auditor" && cmd == "plan" {
			o.Stderr = AuditorPlanMsg
		}
		return o
	}
	o := Outcome{Username: username, Events: []Event{{Action: "deployer." + strings.ReplaceAll(cmd, " ", "-"), Result: "success", Verified: true}}}
	switch {
	case cmd == "login" && slices.Contains(args, "--print-token"):
		o.Token, o.Stdout, o.Stderr = "eyJtoken.value.sig", "eyJtoken.value.sig\n", "open https://keycloak/device and enter WDJB-MJHT"
	case cmd == "alerts list":
		for _, id := range l.alerts {
			if !l.acked[id] {
				o.Stdout += id + "\n"
			}
		}
	case cmd == "alerts ack":
		l.acked[args[2]] = true
	case cmd == "plan" || cmd == "apply":
		o.SSHSessions = 3
	}
	return o
}

func (l *contractLab) SetKeycloak(_ context.Context, up bool) error { l.keycloakUp = up; return nil }
func (l *contractLab) AssumeAuditorRead(context.Context, string) (time.Duration, error) {
	return l.stsTTL, nil
}
func (l *contractLab) KubeCredentialLifetime(context.Context) (time.Duration, error) {
	return l.kubeTTL, nil
}
func (l *contractLab) StateCredentials(context.Context) ([]string, error) { return l.creds, nil }
func (l *contractLab) OpenUnverifiedAlerts(context.Context) ([]string, error) {
	var open []string
	for _, id := range l.alerts {
		if !l.acked[id] {
			open = append(open, id)
		}
	}
	return open, nil
}
func (l *contractLab) OperatorName() string { return "conformance-01m6run" }

func observed(rep checks.Report, s string) bool {
	for _, o := range rep.Observations {
		if strings.Contains(o, s) {
			return true
		}
	}
	return false
}

func TestContractLabPasses(t *testing.T) {
	l := newLab()
	rep, err := Evaluate(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if !l.keycloakUp {
		t.Error("the identity provider was left stopped")
	}
	if len(l.alerts) != 2 {
		t.Errorf("unverified runs during the outage: %d, want versions and apply", len(l.alerts))
	}
}

func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(user string, args []string, o *Outcome)
		lab     func(l *contractLab)
		want    string
	}{
		"auditor plan touches a server": {breakIt: func(user string, args []string, o *Outcome) {
			if user == Auditor && args[0] == "plan" {
				o.SSHSessions = 1
			}
		}, want: "auditor plan"},
		"viewer token printed": {breakIt: func(user string, args []string, o *Outcome) {
			if user == Viewer && args[0] == "login" {
				o.Token = "eyJleak"
			}
		}, want: "token printed true"},
		"refusal without event": {breakIt: func(user string, args []string, o *Outcome) {
			if user == Nobody && args[0] == "apply" && len(o.Events) > 0 && o.Events[0].Result == "denied" {
				o.Events = nil
			}
		}, want: "--unverified-identity with the identity provider up"},
		"token during outage": {breakIt: func(user string, args []string, o *Outcome) {
			if o.CertificateOnly {
				o.TokenInRunDir = true
			}
		}, want: "token in the run directory true"},
		"two alerts per run": {breakIt: func(user string, args []string, o *Outcome) {
			if o.UnverifiedAlerts == 1 {
				o.UnverifiedAlerts = 2
			}
		}, want: "want exactly 1"},
		"long STS session":   {lab: func(l *contractLab) { l.stsTTL = 2 * time.Hour }, want: "auditor-read credentials last 2h0m0s"},
		"long kube session":  {lab: func(l *contractLab) { l.kubeTTL = 2 * time.Hour }, want: "cluster credential lasts"},
		"credential on disk": {lab: func(l *contractLab) { l.creds = []string{"run/kubeconfig"} }, want: "credential on the state volume: run/kubeconfig"},
	} {
		l := newLab()
		l.breakIt = c.breakIt
		if c.lab != nil {
			c.lab(l)
		}
		rep, err := Evaluate(context.Background(), l)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Verdict != checks.Fail || !observed(rep, c.want) {
			t.Errorf("%s: verdict %s, %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
}

func TestLabWithoutSignInFails(t *testing.T) {
	rep, err := Evaluate(context.Background(), &LabSource{})
	if err != nil || rep.Verdict != checks.Fail || !observed(rep, "device sign-in") {
		t.Errorf("verdict %s, %v, %v", rep.Verdict, rep.Observations, err)
	}
}

func TestStateCredentialsScan(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"handover/recovery-shares-01.txt": "share 1: abc\n",
		"run/client.key":                  "-----BEGIN EC PRIVATE KEY-----\nx\n",
		"plans/plan.json":                 `{"changes": 0}`,
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &LabSource{Lab: &confkit.Lab{Deployer: &labkit.ContainerDeployer{StateDir: dir}}}
	got, err := s.StateCredentials(context.Background())
	if err != nil || len(got) != 1 || got[0] != filepath.FromSlash("run/client.key") {
		t.Errorf("credentials %v, err %v", got, err)
	}
}
