// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package unsealrecovery

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

type fakeSource struct {
	deleted      []string
	sealed       bool
	acceptsWrong bool
	echoes       bool
}

func shares() confkit.Shares {
	return confkit.Shares{
		UnsealKey: []string{"unseal-key:1:AAAA", "unseal-key:2:BBBB", "unseal-key:3:CCCC", "unseal-key:4:DDDD"},
		Recovery:  []string{"recovery:1:RRRR"},
	}
}

func (f *fakeSource) Servers() []string                    { return []string{"node1", "node2", "node3"} }
func (f *fakeSource) Shares() (confkit.Shares, error)      { return shares(), nil }
func (f *fakeSource) Reboot(context.Context, string) error { return nil }
func (f *fakeSource) DeleteFile(_ context.Context, s, p string) error {
	f.deleted = append(f.deleted, s+":"+p)
	f.sealed = true
	return nil
}
func (f *fakeSource) Sealed(context.Context) (bool, error) { return f.sealed, nil }
func (f *fakeSource) WaitUnsealed(context.Context, time.Duration) (bool, error) {
	return !f.sealed, nil
}
func (f *fakeSource) Recover(_ context.Context, lines []string) (labkit.DeployerResult, error) {
	if strings.HasPrefix(lines[0], "recovery:") {
		if f.acceptsWrong {
			return labkit.DeployerResult{}, nil
		}
		msg := "share 1 belongs to the recovery shares; type an unseal-key share"
		if f.echoes {
			msg += " " + lines[0]
		}
		return labkit.DeployerResult{ExitCode: 1, Stderr: []byte(msg)}, nil
	}
	if len(lines) == Threshold {
		f.sealed = false
	}
	return labkit.DeployerResult{}, nil
}
func (f *fakeSource) WaitSmoke(context.Context, time.Duration) (bool, error) { return !f.sealed, nil }

func TestRecoveryPasses(t *testing.T) {
	f := &fakeSource{}
	rep, err := Evaluate(context.Background(), f)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	if len(f.deleted) != 3 || !strings.HasSuffix(f.deleted[0], UnsealKeyPath) {
		t.Errorf("deleted = %v", f.deleted)
	}
}

func TestRecoveryFailures(t *testing.T) {
	for name, c := range map[string]struct {
		f    *fakeSource
		want string
	}{
		"wrong set accepted": {&fakeSource{acceptsWrong: true}, "was not refused"},
		"share echoed":       {&fakeSource{echoes: true}, "printed the share"},
	} {
		rep, err := Evaluate(context.Background(), c.f)
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func TestReadSharesAndPTY(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "handover"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "== unseal-key shares ==\nunseal-key:1:AAAA\nunseal-key:2:BBBB\n== recovery shares ==\nrecovery:1:RRRR\n"
	if err := os.WriteFile(filepath.Join(dir, "handover", "recovery-shares-01M6.txt"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := confkit.ReadShares(dir)
	if err != nil || len(s.UnsealKey) != 2 || len(s.Recovery) != 1 {
		t.Errorf("shares %+v, err %v", s, err)
	}
	got := confkit.PTYArgv([]string{"podman", "run", "--rm", "img", "recover-unseal-key"})
	if !reflect.DeepEqual(got, []string{"script", "-qec", "podman run -t --rm img recover-unseal-key", "/dev/null"}) {
		t.Errorf("pty argv = %q", got)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
