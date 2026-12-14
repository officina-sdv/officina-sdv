// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

const docsImage = "ghcr.io/officina-sdv/officina-bootloader@sha256:3333333333333333333333333333333333333333333333333333333333333333"

const docsRegistry = `commands:
  - command: |-
      officina-bootloader() {
        podman run --rm -it "$OFFICINA_DEPLOYER_IMAGE" "$@"
      }
    page: docs/deployment_guide.md
    check: conf.docs-commands
    kind: function
    preconditions: []
    substitutions: {}
    interactive: none
    destructive: false
`

// execFake runs a fixed bash script in place of the engine and records the
// command line and the command.
type execFake struct {
	mu     sync.Mutex
	script string
	argv   []string
	cmd    *exec.Cmd
}

func (f *execFake) mk(ctx context.Context, name string, args ...string) *exec.Cmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.argv = append([]string{name}, args...)
	f.cmd = exec.CommandContext(ctx, "bash", "-c", f.script)
	return f.cmd
}

func docsLab(t *testing.T, script string) (*confkit.Lab, *execFake) {
	t.Helper()
	root, cfg, state := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "conformance"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "conformance", "docs-commands.yaml"), []byte(docsRegistry), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &execFake{script: script}
	env := &checks.Env{RepoRoot: root, Lab: checks.Lab{Name: "lab1", DNSZone: "lab1.example.org"}}
	return &confkit.Lab{Env: env, Operator: []string{"--operator", "Ada Lovelace"},
		Deployer: &labkit.ContainerDeployer{Image: docsImage, ConfigDir: cfg, StateDir: state, Exec: f.mk}}, f
}

// A documented form runs as written on a pseudo-terminal, with the
// registered officina-bootloader function, the run's deployer image and its
// placeholders replaced, in a working directory holding the lab's
// configuration, secrets and state.
func TestRunDocumentedAsWritten(t *testing.T) {
	lab, f := docsLab(t, `read -r line; echo "typed $line"`)
	res, err := lab.RunDocumented(context.Background(), `officina-bootloader plan --operator "<your name>" --reason "<why>"`,
		confkit.DocsInput{Values: map[string]string{"<why>": "a reason"}, Stdin: "share\n"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "typed share") {
		t.Errorf("result %d %q", res.ExitCode, res.Stdout)
	}
	if len(f.argv) != 4 || f.argv[0] != "script" || f.argv[1] != "-qec" || f.argv[3] != "/dev/null" {
		t.Fatalf("argv %q, want script(1) with a command", f.argv)
	}
	for _, want := range []string{"officina-bootloader() {", "OFFICINA_DEPLOYER_IMAGE=" + docsImage,
		`officina-bootloader plan --operator "Ada Lovelace" --reason "a reason"`} {
		if !strings.Contains(f.argv[2], want) {
			t.Errorf("command %q lacks %q", f.argv[2], want)
		}
	}
	dir := f.cmd.Dir
	for link, target := range map[string]string{"config": lab.ConfigDir(), "secrets": filepath.Join(lab.ConfigDir(), "secrets"), "state": lab.StateDir()} {
		got, err := os.Readlink(filepath.Join(dir, link))
		if err != nil || got != target {
			t.Errorf("%s in the working directory -> %q (%v), want %q", link, got, err, target)
		}
	}
}

// A scenario may run a form in a working directory of its own.
func TestRunDocumentedInADirectory(t *testing.T) {
	lab, f := docsLab(t, `pwd`)
	dir := t.TempDir()
	if _, err := lab.RunDocumented(context.Background(), "sha256sum -c MANIFEST.sha256", confkit.DocsInput{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if f.cmd.Dir != dir {
		t.Errorf("working directory %q, want %q", f.cmd.Dir, dir)
	}
}

// A placeholder without a value refuses the form before anything runs.
func TestRunDocumentedNeedsEveryValue(t *testing.T) {
	lab, f := docsLab(t, `true`)
	if _, err := lab.RunDocumented(context.Background(), "officina-bootloader alerts ack <alert id>", confkit.DocsInput{}); err == nil {
		t.Error("ran with an unknown placeholder")
	}
	if f.argv != nil {
		t.Errorf("ran %q", f.argv)
	}
}

const prompt = "To sign in, open https://keycloak.lab1.example.org/realms/officina/device and enter the code ABCD-EFGH"

// A device sign-in prompt is completed as the scenario's user.
func TestRunDocumentedCompletesTheDeviceSignIn(t *testing.T) {
	lab, _ := docsLab(t, `echo "`+prompt+`"; sleep 0.2; echo done`)
	var got []string
	lab.Approve = func(_ context.Context, user, uri, code string) error {
		got = []string{user, uri, code}
		return nil
	}
	res, err := lab.RunDocumented(context.Background(), "officina-bootloader versions", confkit.DocsInput{User: "auditor"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "auditor https://keycloak.lab1.example.org/realms/officina/device ABCD-EFGH" {
		t.Errorf("approved %q", got)
	}
	if !strings.Contains(string(res.Stdout), "done") {
		t.Errorf("output %q", res.Stdout)
	}
}

// Without a sign-in helper the form stops at the prompt and the lab is
// reported unreachable.
func TestRunDocumentedWithoutSignInHelper(t *testing.T) {
	lab, _ := docsLab(t, `echo "`+prompt+`"; sleep 30`)
	start := time.Now()
	_, err := lab.RunDocumented(context.Background(), "officina-bootloader versions", confkit.DocsInput{User: "auditor"})
	var ue *checks.UnreachableError
	if !errors.As(err, &ue) {
		t.Fatalf("error %v, want unreachable", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("waited %s for a sign-in nobody completes", time.Since(start))
	}
}

// A form counts as run only when it behaved as expected; the report lists
// every such form once.
func TestDocsRecordsExpectedForms(t *testing.T) {
	fake := &confkittest.Docs{Handler: func(form string, _ confkit.DocsInput) (labkit.DeployerResult, error) {
		if strings.Contains(form, "apply") {
			return labkit.DeployerResult{ExitCode: 5}, nil
		}
		return labkit.DeployerResult{}, nil
	}}
	var d confkit.Docs
	ctx := context.Background()
	if _, ok, err := d.Run(ctx, fake, "officina-bootloader plan", confkit.DocsInput{}); !ok || err != nil {
		t.Errorf("plan: ok %t, %v", ok, err)
	}
	if _, ok, _ := d.Run(ctx, fake, "officina-bootloader plan", confkit.DocsInput{}); !ok {
		t.Error("second plan not ok")
	}
	if _, ok, _ := d.Run(ctx, fake, "officina-bootloader apply", confkit.DocsInput{}); ok {
		t.Error("apply with exit 5 counted as expected")
	}
	if _, ok, _ := d.Run(ctx, fake, "officina-bootloader apply --operator x", confkit.DocsInput{}, 5); !ok {
		t.Error("apply with an expected exit 5 not ok")
	}
	details := map[string]any{}
	d.Into(details)
	confkittest.RequireForms(t, checks.Report{Details: details}, []string{"officina-bootloader plan", "officina-bootloader apply --operator x"})
	var empty confkit.Docs
	e := map[string]any{}
	empty.Into(e)
	if got, ok := e[confkit.DocsDetail].([]string); !ok || got == nil || len(got) != 0 {
		t.Errorf("no form run: detail %#v, want an empty list", e[confkit.DocsDetail])
	}
}

// The password a break-glass command shows once is read from its output.
func TestBreakGlassPassword(t *testing.T) {
	out := "\nbreak-glass password of harbor admin, valid for one sign-in (shown once):\nS3cr3t-v4lue\n\n"
	if got := confkit.BreakGlassPassword([]byte(out)); got != "S3cr3t-v4lue" {
		t.Errorf("password %q", got)
	}
	if got := confkit.BreakGlassPassword([]byte("refused\n")); got != "" {
		t.Errorf("password %q from a refusal", got)
	}
}
