// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	cidocs "github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// DocsDetail is the result detail that lists the documented command forms a
// scenario ran as documented; conf.docs-commands confirms delegated entries
// from it.
const DocsDetail = "docsCommands"

// Scenario users that complete the device sign-in of a documented command.
const (
	UserAdmin   = "admin"
	UserAuditor = "auditor"
	UserViewer  = "viewer"
)

// DocsInput is what a documented command runs with.
type DocsInput struct {
	// Values replace placeholders ("<alert id>" -> value), over the lab's
	// own values of <your name>, <lab name> and <zone>.
	Values map[string]string
	// Stdin is typed at the command's terminal.
	Stdin string
	// Env is extra environment (KEY=VALUE).
	Env []string
	// Dir is the working directory; empty for the lab's, whose config,
	// secrets and state are the lab's own.
	Dir string
	// ConfigDir replaces the lab's configuration directory in the lab's
	// working directory (a variant configuration).
	ConfigDir string
	// User completes a device sign-in that the command starts.
	User string
}

// Documented runs documented command forms as written.
type Documented interface {
	RunDocumented(ctx context.Context, form string, in DocsInput) (labkit.DeployerResult, error)
}

// Docs collects the documented command forms a scenario ran as documented.
type Docs struct {
	mu  sync.Mutex
	ran []string
}

// Run runs a form and records it when its exit status is one of want (0
// when none is given). It returns the result and whether it was expected.
func (d *Docs) Run(ctx context.Context, r Documented, form string, in DocsInput, want ...int) (labkit.DeployerResult, bool, error) {
	res, err := r.RunDocumented(ctx, form, in)
	if err != nil {
		return res, false, err
	}
	if len(want) == 0 {
		want = []int{ExitOK}
	}
	ok := slices.Contains(want, res.ExitCode)
	if ok {
		d.Ran(form)
	}
	return res, ok, nil
}

// Ran records a form the scenario ran and found as documented.
func (d *Docs) Ran(form string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.Contains(d.ran, form) {
		d.ran = append(d.ran, form)
	}
}

// Forms returns the recorded forms, sorted; never nil.
func (d *Docs) Forms() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := append([]string{}, d.ran...)
	slices.Sort(out)
	return out
}

// Into adds the recorded forms to a report's details.
func (d *Docs) Into(details map[string]any) { details[DocsDetail] = d.Forms() }

var placeholderRE = regexp.MustCompile(`<[a-z][a-z0-9._-]*(?: [a-z0-9._-]+)*>`)

// Substitute replaces every placeholder of a form; a placeholder without a
// value is an error.
func Substitute(form string, values map[string]string) (string, error) {
	var missing []string
	out := placeholderRE.ReplaceAllStringFunc(form, func(ph string) string {
		if v, ok := values[ph]; ok {
			return v
		}
		missing = append(missing, ph)
		return ph
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("documented command %q: no value for %s", form, strings.Join(missing, ", "))
	}
	return out, nil
}

var passwordHeadRE = regexp.MustCompile(`(?m)^break-glass password of .*\(shown once\):\s*$`)

// BreakGlassPassword returns the password a break-glass command shows once,
// or "" when its output holds none.
func BreakGlassPassword(out []byte) string {
	loc := passwordHeadRE.FindIndex(out)
	if loc == nil {
		return ""
	}
	for _, line := range strings.Split(string(out[loc[1]:]), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	return ""
}

// DeviceApprover completes a device sign-in as a scenario user.
type DeviceApprover func(ctx context.Context, user, verificationURL, userCode string) error

var devicePromptRE = regexp.MustCompile(`To sign in, open (\S+) and enter the code (\S+)`)

// BrowserApprover completes an authorization-code sign-in as a scenario
// user: it signs in at the URL and follows the redirect to the command's
// local callback.
type BrowserApprover func(ctx context.Context, user, authURL string) error

// browserPromptRE is the Argo CD CLI's authorization-code prompt.
var browserPromptRE = regexp.MustCompile(`Performing authorization_code flow login: (\S+)`)

// DocsValues are the lab's own placeholder values.
func (l *Lab) DocsValues() map[string]string {
	v := map[string]string{}
	if n := len(l.Operator); n > 0 {
		v["<your name>"] = l.Operator[n-1]
	}
	if l.Env != nil {
		if l.Env.Lab.Name != "" {
			v["<lab name>"] = l.Env.Lab.Name
		}
		if l.Env.Lab.DNSZone != "" {
			v["<zone>"] = l.Env.Lab.DNSZone
		}
	}
	return v
}

// deployerFunction is the registered officina-bootloader shell function.
func (l *Lab) deployerFunction() (string, error) {
	if l.Env == nil || l.Env.RepoRoot == "" {
		return "", errors.New("no repository checkout for the documented commands")
	}
	data, err := os.ReadFile(filepath.Join(l.Env.RepoRoot, filepath.FromSlash(cidocs.RegistryPath))) //nolint:gosec // inside the checkout
	if err != nil {
		return "", err
	}
	var doc struct {
		Commands []cidocs.Entry `json:"commands"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return "", fmt.Errorf("%s: %w", cidocs.RegistryPath, err)
	}
	for _, e := range doc.Commands {
		if e.Kind == cidocs.KindFunction && strings.HasPrefix(strings.TrimSpace(e.Command), "officina-bootloader()") {
			return e.Command, nil
		}
	}
	return "", errors.New("the registry has no officina-bootloader function")
}

var (
	workDirsMu sync.Mutex
	workDirs   = map[[2]string]string{}
)

// workDir returns the working directory of the lab's documented commands:
// its config, secrets and state are the lab's (config possibly a variant).
// The commands of one configuration share it, as in one terminal, so that a
// file one command writes is there for the next.
func (l *Lab) workDir(configDir string) (string, error) {
	if configDir == "" {
		configDir = l.ConfigDir()
	}
	key := [2]string{configDir, l.StateDir()}
	workDirsMu.Lock()
	defer workDirsMu.Unlock()
	if dir, ok := workDirs[key]; ok {
		if _, err := os.Stat(dir); err == nil {
			return dir, nil
		}
	}
	dir, err := os.MkdirTemp("", "officina-docs-run-")
	if err != nil {
		return "", err
	}
	for link, target := range map[string]string{"config": configDir, "secrets": filepath.Join(configDir, "secrets"), "state": l.StateDir()} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			_ = os.RemoveAll(dir)
			return "", err
		}
	}
	workDirs[key] = dir
	return dir, nil
}

// DocsDir is the lab's working directory of documented commands, where the
// files they write (for example plan.json) are.
func (l *Lab) DocsDir() (string, error) { return l.workDir("") }

// lineBuffer collects output and reports each complete line.
type lineBuffer struct {
	mu     sync.Mutex
	all    bytes.Buffer
	part   bytes.Buffer
	onLine func(string)
}

func (b *lineBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.all.Write(p)
	b.part.Write(p)
	for {
		line, err := b.part.ReadString('\n')
		if err != nil {
			b.part.Reset()
			b.part.WriteString(line)
			return len(p), nil
		}
		b.onLine(strings.TrimRight(line, "\r\n"))
	}
}

func (b *lineBuffer) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.all.Bytes()...)
}

// RunDocumented runs a documented form as written: placeholders replaced,
// the registered officina-bootloader function defined and
// OFFICINA_DEPLOYER_IMAGE set to the run's image, on a pseudo-terminal
// (script(1)) with the input typed, in the lab's working directory or the
// input's. A device sign-in prompt is completed by the lab's approver as the
// input's user; without one the command is stopped and the lab reported
// unreachable. Standard output and standard error arrive together.
func (l *Lab) RunDocumented(ctx context.Context, form string, in DocsInput) (labkit.DeployerResult, error) {
	values := l.DocsValues()
	for k, v := range in.Values {
		values[k] = v
	}
	cmdline, err := Substitute(form, values)
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	fn, err := l.deployerFunction()
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	dir := in.Dir
	if dir == "" {
		if dir, err = l.workDir(in.ConfigDir); err != nil {
			return labkit.DeployerResult{}, err
		}
	}
	tmp, err := os.MkdirTemp("", "officina-docs-tmp-")
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	script := "export OFFICINA_DEPLOYER_IMAGE=" + driver.Quote([]string{l.Deployer.Image}) + "\n" + fn + "\n" + cmdline + "\n"
	argv := []string{"script", "-qec", "bash -c " + driver.Quote([]string{script}), "/dev/null"}
	mk := l.Deployer.Exec
	if mk == nil {
		mk = exec.CommandContext
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := mk(rctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), "TMPDIR="+tmp), in.Env...)
	cmd.Stdin = strings.NewReader(in.Stdin)

	cmd.WaitDelay = 2 * time.Second

	var mu sync.Mutex
	var signInErr error
	fail := func(err error) {
		mu.Lock()
		if signInErr == nil {
			signInErr = checks.Unreachable("device sign-in", err)
		}
		mu.Unlock()
		cancel()
	}
	var once sync.Once
	var approving sync.WaitGroup
	out := &lineBuffer{}
	out.onLine = func(line string) {
		var complete func() error
		if m := devicePromptRE.FindStringSubmatch(line); m != nil {
			if l.Approve != nil {
				complete = func() error { return l.Approve(rctx, in.User, m[1], m[2]) }
			}
		} else if m := browserPromptRE.FindStringSubmatch(line); m != nil {
			if l.BrowserSignIn != nil {
				complete = func() error { return l.BrowserSignIn(rctx, in.User, m[1]) }
			}
		} else {
			return
		}
		once.Do(func() {
			if complete == nil {
				fail(errors.New("no sign-in helper for this lab completes the sign-in of " + in.User))
				return
			}
			approving.Add(1)
			go func() {
				defer approving.Done()
				if err := complete(); err != nil {
					fail(err)
				}
			}()
		})
	}
	cmd.Stdout, cmd.Stderr = out, out
	runErr := cmd.Run()
	approving.Wait()
	res := labkit.DeployerResult{Stdout: out.bytes()}
	mu.Lock()
	sErr := signInErr
	mu.Unlock()
	if sErr != nil {
		return res, sErr
	}
	var ee *exec.ExitError
	switch {
	case errors.As(runErr, &ee):
		res.ExitCode = ee.ExitCode()
	case runErr != nil:
		return res, checks.Unreachable("documented command", runErr)
	}
	return res, nil
}
