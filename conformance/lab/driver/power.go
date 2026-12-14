// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"text/template"
)

// templateData holds the fields a power command template may use.
type templateData struct {
	VM       string
	Server   string
	Address  string
	Snapshot string
}

func render(tmpl []string, data templateData) ([]string, error) {
	if len(tmpl) == 0 {
		return nil, errors.New("no command configured")
	}
	argv := make([]string, 0, len(tmpl))
	for i, arg := range tmpl {
		t, err := template.New("arg").Option("missingkey=error").Parse(arg)
		if err != nil {
			return nil, fmt.Errorf("argument %d: %w", i, err)
		}
		var b strings.Builder
		if err := t.Execute(&b, data); err != nil {
			return nil, fmt.Errorf("argument %d: %w", i, err)
		}
		if b.Len() == 0 {
			return nil, fmt.Errorf("argument %d renders empty", i)
		}
		argv = append(argv, b.String())
	}
	return argv, nil
}

func (l *Lab) power(ctx context.Context, op, server string, tmpl []string, snapshot string) error {
	s, err := l.File.Server(server)
	if err != nil {
		return err
	}
	argv, err := render(tmpl, templateData{VM: s.VM, Server: s.Name, Address: s.Address, Snapshot: snapshot})
	if err != nil {
		return fmt.Errorf("power %s of %s: %w", op, server, err)
	}
	// Only the operation and the server are logged; command arguments may name
	// hypervisor endpoints and are kept out of logs.
	l.Log.Info("lab driver power", "op", op, "server", server)
	if err := l.Exec(ctx, argv); err != nil {
		return fmt.Errorf("power %s of %s: %w", op, server, err)
	}
	return nil
}

// PowerOff turns a server off.
func (l *Lab) PowerOff(ctx context.Context, server string) error {
	return l.power(ctx, "off", server, l.File.Power.Off, "")
}

// PowerOn turns a server on.
func (l *Lab) PowerOn(ctx context.Context, server string) error {
	return l.power(ctx, "on", server, l.File.Power.On, "")
}

// PowerCycle resets a server; without a cycle command, it powers it off and on.
func (l *Lab) PowerCycle(ctx context.Context, server string) error {
	if len(l.File.Power.Cycle) > 0 {
		return l.power(ctx, "cycle", server, l.File.Power.Cycle, "")
	}
	if err := l.PowerOff(ctx, server); err != nil {
		return err
	}
	return l.PowerOn(ctx, server)
}

// RevertSnapshot reverts a server to a named snapshot.
func (l *Lab) RevertSnapshot(ctx context.Context, server, snapshot string) error {
	if !snapName.MatchString(snapshot) {
		return fmt.Errorf("refused snapshot name %q", snapshot)
	}
	return l.power(ctx, "revert", server, l.File.Power.Revert, snapshot)
}

// ExecCommand is the default Executor: it runs the command without a shell and
// reports only its exit status, never its output.
func ExecCommand(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		return errors.New("empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("%s exited with status %d", argv[0], ee.ExitCode())
		}
		return fmt.Errorf("%s: %w", argv[0], err)
	}
	return nil
}
