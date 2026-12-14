// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

const (
	minReason = 10
	maxReason = 500
)

var secretFilePath = regexp.MustCompile(`^/run/secrets/officina/[^/]+$`)

// command runs one implemented command after the flag and self-identity checks.
type command func(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error

// implemented are the commands of this release; every other command reports
// "not implemented".
var implemented = map[string]command{
	"plan":                 runPlan,
	"apply":                runApply,
	"smoke":                runSmokeCommand,
	"recover-unseal-key":   runRecover,
	"login":                runLogin,
	"versions":             runVersions,
	"alerts list":          runAlertsList,
	"alerts ack":           runAlertsAck,
	"break-glass harbor":   runBreakGlass("harbor"),
	"break-glass keycloak": runBreakGlass("keycloak"),
	"destroy":              runDestroy,
}

// globals are the global flags.
type globals struct {
	config             string
	operator           string
	unverifiedIdentity bool
	reason             string
	output             string
	logLevel           string
	// printToken is login's --print-token.
	printToken bool
	// args are the command's positional arguments.
	args []string
	// self is the verified deployer identity; verified is set by run before
	// any command runs.
	self     buildinfo.Identity
	verified bool
	// destroy are the flags of destroy.
	destroy *destroyFlags
	// cleanups run when the command ends, whatever its outcome.
	cleanups []func() error
}

// atExit registers a clean-up that runs when the command ends.
func (g *globals) atExit(f func() error) { g.cleanups = append(g.cleanups, f) }

// cleanUp runs the registered clean-ups, newest first.
func (g *globals) cleanUp() {
	for i := len(g.cleanups) - 1; i >= 0; i-- {
		_ = g.cleanups[i]()
	}
	g.cleanups = nil
}

type destroyFlags struct {
	confirmLab        string
	exportTo          string
	exportCredentials string
}

func main() {
	os.Exit(run(os.Args[1:], defaultDeps()))
}

// run executes the command line and returns the exit status. The deployer
// self-identity check is its first step, before any flag, argument or command
// check; only a help request is exempt (cli.md, deployer self-identity).
func run(args []string, d deps) int {
	fillDefaults(&d)
	root, g := newRoot(d)
	root.SetArgs(args)
	if !isHelpRequest(args) {
		self, err := d.verify(context.Background())
		if err != nil {
			ee := &exitError{code: exitArtefact, name: "deployer-image-not-verified", msg: err.Error()}
			// Name the command and honour --output where the command line
			// allows it; neither is validated yet.
			if c, rest, ferr := root.Find(args); ferr == nil {
				_ = c.ParseFlags(rest)
				if c != root {
					ee.command = commandName(c)
				}
			}
			report(d, root, ee)
			return ee.code
		}
		g.self, g.verified = self, true
	}
	interrupt := d.interrupt
	if interrupt == nil {
		interrupt = onSignal(d.stderr)
	}
	ctx, cancel := interrupt(context.Background())
	err := root.ExecuteContext(ctx)
	cancel()
	g.cleanUp()
	if err == nil {
		return exitOK
	}
	var ee *exitError
	if !errors.As(err, &ee) {
		// Errors from the flag and argument parser.
		ee = &exitError{code: exitConfig, name: "invalid-flags", msg: err.Error()}
	}
	report(d, root, ee)
	return ee.code
}

// onSignal returns the context of a command that ends on the first SIGINT
// (Ctrl-C) or SIGTERM (a container stop). The running command then stops,
// and what it must not leave behind is cleaned up on contexts that no
// longer follow this one. From then on the signals have their usual effect
// again: a second one ends the deployer at once, without clean-up.
func onSignal(stderr io.Writer) func(context.Context) (context.Context, context.CancelFunc) {
	return func(parent context.Context) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(parent)
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		go func() {
			defer signal.Stop(ch)
			select {
			case sig := <-ch:
				_, _ = fmt.Fprintf(stderr, "officina-bootloader: %s received: stopping and cleaning up; a second signal ends the deployer at once, without clean-up\n", sig)
				cancel()
			case <-ctx.Done():
			}
		}()
		return ctx, cancel
	}
}

// report writes an error: a log line on stderr and, with --output json, one
// JSON document on stdout.
func report(d deps, root *cobra.Command, ee *exitError) {
	_, _ = fmt.Fprintf(d.stderr, "officina-bootloader: %s\n", ee.msg)
	// A quiet error has already written its JSON document on stdout.
	if out, _ := root.PersistentFlags().GetString("output"); out == "json" && !ee.quiet {
		doc := map[string]any{"error": ee.name, "message": ee.msg, "exitCode": ee.code}
		if ee.command != "" {
			doc["command"] = ee.command
		}
		_ = json.NewEncoder(d.stdout).Encode(doc)
	}
}

// isHelpRequest reports whether the command line asks only for help: no
// arguments, the help command, or --help or -h before a "--".
func isHelpRequest(args []string) bool {
	if len(args) == 0 || args[0] == "help" {
		return true
	}
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "--help", "-h":
			return true
		}
	}
	return false
}

// commandName is the name a command's errors carry: the top-level command
// (for example "alerts" for "alerts ack").
func commandName(c *cobra.Command) string {
	for c.HasParent() && c.Parent() != c.Root() {
		c = c.Parent()
	}
	return c.Name()
}

func newRootCommand(d deps) *cobra.Command {
	root, _ := newRoot(d)
	return root
}

func newRoot(d deps) (*cobra.Command, *globals) {
	g := &globals{}
	root := &cobra.Command{
		Use:           "officina-bootloader",
		Short:         "Install and maintain an Officina SDV lab",
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return c.Help()
		},
	}
	root.CompletionOptions.DisableDefaultCmd = true
	if d.stdout != nil {
		root.SetOut(d.stdout)
	}
	if d.stderr != nil {
		root.SetErr(d.stderr)
	}
	pf := root.PersistentFlags()
	pf.StringVar(&g.config, "config", "/etc/officina/lab.yaml", "lab configuration file")
	pf.StringVar(&g.operator, "operator", "", "declared operator name, required while the identity is unverified")
	pf.BoolVar(&g.unverifiedIdentity, "unverified-identity", false, "run without identity-provider sign-in on an installed lab (requires --operator and --reason)")
	pf.StringVar(&g.reason, "reason", "", "why the identity provider cannot be used (10-500 characters)")
	pf.StringVar(&g.output, "output", "text", "output format: text or json")
	pf.StringVar(&g.logLevel, "log-level", "info", "log level: info or debug")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &exitError{code: exitConfig, name: "invalid-flags", msg: err.Error()}
	})

	// action builds a command's run function: the flag checks, then the
	// command itself. run has verified the self-identity before.
	action := func(name string, needsOperator bool, extra func() error) func(*cobra.Command, []string) error {
		return func(c *cobra.Command, args []string) error {
			g.args = args
			if !g.verified {
				return withCommand(&exitError{code: exitInternal, name: "internal",
					msg: "the self-identity check did not run"}, name)
			}
			self := g.self
			if err := checkGlobals(g); err != nil {
				return withCommand(err, name)
			}
			if extra != nil {
				if err := extra(); err != nil {
					return withCommand(err, name)
				}
			}
			if impl, ok := implemented[c.Name()]; ok && c.Parent() == c.Root() {
				return withCommand(impl(c.Context(), d, g, self), name)
			}
			if impl, ok := implemented[c.Parent().Name()+" "+c.Name()]; ok && c.Parent().Parent() == c.Root() {
				return withCommand(impl(c.Context(), d, g, self), name)
			}
			// The identity provider does not exist yet, so the operator is unverified.
			if needsOperator && g.operator == "" {
				return withCommand(&exitError{code: exitConfig, name: "invalid-flags",
					msg: "--operator is required while the operator identity is unverified"}, name)
			}
			return withCommand(&exitError{code: exitInternal, name: "not-implemented", msg: name + ": not implemented"}, name)
		}
	}

	simple := func(use, short string, needsOperator bool) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: action(use, needsOperator, nil)}
	}

	df := &destroyFlags{}
	g.destroy = df
	destroy := &cobra.Command{
		Use:   "destroy",
		Short: "Export the evidence and reset the lab",
		Args:  cobra.NoArgs,
		RunE:  action("destroy", true, func() error { return checkDestroy(df) }),
	}
	destroy.Flags().StringVar(&df.confirmLab, "confirm-lab", "", "lab name, must equal lab.name")
	destroy.Flags().StringVar(&df.exportTo, "export-to", "", "export target: a directory or s3://<bucket>/<prefix>")
	destroy.Flags().StringVar(&df.exportCredentials, "export-credentials", "", "credentials file for an s3:// target, under /run/secrets/officina/")

	breakGlass := &cobra.Command{Use: "break-glass", Short: "Issue a break-glass password", Args: cobra.NoArgs}
	breakGlass.AddCommand(
		&cobra.Command{Use: "harbor", Short: "Issue the image registry's admin password once", Args: cobra.NoArgs, RunE: action("break-glass", true, nil)},
		&cobra.Command{Use: "keycloak", Short: "Issue the identity provider's break-glass password once", Args: cobra.NoArgs, RunE: action("break-glass", true, nil)},
	)
	alerts := &cobra.Command{Use: "alerts", Short: "List and acknowledge break-glass alerts", Args: cobra.NoArgs}
	alerts.AddCommand(
		&cobra.Command{Use: "list", Short: "List open alerts", Args: cobra.NoArgs, RunE: action("alerts", true, nil)},
		&cobra.Command{Use: "ack <id>", Short: "Acknowledge an alert", Args: exactArgs(1), RunE: action("alerts", true, nil)},
	)

	login := simple("login", "Sign in and print the verified identity and roles", false)
	login.Flags().BoolVar(&g.printToken, "print-token", false, "print only the current access token on standard output")

	root.AddCommand(
		simple("plan", "Validate the configuration and list every change", true),
		simple("apply", "Install or update the lab", true),
		destroy,
		simple("versions", "Print the component manifest of the running lab", true),
		simple("smoke", "Run the smoke checks against the running lab", true),
		simple("recover-unseal-key", "Rebuild a lost unseal key from three unseal-key shares", true),
		breakGlass,
		alerts,
		login,
		postRenderCommand(),
	)
	for _, c := range root.Commands() {
		if c.Args == nil {
			c.Args = cobra.NoArgs
		}
	}
	return root, g
}

func exactArgs(n int) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if err := cobra.ExactArgs(n)(c, args); err != nil {
			return &exitError{code: exitConfig, name: "invalid-flags", msg: err.Error()}
		}
		return nil
	}
}

func withCommand(err error, name string) error {
	var ee *exitError
	if errors.As(err, &ee) && ee.command == "" {
		ee.command = name
	}
	return err
}

// checkGlobals validates the global flags before any other step.
func checkGlobals(g *globals) error {
	bad := func(msg string) error { return &exitError{code: exitConfig, name: "invalid-flags", msg: msg} }
	switch g.output {
	case "text", "json":
	default:
		return bad(fmt.Sprintf("--output must be text or json, not %q", g.output))
	}
	switch g.logLevel {
	case "info", "debug":
	default:
		return bad(fmt.Sprintf("--log-level must be info or debug, not %q", g.logLevel))
	}
	if g.reason != "" && !g.unverifiedIdentity {
		return bad("--reason is only accepted with --unverified-identity")
	}
	if g.unverifiedIdentity {
		if g.operator == "" {
			return bad("--unverified-identity requires --operator")
		}
		if g.reason == "" {
			return bad("--unverified-identity requires --reason")
		}
		if n := len([]rune(strings.TrimSpace(g.reason))); n < minReason || n > maxReason {
			return bad(fmt.Sprintf("--reason must be %d-%d characters, got %d", minReason, maxReason, n))
		}
	}
	return nil
}

// checkDestroy validates the destroy flags before any other step.
func checkDestroy(f *destroyFlags) error {
	if f.exportTo == "" {
		return &exitError{code: exitDestroyRefused, name: "destroy-refused", msg: "destroy requires --export-to"}
	}
	if f.confirmLab == "" {
		return &exitError{code: exitDestroyRefused, name: "destroy-refused", msg: "destroy requires --confirm-lab <lab name>"}
	}
	bad := func(msg string) error { return &exitError{code: exitConfig, name: "invalid-flags", msg: msg} }
	if strings.HasPrefix(f.exportTo, "s3://") {
		if f.exportCredentials == "" {
			return bad("--export-credentials is required for an s3:// export target")
		}
		if !secretFilePath.MatchString(f.exportCredentials) {
			return bad("--export-credentials must name a file under /run/secrets/officina/")
		}
		return nil
	}
	if f.exportCredentials != "" {
		return bad("--export-credentials is only accepted for an s3:// export target")
	}
	return nil
}
