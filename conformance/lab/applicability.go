// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/kubecsr"
	"github.com/officina-sdv/officina-sdv/bootloader/profiles"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
	"github.com/officina-sdv/officina-sdv/conformance/lab/kindlab"
)

// conformanceGroup is the group of the runner's own certificate.
const conformanceGroup = "officina:conformance"

// loadLabFile reads a lab file of either target: a lab driven by the lab
// driver, or a lab on an existing kind cluster (kindlab), which the runner
// reaches without a driver.
func loadLabFile(path string) (*driver.LabFile, *kindlab.Lab, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the lab file is named by the operator
	if err != nil {
		return nil, nil, err
	}
	var peek struct {
		Target string `json:"target"`
	}
	if err := yaml.Unmarshal(data, &peek); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	if peek.Target == checks.TargetKind {
		k, err := kindlab.LoadLab(path)
		if err != nil {
			return nil, nil, err
		}
		return &driver.LabFile{Name: k.Name, DNSZone: k.DNSZone, Target: checks.TargetKind, Config: k.Config}, k, nil
	}
	l, err := driver.LoadLab(path)
	if err != nil {
		return nil, nil, err
	}
	if l.Target == "" {
		l.Target = checks.TargetServers
	}
	return l, nil, nil
}

// explicitNames returns the checks named on the command line, not through
// a suite.
func explicitNames(o *options) map[string]bool {
	out := map[string]bool{}
	for _, n := range o.names {
		out[n] = true
	}
	for _, s := range o.suites {
		switch checks.Suite(s) {
		case checks.SuiteSmoke, checks.SuiteConformance, checks.SuiteOffline:
		default:
			out[s] = true
		}
	}
	return out
}

func (a *app) profiles(repo string) string {
	if a.profilesDir != "" {
		return a.profilesDir
	}
	return filepath.Join(repo, filepath.FromSlash(profiles.Dir))
}

// applicable drops the selected checks that do not apply to the lab's
// profile (its checks.notApplicable) or to an existing cluster (checks that
// need the servers) and returns them as the record's notApplicable list;
// naming one explicitly is refused. partsOut are the profile's exclusions
// of check parts, which the checks themselves report.
func (a *app) applicable(repo string, selected []checks.Check, explicit map[string]bool, profile, target string) (
	run []checks.Check, skipped, partsOut []checks.NotApplicableEntry, err error) {
	p, err := profiles.LoadProfile(a.profiles(repo), profile)
	if err != nil {
		return nil, nil, nil, err
	}
	byProfile := map[string]profiles.NotApplicable{}
	for _, n := range p.NotApplicable {
		if n.Part != "" {
			partsOut = append(partsOut, checks.NotApplicableEntry{Name: n.Name, Part: n.Part, Reason: n.Reason, Detail: n.Detail})
			continue
		}
		byProfile[n.Name] = n
	}
	for _, c := range selected {
		entry, excluded := checks.NotApplicableEntry{}, false
		if n, ok := byProfile[c.Name]; ok {
			entry, excluded = checks.NotApplicableEntry{Name: c.Name, Reason: n.Reason, Detail: n.Detail}, true
		} else if target == checks.TargetKind && c.NeedsServers {
			entry, excluded = checks.NotApplicableEntry{Name: c.Name, Reason: checks.ReasonExistingCluster, Detail: "needs the servers"}, true
		}
		if !excluded {
			run = append(run, c)
			continue
		}
		if explicit[c.Name] {
			why := "profile " + profile
			if entry.Reason == checks.ReasonExistingCluster {
				why = "an existing cluster (it needs the servers)"
			}
			return nil, nil, nil, fmt.Errorf("check %s does not apply to %s", c.Name, why)
		}
		skipped = append(skipped, entry)
	}
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].Name < skipped[j].Name })
	return run, skipped, partsOut, nil
}

func (a *app) client(kubeconfig string) (kubernetes.Interface, error) {
	if a.kubeClient != nil {
		return a.kubeClient(kubeconfig)
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(cfg)
}

// checkRecordedProfile refuses a lab whose recorded profile or target
// differs from its configuration and lab file.
func (a *app) checkRecordedProfile(ctx context.Context, env *checks.Env, profile, target string) error {
	read := a.recordedProfile
	if read == nil {
		read = func(ctx context.Context, env *checks.Env) (string, string, bool, error) {
			if env.Kube.Kubeconfig == "" {
				return "", "", false, nil
			}
			c, err := a.client(env.Kube.Kubeconfig)
			if err != nil {
				return "", "", false, err
			}
			return labkit.ReadLabProfile(ctx, &labkit.Kube{Core: c})
		}
	}
	got, gotTarget, ok, err := read(ctx, env)
	if err != nil {
		return fmt.Errorf("the lab's recorded profile: %w", err)
	}
	if !ok {
		return nil
	}
	if got != profile {
		return fmt.Errorf("the lab was installed with profile %s, but its configuration says %s", got, profile)
	}
	if gotTarget != "" && gotTarget != target {
		return fmt.Errorf("the lab was installed on target %s, but its lab file says %s", gotTarget, target)
	}
	return nil
}

// kindCredential obtains the run's one-hour O=officina:conformance
// certificate through the CSR API with the kind cluster's administrator
// kubeconfig, which is used for nothing else, and writes a kubeconfig of
// that certificate into a private directory removed by cleanup.
func (a *app) kindCredential(ctx context.Context, l *kindlab.Lab, runID string) (string, func(), error) {
	admin, err := a.client(l.Kind.Kubeconfig)
	if err != nil {
		return "", func() {}, err
	}
	server, ca, err := kubecsr.AdminCluster(l.Kind.Kubeconfig)
	if err != nil {
		return "", func() {}, err
	}
	c, err := kubecsr.Issue(ctx, kubecsr.Request{Client: admin, Name: "officina-conformance-" + strings.ToLower(runID),
		CommonName: "officina-conformance:" + runID, Organization: []string{conformanceGroup}})
	if err != nil {
		return "", func() {}, err
	}
	kc, err := kubecsr.Kubeconfig(server, ca, c, "officina-conformance")
	if err != nil {
		return "", func() {}, err
	}
	dir, err := os.MkdirTemp("", "officina-conformance-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	path := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(path, kc, 0o600); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return path, cleanup, nil
}

// kind runs lab-runner kind create|unseal-key|git-server|delete --lab <file>,
// and kind git-serve, the test-only Git server inside its container.
func (a *app) kind(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "git-serve" {
		return a.gitServe(args[1:])
	}
	if len(args) == 0 || !slices.Contains([]string{"create", "unseal-key", "git-server", "delete"}, args[0]) {
		return a.refuse("kind needs create, unseal-key, git-server or delete")
	}
	o, err := parseOptions(args[1:], flagSet("--lab"))
	if err != nil {
		return a.refuse("%v", err)
	}
	if o.lab == "" || len(o.names) > 0 {
		return a.refuse("kind %s needs --lab <kind lab file> and nothing else", args[0])
	}
	l, err := kindlab.LoadLab(o.lab)
	if err != nil {
		return a.refuse("%v", err)
	}
	repo, err := a.repo("")
	if err != nil {
		return a.refuse("%v", err)
	}
	r := &kindlab.Runner{Lab: l, LockFile: filepath.Join(repo, componentsLockPath), RepoRoot: repo, NewKube: a.client, Stdout: a.stdout}
	switch args[0] {
	case "create":
		err = r.Create(ctx)
	case "unseal-key":
		err = r.UnsealKey(ctx)
	case "git-server":
		err = r.GitServer(ctx)
	default:
		err = r.Delete(ctx)
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "kind %s: %v\n", args[0], err)
		return exitFail
	}
	return exitPass
}

// gitServe serves a Git root read-only over HTTPS: kind git-serve --root
// <dir> --cert <file> --key <file> --listen <address>. It is the command of
// the test-only Git server's container.
func (a *app) gitServe(args []string) int {
	fs := flag.NewFlagSet("kind git-serve", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	root := fs.String("root", "", "directory that holds the served repositories")
	cert := fs.String("cert", "", "server certificate")
	key := fs.String("key", "", "server key")
	listen := fs.String("listen", ":443", "listen address")
	if err := fs.Parse(args); err != nil || *root == "" || *cert == "" || *key == "" || fs.NArg() != 0 {
		return a.refuse("kind git-serve needs --root, --cert and --key")
	}
	if err := kindlab.GitServe(*listen, *root, *cert, *key); err != nil {
		fmt.Fprintf(a.stderr, "kind git-serve: %v\n", err)
		return exitFail
	}
	return exitPass
}
