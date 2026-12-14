// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// Stage1Name is the name of the first stage: OS, RKE2 and cluster add-ons.
const Stage1Name = "stage1"

// Readiness of stage 1.
const (
	minReadyNodes       = 3
	healthyEtcdMembers  = 3
	defaultReadyTimeout = 30 * time.Minute
	readyPollInterval   = 10 * time.Second
)

// Inventory writes the Ansible inventory of the lab: every server by its
// address, with its pool and control-plane role, the SSH key and the pinned
// known hosts. Host keys are always checked.
//
// caFile is the lab CA certificate on the deployer; the servers trust it for
// pulls from the lab registry.
func Inventory(cfg *config.Config, keyFile, knownHosts, caFile string) ([]byte, error) {
	hosts := map[string]any{}
	agents := map[string]any{}
	addresses := make([]string, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		h := map[string]any{
			"ansible_host":           s.Address,
			"officina_pool":          s.Pool,
			"officina_control_plane": s.ControlPlane,
		}
		if s.ControlPlane {
			hosts[s.Hostname] = h
		} else {
			agents[s.Hostname] = h
		}
		addresses = append(addresses, s.Address)
	}
	children := map[string]any{"servers": map[string]any{"hosts": hosts}}
	if len(agents) > 0 {
		children[AgentsGroup] = map[string]any{"hosts": agents}
	}
	inv := map[string]any{
		"all": map[string]any{
			"vars": map[string]any{
				"ansible_user":                 cfg.Access.User,
				"ansible_ssh_private_key_file": keyFile,
				"ansible_ssh_common_args":      "-o UserKnownHostsFile=" + knownHosts + " -o StrictHostKeyChecking=yes",
				"officina_lab_name":            cfg.Lab.Name,
				"officina_dns_zone":            cfg.Lab.DNSZone,
				"officina_ingress_address":     cfg.Ingress.Address,
				"officina_server_addresses":    addresses,
				"officina_first_server":        cfg.Servers[0].Hostname,
				"officina_ca_certificate":      caFile,
			},
			"children": children,
		},
	}
	return yaml.Marshal(inv)
}

// AgentsGroup is the inventory group of the servers outside the control
// plane, which join as RKE2 agents.
const AgentsGroup = "agents"

func hasAgents(cfg *config.Config) bool {
	for _, s := range cfg.Servers {
		if !s.ControlPlane {
			return true
		}
	}
	return false
}

// Ansible runs the stage-1 playbook.
type Ansible struct {
	// Binary is ansible-playbook.
	Binary string
	// Playbook is site.yml.
	Playbook string
	// Inventory is the inventory file written for the run.
	Inventory string
	// TempDir holds Ansible's local temporary files (on the deployer).
	TempDir string
	// ExtraVarsFile, when it exists, is passed to every playbook run (the
	// unseal key, written only for the run on tmpfs, mode 0600).
	ExtraVarsFile string
}

// unsealProbePlaybook is the read-only probe next to site.yml.
const unsealProbePlaybook = "unseal-key-state.yml"

// UnsealKeyState runs the read-only probe playbook and returns the presence
// and SHA-256 of the unseal key file on every server.
func (a Ansible) UnsealKeyState(ctx context.Context) ([]ServerKey, error) {
	bin := a.Binary
	if bin == "" {
		bin = "ansible-playbook"
	}
	cmd := exec.CommandContext(ctx, bin, "-i", a.Inventory, filepath.Join(filepath.Dir(a.Playbook), unsealProbePlaybook)) //nolint:gosec // fixed playbook
	cmd.Env = a.env(true)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("unseal key probe: %w: %s", err, lastLine(stderr.String()))
	}
	return ParseUnsealKeyState(stdout.Bytes())
}

func (a Ansible) env(check bool) []string {
	env := append(os.Environ(),
		"ANSIBLE_HOST_KEY_CHECKING=True",
		"ANSIBLE_RETRY_FILES_ENABLED=False",
		// Pipelining sends modules over stdin, so check mode leaves no
		// temporary module files on a server.
		"ANSIBLE_PIPELINING=True",
		"ANSIBLE_NOCOLOR=True",
	)
	if a.TempDir != "" {
		env = append(env, "ANSIBLE_LOCAL_TEMP="+a.TempDir)
	}
	if check {
		env = append(env, "ANSIBLE_STDOUT_CALLBACK=ansible.posix.json", "ANSIBLE_CALLBACK_RESULT_FORMAT=json")
	}
	return env
}

func (a Ansible) command(ctx context.Context, check bool, limit string) *exec.Cmd {
	bin := a.Binary
	if bin == "" {
		bin = "ansible-playbook"
	}
	args := []string{"-i", a.Inventory, a.Playbook}
	if check {
		args = append(args, "--check", "--diff")
	}
	if limit != "" {
		args = append(args, "--limit", limit)
	}
	if a.ExtraVarsFile != "" {
		if _, err := os.Stat(a.ExtraVarsFile); err == nil {
			args = append(args, "--extra-vars", "@"+a.ExtraVarsFile)
		}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = a.env(check)
	return cmd
}

// Check runs the playbook of a stage in check mode and returns the JSON
// report. Check mode changes nothing on a server.
func (a Ansible) Check(ctx context.Context, stage string) ([]byte, error) {
	if stage != Stage1Name {
		return []byte(`{"plays": [], "stats": {}}`), nil
	}
	cmd := a.command(ctx, true, "")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	// Exit 2 reports failed hosts, which the JSON report names.
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 2) {
		return nil, fmt.Errorf("ansible-playbook --check: %w: %s", err, lastLine(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Run applies the playbook, optionally limited to some hosts.
func (a Ansible) Run(ctx context.Context, limit string) error {
	cmd := a.command(ctx, false, limit)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ansible-playbook: %w: %s", err, lastLine(out.String()))
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	const maxLen = 300
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	return s
}

// Stage1 installs the operating-system baseline and RKE2 with Ansible and
// applies the cluster add-ons.
type Stage1 struct {
	Config  *config.Config
	Ansible interface {
		Check(ctx context.Context, stage string) ([]byte, error)
		Run(ctx context.Context, limit string) error
	}
	// Kube returns the cluster once the first API server is up.
	Kube    func(ctx context.Context) (kubernetes.Interface, error)
	Applier Applier
	Addons  AddonOptions
	// AddonMirror, when set, returns what the cluster's add-ons already run
	// from the lab mirror (CurrentAddonMirror), so that a re-run applies them
	// with the same references instead of the upstream ones, and a bumped
	// image upstream until stage 3 mirrors it.
	AddonMirror func(ctx context.Context, kube kubernetes.Interface) (RunningMirror, error)
	State       *InstallStateStore
	// ReadyTimeout bounds the wait for the nodes and etcd.
	ReadyTimeout time.Duration
	Now          func() time.Time
	// Unseal prepares OpenBao's static unseal key before the playbook runs.
	Unseal *UnsealKeyStep
	// Pools moves nodes between pools and removes the nodes of removed
	// servers, on a lab with a cluster.
	Pools *PoolStep
}

// Number implements Stage.
func (s *Stage1) Number() int { return 1 }

// Name implements Stage.
func (s *Stage1) Name() string { return Stage1Name }

// Run implements Stage: every change that Ansible check mode finds, and
// every node pool change, must be in the run's plan before anything is
// applied. Pool moves and node removals follow the playbook, so that new
// servers have joined first.
func (s *Stage1) Run(ctx context.Context, rc *RunContext) error {
	changes, err := s.Changes(ctx)
	if err != nil {
		return err
	}
	pools, err := s.Pools.Changes(ctx)
	if err != nil {
		return err
	}
	if err := admitInfra(rc, append(slices.Clone(changes), pools...)); err != nil {
		return err
	}
	// The playbook does not tell which of its changes it made before a
	// failure, so they are reported once it succeeded.
	err = s.Apply(ctx)
	recordInfra(rc, changes, err)
	if err != nil || len(pools) == 0 {
		return err
	}
	err = s.Pools.Apply(ctx)
	recordInfra(rc, pools, err)
	return err
}

// Changes returns what stage 1 would change now, from Ansible check mode.
func (s *Stage1) Changes(ctx context.Context) ([]planner.InfraChange, error) {
	out, err := s.Ansible.Check(ctx, Stage1Name)
	if err != nil {
		return nil, err
	}
	src := &planner.Sources{Ansible: map[string][]byte{Stage1Name: out}}
	p, err := planner.Build(planner.Header{}, planner.Environment{}, src)
	if err != nil {
		return nil, err
	}
	return p.Infrastructure.Changes, nil
}

// Apply runs stage 1: RKE2 on the first server, the Gateway API CRDs and
// Cilium as soon as its API server is up, the other servers, then CoreDNS and
// metrics-server. It records the cluster creation once the cluster exists and
// is done when three nodes are Ready and etcd is healthy.
func (s *Stage1) Apply(ctx context.Context) error {
	first := s.Config.Servers[0].Hostname
	if s.Unseal != nil {
		cleanup, err := s.Unseal.Prepare(ctx)
		if err != nil {
			return err
		}
		defer cleanup()
	}
	if err := s.Ansible.Run(ctx, first); err != nil {
		return fmt.Errorf("first server: %w", err)
	}
	kube, err := s.Kube(ctx)
	if err != nil {
		return fmt.Errorf("first API server: %w", err)
	}
	opts := s.Addons
	if s.AddonMirror != nil {
		running, err := s.AddonMirror(ctx, kube)
		if err != nil {
			return err
		}
		opts = running.On(opts)
	}
	rendered, err := RenderAddons(opts)
	if err != nil {
		return err
	}
	split := 0
	for i, r := range rendered {
		if r.Name == "cilium" {
			split = i + 1
		}
	}
	if err := ApplyAddons(ctx, s.Applier, rendered[:split]); err != nil {
		return err
	}
	if s.State != nil {
		if err := s.State.MarkClusterCreated(s.Config.Lab.Name); err != nil {
			return err
		}
	}
	if len(s.Config.Servers) > 1 {
		if err := s.Ansible.Run(ctx, "servers:!"+first); err != nil {
			return fmt.Errorf("joining servers: %w", err)
		}
	}
	if hasAgents(s.Config) {
		if err := s.Ansible.Run(ctx, AgentsGroup); err != nil {
			return fmt.Errorf("joining agents: %w", err)
		}
	}
	if err := ApplyAddons(ctx, s.Applier, rendered[split:]); err != nil {
		return err
	}
	timeout := s.ReadyTimeout
	if timeout == 0 {
		timeout = defaultReadyTimeout
	}
	return WaitClusterReady(ctx, kube, timeout, readyPollInterval)
}

// WaitClusterReady waits until at least three nodes are Ready and three etcd
// members (the etcd static pods) are Ready.
func WaitClusterReady(ctx context.Context, kube kubernetes.Interface, timeout, interval time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last string
	for {
		ready, etcd, err := clusterReadiness(ctx, kube)
		if err == nil && ready >= minReadyNodes && etcd >= healthyEtcdMembers {
			return nil
		}
		if err != nil {
			last = err.Error()
		} else {
			last = fmt.Sprintf("%d nodes Ready, %d etcd members healthy", ready, etcd)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the cluster did not become ready: %s", last)
		case <-time.After(interval):
		}
	}
}

func clusterReadiness(ctx context.Context, kube kubernetes.Interface) (nodes, etcd int, err error) {
	nl, err := kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, 0, err
	}
	for _, n := range nl.Items {
		for _, c := range n.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				nodes++
			}
		}
	}
	pl, err := kube.CoreV1().Pods("kube-system").List(ctx, metav1.ListOptions{LabelSelector: "component=etcd"})
	if err != nil {
		return nodes, 0, err
	}
	for _, p := range pl.Items {
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				etcd++
			}
		}
	}
	return nodes, etcd, nil
}

// WriteInventory writes the inventory of cfg into dir and returns its path.
func WriteInventory(cfg *config.Config, dir, keyFile, knownHosts, caFile string) (string, error) {
	inv, err := Inventory(cfg, keyFile, knownHosts, caFile)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "inventory.yaml")
	return p, WriteFileAtomic(p, inv, 0o600)
}
