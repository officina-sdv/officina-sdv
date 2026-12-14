// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package driver injects faults into a test lab and controls the power and
// snapshots of its machines, for the conformance scenarios.
package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/yaml"
)

// DeployerHost names the deployer host (the maintainer workstation that runs
// the deployer container) as a target of egress faults.
const DeployerHost = "deployer"

// ErrConnectionLost reports a remote command whose connection closed before it
// returned an exit status, as during a reboot.
var ErrConnectionLost = errors.New("connection lost before the command returned")

// Driver is what the conformance scenarios use to change a test lab.
type Driver interface {
	// SkewClock moves the server's clock by offset (whole seconds).
	SkewClock(ctx context.Context, server string, offset time.Duration) error
	// StopTimeService and StartTimeService stop and restart time synchronisation.
	StopTimeService(ctx context.Context, server string) error
	StartTimeService(ctx context.Context, server string) error
	// DeleteFile removes one file on a server.
	DeleteFile(ctx context.Context, server, file string) error
	// Reboot restarts a server.
	Reboot(ctx context.Context, server string) error
	// ListFiles lists every file below the roots, for the pre-install snapshot.
	ListFiles(ctx context.Context, server string, roots ...string) ([]FileEntry, error)
	// BlockEgress and UnblockEgress block and unblock outgoing traffic to a
	// named host, on a server or on DeployerHost.
	BlockEgress(ctx context.Context, host, target string) error
	UnblockEgress(ctx context.Context, host, target string) error
	// PowerOff, PowerOn and PowerCycle control a server's power.
	PowerOff(ctx context.Context, server string) error
	PowerOn(ctx context.Context, server string) error
	PowerCycle(ctx context.Context, server string) error
	// RevertSnapshot reverts a server to a named snapshot.
	RevertSnapshot(ctx context.Context, server, snapshot string) error
}

// FileEntry is one line of a file listing.
type FileEntry struct {
	Type string // find %y: f, d, l, ...
	Mode string // octal permission bits
	Size int64
	Path string
}

// Runner runs a command, given as an argument vector, on a host and returns
// its standard output.
type Runner interface {
	Run(ctx context.Context, host string, argv []string) ([]byte, error)
}

// Executor runs a power or snapshot command on the maintainer workstation.
type Executor func(ctx context.Context, argv []string) error

// LabFile is the description of a test lab (conformance/lab/vmlab/lab.example.yaml).
type LabFile struct {
	Name    string `json:"name"`
	DNSZone string `json:"dnsZone"`
	// Target is servers (the default) for a lab driven by this driver; a
	// lab on an existing kind cluster has its own file (kindlab). The lab's
	// profile is that of its configuration.
	Target   string     `json:"target,omitempty"`
	Config   string     `json:"config,omitempty"`
	Registry string     `json:"registry"`
	Access   Access     `json:"access"`
	Servers  []Server   `json:"servers"`
	Snapshot string     `json:"snapshot,omitempty"`
	Power    PowerTable `json:"power"`
}

// Access names the SSH credentials of the lab by path.
type Access struct {
	User          string `json:"user"`
	SSHPrivateKey string `json:"sshPrivateKey"`
	KnownHosts    string `json:"knownHosts"`
}

// Server is one machine of the lab.
type Server struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	VM      string `json:"vm"`
	Spare   bool   `json:"spare,omitempty"`
}

// PowerTable holds the command templates of the power and snapshot operations.
type PowerTable struct {
	Off    []string `json:"powerOff"`
	On     []string `json:"powerOn"`
	Cycle  []string `json:"powerCycle,omitempty"`
	Revert []string `json:"revertSnapshot"`
}

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	hostName = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9.]*[A-Za-z0-9])?$`)
	safePath = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)
	snapName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// LoadLab reads and validates a lab file.
func LoadLab(file string) (*LabFile, error) {
	data, err := os.ReadFile(file) //nolint:gosec // the lab file is named by the operator
	if err != nil {
		return nil, err
	}
	f, err := ParseLab(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return f, nil
}

// ParseLab parses and validates a lab file. Unknown fields are refused.
func ParseLab(data []byte) (*LabFile, error) {
	var f LabFile
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		return nil, err
	}
	return &f, f.validate()
}

func (f *LabFile) validate() error {
	var errs []error
	if !dnsLabel.MatchString(f.Name) {
		errs = append(errs, fmt.Errorf("name: %q is not a DNS label", f.Name))
	}
	if !hostName.MatchString(f.DNSZone) {
		errs = append(errs, fmt.Errorf("dnsZone: %q is not a DNS name", f.DNSZone))
	}
	if f.Target != "" && f.Target != "servers" {
		errs = append(errs, fmt.Errorf("target: %q must be servers; a lab on an existing kind cluster has a kind lab file", f.Target))
	}
	if f.Registry == "" {
		errs = append(errs, errors.New("registry: required"))
	}
	if f.Access.User == "" || !path.IsAbs(f.Access.SSHPrivateKey) || !path.IsAbs(f.Access.KnownHosts) {
		errs = append(errs, errors.New("access: user, and absolute sshPrivateKey and knownHosts paths, are required"))
	}
	if f.Snapshot != "" && !snapName.MatchString(f.Snapshot) {
		errs = append(errs, fmt.Errorf("snapshot: %q is not a valid snapshot name", f.Snapshot))
	}
	names, addrs, regular := map[string]bool{}, map[string]bool{}, 0
	for i, s := range f.Servers {
		if !dnsLabel.MatchString(s.Name) {
			errs = append(errs, fmt.Errorf("servers[%d].name: %q is not a DNS label", i, s.Name))
		}
		if s.Address == "" || s.VM == "" {
			errs = append(errs, fmt.Errorf("servers[%d]: address and vm are required", i))
		}
		if names[s.Name] || addrs[s.Address] {
			errs = append(errs, fmt.Errorf("servers[%d]: duplicate name or address", i))
		}
		names[s.Name], addrs[s.Address] = true, true
		if !s.Spare {
			regular++
		}
	}
	if regular < 3 {
		errs = append(errs, fmt.Errorf("servers: %d servers that are not spare, at least 3 required", regular))
	}
	return errors.Join(errs...)
}

// Server returns the named server.
func (f *LabFile) Server(name string) (Server, error) {
	for _, s := range f.Servers {
		if s.Name == name {
			return s, nil
		}
	}
	return Server{}, fmt.Errorf("unknown server %q", name)
}

// Lab is the Driver of one test lab.
type Lab struct {
	File   *LabFile
	Remote Runner   // runs commands on the servers (SSH)
	Local  Runner   // runs commands on the deployer host
	Exec   Executor // runs power and snapshot commands
	Log    *slog.Logger

	mu      sync.Mutex
	blocked map[string][]string // host + "|" + target -> blocked addresses
}

// New returns the driver of a lab.
func New(f *LabFile, remote, local Runner, exec Executor) *Lab {
	return &Lab{File: f, Remote: remote, Local: local, Exec: exec, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), blocked: map[string][]string{}}
}

func (l *Lab) remote(ctx context.Context, server string, argv ...string) ([]byte, error) {
	s, err := l.File.Server(server)
	if err != nil {
		return nil, err
	}
	l.Log.Debug("lab driver", "server", server, "command", argv[0:min(2, len(argv))])
	return l.Remote.Run(ctx, s.Address, argv)
}

// SkewClock moves the server's clock by offset, rounded to whole seconds.
func (l *Lab) SkewClock(ctx context.Context, server string, offset time.Duration) error {
	secs := int64(offset.Round(time.Second) / time.Second)
	_, err := l.remote(ctx, server, "sudo", "date", "--set="+strconv.FormatInt(secs, 10)+" seconds")
	return err
}

// StopTimeService stops time synchronisation (chrony or systemd-timesyncd).
func (l *Lab) StopTimeService(ctx context.Context, server string) error {
	_, err := l.remote(ctx, server, "sudo", "timedatectl", "set-ntp", "false")
	return err
}

// StartTimeService starts time synchronisation again.
func (l *Lab) StartTimeService(ctx context.Context, server string) error {
	_, err := l.remote(ctx, server, "sudo", "timedatectl", "set-ntp", "true")
	return err
}

func checkPath(p string) error {
	if !safePath.MatchString(p) || path.Clean(p) != p || p == "/" {
		return fmt.Errorf("refused path %q: absolute, clean, without special characters", p)
	}
	return nil
}

// DeleteFile removes one file on a server.
func (l *Lab) DeleteFile(ctx context.Context, server, file string) error {
	if err := checkPath(file); err != nil {
		return err
	}
	_, err := l.remote(ctx, server, "sudo", "rm", "-f", "--", file)
	return err
}

// Reboot restarts a server. The connection dropping is the expected outcome.
func (l *Lab) Reboot(ctx context.Context, server string) error {
	_, err := l.remote(ctx, server, "sudo", "systemctl", "reboot")
	if errors.Is(err, ErrConnectionLost) {
		return nil
	}
	return err
}

// ListFiles lists every file below the roots on one file system each.
func (l *Lab) ListFiles(ctx context.Context, server string, roots ...string) ([]FileEntry, error) {
	if len(roots) == 0 {
		return nil, errors.New("no roots to list")
	}
	argv := []string{"sudo", "find"}
	for _, r := range roots {
		if r != "/" {
			if err := checkPath(r); err != nil {
				return nil, err
			}
		}
		argv = append(argv, r)
	}
	argv = append(argv, "-xdev", "-printf", `%y %m %s %p\n`)
	out, err := l.remote(ctx, server, argv...)
	if err != nil {
		return nil, err
	}
	var entries []FileEntry
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(line, " ", 4)
		if len(parts) != 4 {
			continue
		}
		size, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unexpected listing line %q", line)
		}
		entries = append(entries, FileEntry{Type: parts[0], Mode: parts[1], Size: size, Path: parts[3]})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

// runOn runs a command on a server or on the deployer host.
func (l *Lab) runOn(ctx context.Context, host string, argv ...string) ([]byte, error) {
	if host == DeployerHost {
		return l.Local.Run(ctx, "", argv)
	}
	return l.remote(ctx, host, argv...)
}

func (l *Lab) resolve(ctx context.Context, host, target string) (v4, v6 []string, err error) {
	out, err := l.runOn(ctx, host, "getent", "ahosts", target)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve %s on %s: %w", target, host, err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || seen[fields[0]] {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		seen[fields[0]] = true
		if ip.To4() != nil {
			v4 = append(v4, ip.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	if len(v4)+len(v6) == 0 {
		return nil, nil, fmt.Errorf("%s does not resolve on %s", target, host)
	}
	return v4, v6, nil
}

const table = "officina_fault"

func elementArgs(op, set string, addrs []string) []string {
	argv := []string{"sudo", "nft", op, "element", "inet", table, set, "{"}
	argv = append(argv, strings.Join(addrs, ", "))
	return append(argv, "}")
}

func (l *Lab) checkHost(host, target string) error {
	if host != DeployerHost {
		if _, err := l.File.Server(host); err != nil {
			return err
		}
	}
	if !hostName.MatchString(target) {
		return fmt.Errorf("refused target %q: not a host name", target)
	}
	return nil
}

// BlockEgress drops outgoing traffic from host to every address of target,
// through a dedicated nftables table that holds only fault rules.
func (l *Lab) BlockEgress(ctx context.Context, host, target string) error {
	if err := l.checkHost(host, target); err != nil {
		return err
	}
	v4, v6, err := l.resolve(ctx, host, target)
	if err != nil {
		return err
	}
	setup := [][]string{
		{"sudo", "nft", "add", "table", "inet", table},
		{"sudo", "nft", "add", "set", "inet", table, "blocked4", "{", "type", "ipv4_addr", ";", "}"},
		{"sudo", "nft", "add", "set", "inet", table, "blocked6", "{", "type", "ipv6_addr", ";", "}"},
		{"sudo", "nft", "add", "chain", "inet", table, "output", "{", "type", "filter", "hook", "output", "priority", "0", ";", "policy", "accept", ";", "}"},
		{"sudo", "nft", "flush", "chain", "inet", table, "output"},
		{"sudo", "nft", "add", "rule", "inet", table, "output", "ip", "daddr", "@blocked4", "drop"},
		{"sudo", "nft", "add", "rule", "inet", table, "output", "ip6", "daddr", "@blocked6", "drop"},
	}
	if len(v4) > 0 {
		setup = append(setup, elementArgs("add", "blocked4", v4))
	}
	if len(v6) > 0 {
		setup = append(setup, elementArgs("add", "blocked6", v6))
	}
	for _, argv := range setup {
		if _, err := l.runOn(ctx, host, argv...); err != nil {
			return fmt.Errorf("block egress to %s on %s: %w", target, host, err)
		}
	}
	l.mu.Lock()
	l.blocked[host+"|"+target] = append(append([]string(nil), v4...), v6...)
	l.mu.Unlock()
	return nil
}

// UnblockEgress removes the addresses that BlockEgress added for target. When
// this driver did not block it, the target is resolved again.
func (l *Lab) UnblockEgress(ctx context.Context, host, target string) error {
	if err := l.checkHost(host, target); err != nil {
		return err
	}
	l.mu.Lock()
	addrs, ok := l.blocked[host+"|"+target]
	l.mu.Unlock()
	var v4, v6 []string
	if ok {
		for _, a := range addrs {
			if net.ParseIP(a).To4() != nil {
				v4 = append(v4, a)
			} else {
				v6 = append(v6, a)
			}
		}
	} else {
		var err error
		if v4, v6, err = l.resolve(ctx, host, target); err != nil {
			return err
		}
	}
	if len(v4) > 0 {
		if _, err := l.runOn(ctx, host, elementArgs("delete", "blocked4", v4)...); err != nil {
			return fmt.Errorf("unblock egress to %s on %s: %w", target, host, err)
		}
	}
	if len(v6) > 0 {
		if _, err := l.runOn(ctx, host, elementArgs("delete", "blocked6", v6)...); err != nil {
			return fmt.Errorf("unblock egress to %s on %s: %w", target, host, err)
		}
	}
	l.mu.Lock()
	delete(l.blocked, host+"|"+target)
	l.mu.Unlock()
	return nil
}

// LocalRunner runs commands on this machine, without a shell.
type LocalRunner struct{}

// Run runs argv locally; host is ignored.
func (LocalRunner) Run(ctx context.Context, _ string, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", argv[0], err)
	}
	return out.Bytes(), nil
}
