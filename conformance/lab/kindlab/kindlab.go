// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package kindlab creates and deletes the test lab on an existing local
// cluster: a kind cluster of one control plane and two workers whose
// settings equal those of stage 1 on servers (no default container network,
// no kube-proxy, no kubeadm CoreDNS, the pod and service ranges, the API
// server's authentication configuration and audit webhook, API server
// probes with a client certificate as on RKE2), with one loop device per
// node for the object store. It is test tooling of the
// conformance runner (lab-runner kind create|unseal-key|delete), never part
// of a lab.
package kindlab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

// Lab cluster settings that equal stage 1 on servers.
const (
	TargetKind       = "kind"
	PodSubnet        = "10.42.0.0/16"
	ServiceSubnet    = "10.43.0.0/16"
	CollectorAddress = "10.43.0.250"
	collectorName    = "audit-collector.officina-audit-collector.svc"
	poolLabel        = "officina-sdv.github.io/pool"
	platformPool     = "platform"
	// NodeImageEntry and BinaryEntry are the lock entries of the kind node
	// image and the kind binary.
	NodeImageEntry = "kind-node"
	BinaryEntry    = "kind"
	// DeviceSize is the size of each sparse file behind a loop device.
	DeviceSize int64 = 40 << 30
	// Paths on the nodes.
	apiServerDir  = "/etc/kubernetes/officina"
	labCAOnNodes  = "/usr/local/share/ca-certificates/officina-lab-ca.crt"
	certsDir      = "/etc/containerd/certs.d"
	officinaDir   = "/var/lib/officina"
	unsealOnNodes = "/var/lib/officina/openbao-unseal"
	// authConfigFile is the API server's authentication configuration.
	authConfigFile = "authentication-config.yaml"
)

// Lab is a kind lab file (lab.example.yaml in this directory).
type Lab struct {
	Name    string   `json:"name"`
	DNSZone string   `json:"dnsZone"`
	Target  string   `json:"target"`
	Config  string   `json:"config"`
	Kind    Settings `json:"kind"`
}

// Settings are the kind cluster's settings.
type Settings struct {
	// Cluster is the kind cluster name; the nodes are <cluster>-control-plane,
	// <cluster>-worker and <cluster>-worker2.
	Cluster string `json:"cluster"`
	// NodeImage is the lock entry kind-node, or its exact reference.
	NodeImage string `json:"nodeImage"`
	// Binary names the lock entry of the kind binary.
	Binary string `json:"binary"`
	// StateDir holds the node directories, the loop device files and the
	// rendered files; delete removes it.
	StateDir string `json:"stateDir"`
	// UnsealKeyDir is mounted on every node at /var/lib/officina/openbao-unseal:
	// the existing-cluster unseal-key directory of the deployer's state
	// volume. Default: <stateDir>/openbao-unseal.
	UnsealKeyDir string `json:"unsealKeyDir,omitempty"`
	// Kubeconfig receives the cluster's administrator kubeconfig (0600).
	Kubeconfig string `json:"kubeconfig"`
	// LabCA is the lab CA certificate, trusted by the nodes.
	LabCA string `json:"labCA"`
	// GitServer is the lab's test-only Git server (lab-runner kind
	// git-server); none when absent.
	GitServer *GitServer `json:"gitServer,omitempty"`
}

// GitServer configures the test-only Git server of a kind lab.
type GitServer struct {
	// Address is the server's fixed address on the kind network; the lab
	// resolver answers git.<zone> with it.
	Address string `json:"address"`
	// CAKey is the lab CA's private key, which signs the server certificate.
	CAKey string `json:"caKey"`
}

// LoadLab reads a kind lab file; a lab file of another target is refused.
func LoadLab(path string) (*Lab, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the lab file is named by the operator
	if err != nil {
		return nil, err
	}
	var l Lab
	if err := yaml.UnmarshalStrict(data, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.Target != TargetKind {
		return nil, fmt.Errorf("%s: target %q: lab-runner kind needs a lab file with target: kind", path, l.Target)
	}
	k := l.Kind
	var missing []string
	for name, v := range map[string]string{"name": l.Name, "dnsZone": l.DNSZone, "kind.cluster": k.Cluster, "kind.nodeImage": k.NodeImage,
		"kind.stateDir": k.StateDir, "kind.kubeconfig": k.Kubeconfig, "kind.labCA": k.LabCA} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%s: required fields missing: %s", path, strings.Join(missing, ", "))
	}
	for name, v := range map[string]string{"kind.stateDir": k.StateDir, "kind.kubeconfig": k.Kubeconfig, "kind.labCA": k.LabCA} {
		if !filepath.IsAbs(v) {
			return nil, fmt.Errorf("%s: %s must be an absolute path", path, name)
		}
	}
	if g := k.GitServer; g != nil {
		if _, err := netip.ParseAddr(g.Address); err != nil {
			return nil, fmt.Errorf("%s: kind.gitServer.address %q is not an IP address", path, g.Address)
		}
		if !filepath.IsAbs(g.CAKey) {
			return nil, fmt.Errorf("%s: kind.gitServer.caKey must be an absolute path", path)
		}
	}
	return &l, nil
}

// Nodes returns the names of the cluster's nodes.
func (l *Lab) Nodes() []string {
	c := l.Kind.Cluster
	return []string{c + "-control-plane", c + "-worker", c + "-worker2"}
}

func (l *Lab) unsealKeyDir() string {
	if l.Kind.UnsealKeyDir != "" {
		return l.Kind.UnsealKeyDir
	}
	return filepath.Join(l.Kind.StateDir, "openbao-unseal")
}

func (l *Lab) path(parts ...string) string {
	return filepath.Join(append([]string{l.Kind.StateDir}, parts...)...)
}

// Runner runs the kind and losetup commands of a lab, and the container
// engine's exec on its control-plane node.
type Runner struct {
	Lab *Lab
	// LockFile is the component lock; RepoRoot holds the stage-1 role files.
	LockFile string
	RepoRoot string
	// Kind and Losetup are the commands; kind and losetup on PATH when empty.
	// Attaching and detaching loop devices needs root on the workstation;
	// listing them does not.
	Kind    string
	Losetup string
	// NewKube reaches the cluster with a kubeconfig.
	NewKube func(kubeconfig string) (kubernetes.Interface, error)
	Stdout  io.Writer
	// DeviceSize is the size of each loop device file; 40 GiB when zero.
	DeviceSize int64
	// Root tells whether the runner may attach and detach loop devices
	// itself; the effective user is root when nil. Without root, create and
	// delete print the losetup commands to run as root and stop.
	Root func() bool
	// Engine is the container engine command of the kind nodes; when empty,
	// KIND_EXPERIMENTAL_PROVIDER, else docker.
	Engine string
	// RestartTimeout bounds the wait for the API server after its restart
	// (3 minutes when zero); Poll is the probe interval (2 s when zero).
	RestartTimeout time.Duration
	Poll           time.Duration
	// Self is the lab-runner binary that the Git server container runs;
	// the running executable when empty.
	Self string
}

// ErrRootNeeded means that loop devices must be attached or detached as
// root first; the commands are printed.
var ErrRootNeeded = errors.New("loop devices need root: run the printed losetup commands as root, then run the command again")

func (r *Runner) root() bool {
	if r.Root != nil {
		return r.Root()
	}
	return os.Geteuid() == 0
}

func (r *Runner) stdout() io.Writer {
	if r.Stdout == nil {
		return io.Discard
	}
	return r.Stdout
}

type lockFile struct {
	Components []struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Version string `json:"version"`
		Source  string `json:"source"`
		Digest  string `json:"digest"`
	} `json:"components"`
}

// NodeImage returns the locked node image by digest; any other image named
// in the lab file is refused.
func (r *Runner) NodeImage() (string, error) {
	data, err := os.ReadFile(r.LockFile)
	if err != nil {
		return "", err
	}
	var l lockFile
	if err := yaml.Unmarshal(data, &l); err != nil {
		return "", fmt.Errorf("%s: %w", r.LockFile, err)
	}
	ref := ""
	for _, c := range l.Components {
		if c.Name == NodeImageEntry && c.Kind == "image" && strings.HasPrefix(c.Digest, "sha256:") {
			ref = c.Source + "@" + c.Digest
		}
	}
	if ref == "" {
		return "", fmt.Errorf("the lock %s has no image entry %s pinned by digest", r.LockFile, NodeImageEntry)
	}
	if img := r.Lab.Kind.NodeImage; img != NodeImageEntry && img != ref {
		return "", fmt.Errorf("node image %q is not the lock entry %s by digest (%s)", img, NodeImageEntry, ref)
	}
	return ref, nil
}

// kindConfig is the kind cluster configuration (kind.x-k8s.io/v1alpha4).
type clusterConfig struct {
	Kind                    string     `json:"kind"`
	APIVersion              string     `json:"apiVersion"`
	Name                    string     `json:"name"`
	Networking              networking `json:"networking"`
	Nodes                   []node     `json:"nodes"`
	ContainerdConfigPatches []string   `json:"containerdConfigPatches"`
}

type networking struct {
	DisableDefaultCNI bool   `json:"disableDefaultCNI"`
	KubeProxyMode     string `json:"kubeProxyMode"`
	PodSubnet         string `json:"podSubnet"`
	ServiceSubnet     string `json:"serviceSubnet"`
}

type node struct {
	Role                 string            `json:"role"`
	Labels               map[string]string `json:"labels"`
	KubeadmConfigPatches []string          `json:"kubeadmConfigPatches,omitempty"`
	ExtraMounts          []mount           `json:"extraMounts"`
}

type mount struct {
	HostPath      string `json:"hostPath"`
	ContainerPath string `json:"containerPath"`
	ReadOnly      bool   `json:"readOnly,omitempty"`
}

// controlPlanePatch makes the control plane a server like the others (no
// taint), skips kubeadm's CoreDNS and kube-proxy (stage 1 installs CoreDNS,
// Cilium replaces kube-proxy), and gives the API server the stage-1
// authentication configuration, audit policy and audit webhook. Its
// skipPhases replaces kind's own list, so it keeps kind's "preflight":
// kubeadm's system verification reads the host kernel configuration, which
// a kind node does not see.
const controlPlanePatch = `kind: InitConfiguration
nodeRegistration:
  taints: []
skipPhases:
  - preflight
  - addon/coredns
  - addon/kube-proxy
---
kind: ClusterConfiguration
apiServer:
  extraArgs:
    authentication-config: ` + apiServerDir + `/authentication-config.yaml
    audit-policy-file: ` + apiServerDir + `/audit-policy.yaml
    audit-webhook-config-file: ` + apiServerDir + `/audit-webhook.kubeconfig
    audit-webhook-mode: batch
    audit-webhook-batch-buffer-size: "20000"
    audit-webhook-batch-max-wait: 30s
    audit-webhook-initial-backoff: 10s
    audit-webhook-truncate-enabled: "true"
  extraVolumes:
    - name: officina
      hostPath: ` + apiServerDir + `
      mountPath: ` + apiServerDir + `
      readOnly: true
      pathType: Directory
    - name: officina-lab-ca
      hostPath: ` + labCAOnNodes + `
      mountPath: ` + labCAOnNodes + `
      readOnly: true
      pathType: File
---
kind: KubeletConfiguration
serverTLSBootstrap: true
`

// containerdPatch makes containerd read the registry host configurations,
// where harbor.<zone> trusts the lab CA.
const containerdPatch = `[plugins."io.containerd.cri.v1.images".registry]
  config_path = "` + certsDir + `"`

// RenderConfig renders the kind configuration of a lab.
func RenderConfig(l *Lab) ([]byte, error) {
	cfg := clusterConfig{
		Kind: "Cluster", APIVersion: "kind.x-k8s.io/v1alpha4", Name: l.Kind.Cluster,
		Networking:              networking{DisableDefaultCNI: true, KubeProxyMode: "none", PodSubnet: PodSubnet, ServiceSubnet: ServiceSubnet},
		ContainerdConfigPatches: []string{containerdPatch},
	}
	harbor := "harbor." + l.DNSZone
	for i, name := range l.Nodes() {
		n := node{Role: "worker", Labels: map[string]string{poolLabel: platformPool}, ExtraMounts: []mount{
			{HostPath: l.path("nodes", name), ContainerPath: officinaDir},
			{HostPath: l.unsealKeyDir(), ContainerPath: unsealOnNodes},
			{HostPath: l.path("apiserver"), ContainerPath: apiServerDir, ReadOnly: true},
			{HostPath: l.Kind.LabCA, ContainerPath: labCAOnNodes, ReadOnly: true},
			{HostPath: l.path("containerd", harbor), ContainerPath: certsDir + "/" + harbor, ReadOnly: true},
		}}
		if i == 0 {
			n.Role = "control-plane"
			n.KubeadmConfigPatches = []string{controlPlanePatch}
		}
		cfg.Nodes = append(cfg.Nodes, n)
	}
	return yaml.Marshal(cfg)
}

// APIServerFiles returns the API server files of the kind cluster: the
// stage-1 role files with the lab values substituted and the RKE2 paths
// replaced by the kind node's.
func APIServerFiles(repoRoot string, l *Lab) (map[string][]byte, error) {
	read := func(rel string) (string, error) {
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel))) //nolint:gosec // a file of the checkout
		return string(data), err
	}
	auth, err := read("bootloader/ansible/roles/apiserver_auth_config/templates/authentication-config.yaml.j2")
	if err != nil {
		return nil, err
	}
	policy, err := read("bootloader/ansible/roles/rke2_server/files/audit-policy.yaml")
	if err != nil {
		return nil, err
	}
	hook, err := read("bootloader/ansible/roles/rke2_server/templates/audit-webhook.kubeconfig.j2")
	if err != nil {
		return nil, err
	}
	hook = strings.NewReplacer(
		"{{ rke2_server_audit_collector_ip }}", CollectorAddress,
		"{{ rke2_server_audit_collector_name }}", collectorName,
		"/etc/rancher/rke2/officina-lab-ca.crt", labCAOnNodes,
		"/var/lib/rancher/rke2/server/tls/client-kube-apiserver.crt", "/etc/kubernetes/pki/apiserver-kubelet-client.crt",
		"/var/lib/rancher/rke2/server/tls/client-kube-apiserver.key", "/etc/kubernetes/pki/apiserver-kubelet-client.key",
	).Replace(hook)
	return map[string][]byte{
		authConfigFile:             []byte(strings.ReplaceAll(auth, "{{ officina_dns_zone }}", l.DNSZone)),
		"audit-policy.yaml":        []byte(policy),
		"audit-webhook.kubeconfig": []byte(hook),
	}, nil
}

func (r *Runner) command(name string) string {
	switch {
	case name == "kind" && r.Kind != "":
		return r.Kind
	case name == "losetup" && r.Losetup != "":
		return r.Losetup
	case name == "engine" && r.Engine != "":
		return r.Engine
	case name == "engine" && os.Getenv("KIND_EXPERIMENTAL_PROVIDER") != "":
		return os.Getenv("KIND_EXPERIMENTAL_PROVIDER")
	case name == "engine":
		return "docker"
	}
	return name
}

func (r *Runner) run(ctx context.Context, name string, args ...string) (string, error) {
	return r.runInput(ctx, nil, name, args...)
}

// runInput runs a command with stdin; no stdin when input is nil.
func (r *Runner) runInput(ctx context.Context, input []byte, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.command(name), args...) //nolint:gosec // the lab's kind and losetup commands
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func (r *Runner) clusterExists(ctx context.Context) (bool, error) {
	out, err := r.run(ctx, "kind", "get", "clusters")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == r.Lab.Kind.Cluster {
			return true, nil
		}
	}
	return false, nil
}

// attached returns the loop devices a file is attached to.
func (r *Runner) attached(ctx context.Context, file string) ([]string, error) {
	out, err := r.run(ctx, "losetup", "-j", file)
	if err != nil {
		return nil, err
	}
	var devs []string
	for _, line := range strings.Split(out, "\n") {
		if dev, _, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && strings.HasPrefix(dev, "/dev/loop") {
			devs = append(devs, dev)
		}
	}
	return devs, nil
}

func (r *Runner) deviceFile(node string) string { return r.Lab.path("ceph", node+".img") }

// Create creates the cluster, its loop devices and its files; it is
// idempotent. It prints the existingCluster.cephDevices entries of the lab
// configuration.
func (r *Runner) Create(ctx context.Context) error {
	image, err := r.NodeImage()
	if err != nil {
		return err
	}
	l := r.Lab
	files, err := APIServerFiles(r.RepoRoot, l)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(l.Kind.LabCA)
	if err != nil {
		return fmt.Errorf("lab CA: %w", err)
	}
	harbor := "harbor." + l.DNSZone
	dirs := []string{l.path("apiserver"), l.path("ceph"), l.path("containerd", harbor), l.unsealKeyDir(), filepath.Dir(l.Kind.Kubeconfig)}
	for _, n := range l.Nodes() {
		dirs = append(dirs, l.path("nodes", n))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // mounted into the node containers
			return err
		}
	}
	for name, data := range files {
		if err := os.WriteFile(l.path("apiserver", name), data, 0o644); err != nil { //nolint:gosec // read by the API server
			return err
		}
	}
	hosts := fmt.Sprintf("server = \"https://%s\"\n\n[host.\"https://%s\"]\n  ca = \"%s/%s/ca.crt\"\n", harbor, harbor, certsDir, harbor)
	if err := os.WriteFile(l.path("containerd", harbor, "hosts.toml"), []byte(hosts), 0o644); err != nil { //nolint:gosec // read by containerd
		return err
	}
	if err := os.WriteFile(l.path("containerd", harbor, "ca.crt"), ca, 0o644); err != nil { //nolint:gosec // a public certificate
		return err
	}
	cfg, err := RenderConfig(l)
	if err != nil {
		return err
	}
	cfgFile := l.path("kind-config.yaml")
	if err := os.WriteFile(cfgFile, cfg, 0o600); err != nil {
		return err
	}

	// The loop devices exist before the cluster: a node container sees the
	// host's devices as they are when it starts.
	devices, err := r.loopDevices(ctx)
	if err != nil {
		return err
	}

	exists, err := r.clusterExists(ctx)
	if err != nil {
		return err
	}
	authFile := l.path("apiserver", authConfigFile)
	if !exists {
		joining, err := withClusterInfo(files[authConfigFile])
		if err != nil {
			return err
		}
		if err := os.WriteFile(authFile, joining, 0o644); err != nil { //nolint:gosec // read by the API server
			return err
		}
		if _, err := r.run(ctx, "kind", "create", "cluster", "--name", l.Kind.Cluster, "--image", image,
			"--config", cfgFile, "--kubeconfig", l.Kind.Kubeconfig); err != nil {
			return err
		}
		if err := os.WriteFile(authFile, files[authConfigFile], 0o644); err != nil { //nolint:gosec // read by the API server
			return err
		}
	}
	// The new manifest restarts the API server, which then reads the stage-1
	// authentication configuration; it works whether or not the API server
	// is up, so it comes before the anonymous check.
	if err := r.apiServerProbes(ctx); err != nil {
		return err
	}
	if err := r.restoreAnonymous(ctx); err != nil {
		return err
	}
	if err := r.clusterRoles(ctx); err != nil {
		return err
	}
	if err := os.Chmod(l.Kind.Kubeconfig, 0o600); err != nil {
		return fmt.Errorf("kubeconfig: %w", err)
	}
	if err := r.removeKindStorage(ctx); err != nil {
		return err
	}
	lines := make([]string, 0, len(devices))
	for i, n := range l.Nodes() {
		lines = append(lines, fmt.Sprintf("    - {node: %s, device: %s}", n, devices[i]))
	}
	_, err = fmt.Fprintf(r.stdout(), "existingCluster:\n  kubeconfig: {path: /run/secrets/officina/kubeconfig}\n  cephDevices:\n%s\n", strings.Join(lines, "\n"))
	return err
}

// clusterInfoPath is the anonymous request of kubeadm join's discovery.
const clusterInfoPath = "/api/v1/namespaces/kube-public/configmaps/cluster-info"

// withClusterInfo returns the stage-1 authentication configuration with the
// anonymous cluster-info request added, which kubeadm join needs to find
// the control plane while the worker nodes join.
func withClusterInfo(stage1 []byte) ([]byte, error) {
	const conditions = "\n  conditions:\n"
	s := string(stage1)
	if strings.Count(s, conditions) != 1 {
		return nil, fmt.Errorf("%s: no single list of anonymous conditions", authConfigFile)
	}
	return []byte(strings.Replace(s, conditions, conditions+"    - path: "+clusterInfoPath+"\n", 1)), nil
}

// restoreAnonymous makes the API server refuse the anonymous cluster-info
// request again, as on servers, once the stage-1 authentication
// configuration is back: the API server reads its anonymous settings only at
// start, so it is restarted when it still lets the request through.
func (r *Runner) restoreAnonymous(ctx context.Context) error {
	cp := r.Lab.Nodes()[0]
	probe := func() string {
		out, err := r.run(ctx, "engine", "exec", cp, "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
			"https://127.0.0.1:6443"+clusterInfoPath)
		if err != nil {
			return "" // the API server is restarting
		}
		return strings.TrimSpace(out)
	}
	if probe() == "401" {
		return nil
	}
	out, err := r.run(ctx, "engine", "exec", cp, "crictl", "ps", "--name", "kube-apiserver", "-q")
	if err != nil {
		return err
	}
	ids := strings.Fields(out)
	if len(ids) == 0 {
		return fmt.Errorf("%s: no kube-apiserver container to restart", cp)
	}
	if _, err := r.run(ctx, "engine", append([]string{"exec", cp, "crictl", "stop"}, ids...)...); err != nil {
		return err
	}
	timeout, poll := r.waits()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		if last = probe(); last == "401" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the API server still answers the anonymous cluster-info request with %q after its restart, want 401", last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// clusterRoleFiles are the stage-1 manifests that the first server applies
// on servers: the cluster roles and bindings of the deployer and of the
// conformance runner with the officina-system namespace, and the
// service-account issuer discovery binding.
var clusterRoleFiles = []string{
	"bootloader/ansible/roles/csr_signer/files/deployer-rbac.yaml",
	"bootloader/ansible/roles/csr_signer/files/issuer-discovery.yaml",
}

// clusterRoles applies the stage-1 cluster roles on the control-plane node
// with its administrator kubeconfig, as stage 1 does on the first server.
// The API server may still be starting, so it retries until the restart
// timeout.
func (r *Runner) clusterRoles(ctx context.Context) error {
	var manifests []byte
	for _, f := range clusterRoleFiles {
		data, err := os.ReadFile(filepath.Join(r.RepoRoot, filepath.FromSlash(f))) //nolint:gosec // a file of the checkout
		if err != nil {
			return err
		}
		manifests = append(append(manifests, "---\n"...), data...)
	}
	timeout, poll := r.waits()
	deadline := time.Now().Add(timeout)
	for {
		_, err := r.runInput(ctx, manifests, "engine", "exec", "-i", r.Lab.Nodes()[0], "kubectl", "--kubeconfig", "/etc/kubernetes/admin.conf",
			"apply", "--server-side", "--field-manager=officina-bootloader", "-f", "-")
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("stage-1 cluster roles: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// loopDevices creates each node's loop device file and returns the loop
// device it is attached to, in node order. As root it attaches a file that
// is not attached yet; otherwise it prints the losetup commands that attach
// them and returns ErrRootNeeded.
func (r *Runner) loopDevices(ctx context.Context) ([]string, error) {
	size := r.DeviceSize
	if size == 0 {
		size = DeviceSize
	}
	var devices, missing []string
	for _, n := range r.Lab.Nodes() {
		f := r.deviceFile(n)
		if _, err := os.Stat(f); errors.Is(err, os.ErrNotExist) {
			if err := sparseFile(f, size); err != nil {
				return nil, err
			}
		}
		devs, err := r.attached(ctx, f)
		if err != nil {
			return nil, err
		}
		switch {
		case len(devs) > 0:
			devices = append(devices, devs[0])
		case r.root():
			out, err := r.run(ctx, "losetup", "--find", "--show", f)
			if err != nil {
				return nil, err
			}
			devices = append(devices, strings.TrimSpace(out))
		default:
			missing = append(missing, "sudo losetup --find --show "+f)
		}
	}
	if len(missing) > 0 {
		_, _ = fmt.Fprintf(r.stdout(), "The loop devices of the object store are not attached. Run as root, then run lab-runner kind create again:\n\n%s\n",
			strings.Join(missing, "\n"))
		return nil, ErrRootNeeded
	}
	return devices, nil
}

func sparseFile(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // the lab's state directory
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// removeKindStorage deletes kind's default StorageClass, its namespace and
// its cluster role and binding, so that stage 2 installs the locked
// local-path-provisioner.
func (r *Runner) removeKindStorage(ctx context.Context) error {
	if r.NewKube == nil {
		return errors.New("no Kubernetes client for the kind cluster")
	}
	kube, err := r.NewKube(r.Lab.Kind.Kubeconfig)
	if err != nil {
		return err
	}
	if err := kube.StorageV1().StorageClasses().Delete(ctx, "standard", metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete StorageClass standard: %w", err)
	}
	if err := kube.CoreV1().Namespaces().Delete(ctx, "local-path-storage", metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete namespace local-path-storage: %w", err)
	}
	// kind's cluster role and binding have the names of the locked ones.
	if err := kube.RbacV1().ClusterRoleBindings().Delete(ctx, "local-path-provisioner-bind", metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete ClusterRoleBinding local-path-provisioner-bind: %w", err)
	}
	if err := kube.RbacV1().ClusterRoles().Delete(ctx, "local-path-provisioner-role", metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete ClusterRole local-path-provisioner-role: %w", err)
	}
	return nil
}

// Delete deletes the cluster, detaches the loop devices and removes their
// files and the node directories; it is idempotent. Without root it prints
// the losetup commands that detach the loop devices still attached, keeps
// their files and returns ErrRootNeeded.
func (r *Runner) Delete(ctx context.Context) error {
	// The test-only Git server goes with the lab.
	if _, err := r.run(ctx, "engine", "rm", "-f", r.gitServerName()); err != nil && !strings.Contains(err.Error(), "No such container") {
		return err
	}
	exists, err := r.clusterExists(ctx)
	if err != nil {
		return err
	}
	if exists {
		if _, err := r.run(ctx, "kind", "delete", "cluster", "--name", r.Lab.Kind.Cluster); err != nil {
			return err
		}
	}
	var missing []string
	for _, n := range r.Lab.Nodes() {
		f := r.deviceFile(n)
		if _, err := os.Stat(f); errors.Is(err, os.ErrNotExist) {
			continue
		}
		devs, err := r.attached(ctx, f)
		if err != nil {
			return err
		}
		for _, d := range devs {
			if !r.root() {
				missing = append(missing, "sudo losetup -d "+d)
				continue
			}
			if _, err := r.run(ctx, "losetup", "-d", d); err != nil {
				return err
			}
		}
	}
	if len(missing) > 0 {
		_, _ = fmt.Fprintf(r.stdout(), "The cluster is deleted; its loop devices are still attached. Run as root, then run lab-runner kind delete again:\n\n%s\n",
			strings.Join(missing, "\n"))
		return ErrRootNeeded
	}
	return os.RemoveAll(r.Lab.Kind.StateDir)
}
