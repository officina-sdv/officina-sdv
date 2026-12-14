// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"
)

const (
	repoRoot  = "../../.."
	nodeImage = "docker.io/kindest/node@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	lockYAML  = `apiVersion: bootloader.officina-sdv.github.io/v1alpha1
kind: ComponentLock
components:
  - name: kind
    kind: binary
    version: v0.31.0
    source: https://github.com/kubernetes-sigs/kind/releases/download/v0.31.0/kind-linux-amd64
    digest: sha256:2222222222222222222222222222222222222222222222222222222222222222
    licence: Apache-2.0
    stage: deployer
  - name: kind-node
    kind: image
    version: v1.36.1
    source: docker.io/kindest/node
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
    licence: Apache-2.0
    stage: deployer
`
)

// fakeKind is a kind command that keeps its clusters in a state file and
// writes the kubeconfig it is asked for.
const fakeKind = `#!/bin/sh
printf '%s\n' "$*" >> "$LOG"
cmd="$1 $2"; shift 2
name=""; kc=""
while [ $# -gt 0 ]; do
  case "$1" in
    --name) name="$2"; shift ;;
    --kubeconfig) kc="$2"; shift ;;
  esac
  shift
done
case "$cmd" in
  "get clusters") cat "$STATE" 2>/dev/null || true ;;
  "create cluster") echo "$name" >> "$STATE"; printf 'apiVersion: v1\nkind: Config\n' > "$kc" ;;
  "delete cluster") grep -vx "$name" "$STATE" > "$STATE.tmp"; mv "$STATE.tmp" "$STATE" ;;
  "get kubeconfig") printf 'apiVersion: v1\nkind: Config\n' ;;
esac
`

// fakeLosetup attaches files to numbered loop devices in a state file, in
// the output format of losetup.
const fakeLosetup = `#!/bin/sh
printf '%s\n' "$*" >> "$LOG"
touch "$STATE"
case "$1" in
  --find)
    f="$3"; n=$(( $(cat "$STATE.count" 2>/dev/null || echo 20) ))
    echo $((n + 1)) > "$STATE.count"
    echo "/dev/loop$n: [2049]:12 ($f)" >> "$STATE"
    echo "/dev/loop$n" ;;
  -j) grep -F "($2)" "$STATE" || true ;;
  -d) grep -v "^$2:" "$STATE" > "$STATE.tmp"; mv "$STATE.tmp" "$STATE" ;;
esac
`

type env struct {
	t                    *testing.T
	dir                  string
	kindLog, losetupLog  string
	kindState, loopState string
	lab                  *Lab
	runner               *Runner
	kube                 *fake.Clientset
	out                  bytes.Buffer
}

func tool(t *testing.T, dir, name, body, log, state string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	script := "#!/bin/sh\nLOG='" + log + "'\nSTATE='" + state + "'\n" + strings.TrimPrefix(body, "#!/bin/sh\n")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeLab(t *testing.T, dir, target, image string) string {
	t.Helper()
	p := filepath.Join(dir, "lab.yaml")
	content := "name: lab0\ndnsZone: lab0.example.org\ntarget: " + target + "\nconfig: " + filepath.Join(dir, "config.yaml") + "\n" +
		"kind:\n  cluster: officina-lab0\n  nodeImage: " + image + "\n  binary: kind\n" +
		"  stateDir: " + filepath.Join(dir, "state") + "\n  kubeconfig: " + filepath.Join(dir, "secrets", "kubeconfig") + "\n" +
		"  labCA: " + filepath.Join(dir, "ca.crt") + "\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newEnv(t *testing.T, image string) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir()}
	bin := t.TempDir()
	e.kindLog, e.kindState = filepath.Join(bin, "kind.log"), filepath.Join(bin, "kind.state")
	e.losetupLog, e.loopState = filepath.Join(bin, "losetup.log"), filepath.Join(bin, "losetup.state")
	lock := filepath.Join(e.dir, "components.lock.yaml")
	if err := os.WriteFile(lock, []byte(lockYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "ca.crt"), []byte("-----BEGIN CERTIFICATE-----\nlab CA\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lab, err := LoadLab(writeLab(t, e.dir, "kind", image))
	if err != nil {
		t.Fatal(err)
	}
	e.lab = lab
	e.kube = fake.NewClientset(
		&storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "standard"}, Provisioner: "rancher.io/local-path"},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "local-path-storage"}},
	)
	manifest, err := filepath.Abs(filepath.Join("testdata", "kube-apiserver.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	e.runner = &Runner{
		Lab: lab, LockFile: lock, RepoRoot: repoRoot,
		Kind:    tool(t, bin, "kind", fakeKind, e.kindLog, e.kindState),
		Losetup: tool(t, bin, "losetup", fakeLosetup, e.losetupLog, e.loopState),
		NewKube: func(string) (kubernetes.Interface, error) { return e.kube, nil },
		Stdout:  &e.out,
		// The runner attaches and detaches loop devices itself only as
		// root; the tests without root say so.
		Root: func() bool { return true },
		// The container engine of the nodes (clusterinfo_test.go).
		Engine: tool(t, bin, "engine", strings.Replace(fakeEngine, "#!/bin/sh\n",
			"#!/bin/sh\nAUTH='"+filepath.Join(e.dir, "state", "apiserver", "authentication-config.yaml")+"'\nMANIFEST='"+manifest+"'\n", 1),
			filepath.Join(bin, "engine.log"), filepath.Join(bin, "engine.state")),
		Poll:           time.Millisecond,
		RestartTimeout: time.Second,
	}
	return e
}

// attach and detach are the maintainer's root commands, run with the fake
// losetup.
func (e *env) losetup(args ...string) string {
	e.t.Helper()
	out, err := exec.Command(e.runner.Losetup, args...).Output() //nolint:gosec // the test's fake losetup
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func count(lines []string, prefix string) int {
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

// Without root, create attaches nothing: it creates the loop device files,
// prints the losetup commands to run as root and stops before the cluster
// exists. Once the maintainer has attached them, create finds them through
// losetup -j and goes on.
func TestCreateWithoutRootUsesAttachedLoopDevices(t *testing.T) {
	e := newEnv(t, "kind-node")
	e.runner.Root = func() bool { return false }
	err := e.runner.Create(context.Background())
	if !errors.Is(err, ErrRootNeeded) {
		t.Fatalf("create: %v, want ErrRootNeeded", err)
	}
	var files []string
	for _, node := range e.lab.Nodes() {
		f := filepath.Join(e.dir, "state", "ceph", node+".img")
		if st, err := os.Stat(f); err != nil || st.Size() != 40<<30 {
			t.Fatalf("%s: %v %v, want a 40 GiB file", f, st, err)
		}
		files = append(files, f)
		if want := "sudo losetup --find --show " + f; !strings.Contains(e.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, e.out.String())
		}
	}
	if n := count(readLines(t, e.kindLog), "create cluster"); n != 0 {
		t.Errorf("%d clusters created before the loop devices exist", n)
	}
	if n := count(readLines(t, e.losetupLog), "--find"); n != 0 {
		t.Errorf("the runner attached %d loop devices without root", n)
	}

	var devices []string
	for _, f := range files {
		devices = append(devices, e.losetup("--find", "--show", f))
	}
	e.out.Reset()
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := count(readLines(t, e.kindLog), "create cluster"); n != 1 {
		t.Errorf("%d clusters created, want 1", n)
	}
	if n := count(readLines(t, e.losetupLog), "--find"); n != 3 {
		t.Errorf("%d loop attachments, want the maintainer's 3 only", n)
	}
	for i, node := range e.lab.Nodes() {
		if want := "{node: " + node + ", device: " + devices[i] + "}"; !strings.Contains(e.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, e.out.String())
		}
	}
}

// Without root, delete deletes the cluster, prints the losetup commands that
// detach the loop devices and keeps their files; once they are detached, a
// second delete removes the files and the node directories.
func TestDeleteWithoutRootLeavesTheDetachToRoot(t *testing.T) {
	e := newEnv(t, "kind-node")
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.runner.Root = func() bool { return false }
	e.out.Reset()
	err := e.runner.Delete(context.Background())
	if !errors.Is(err, ErrRootNeeded) {
		t.Fatalf("delete: %v, want ErrRootNeeded", err)
	}
	if n := count(readLines(t, e.kindLog), "delete cluster"); n != 1 {
		t.Errorf("%d cluster deletions, want 1", n)
	}
	if n := count(readLines(t, e.losetupLog), "-d "); n != 0 {
		t.Errorf("the runner detached %d loop devices without root", n)
	}
	var devices []string
	for i := range e.lab.Nodes() {
		dev := "/dev/loop" + string(rune('0'+2)) + string(rune('0'+i))
		devices = append(devices, dev)
		if want := "sudo losetup -d " + dev; !strings.Contains(e.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, e.out.String())
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, "state", "ceph")); err != nil {
		t.Errorf("loop device files removed while attached: %v", err)
	}
	for _, d := range devices {
		e.losetup("-d", d)
	}
	if err := e.runner.Delete(context.Background()); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state directory kept: %v", err)
	}
}

// The loop devices exist before the cluster: a node container sees the
// host's devices as they are when it starts.
func TestLoopDevicesBeforeTheCluster(t *testing.T) {
	e := newEnv(t, "kind-node")
	order := filepath.Join(e.dir, "order.log")
	body := strings.Replace(fakeKind, `case "$cmd" in`,
		`[ "$cmd" = "create cluster" ] && grep -c loop '`+e.loopState+`' >> '`+order+`'`+"\ncase \"$cmd\" in", 1)
	e.runner.Kind = tool(t, filepath.Dir(e.kindLog), "kind-ordered", body, e.kindLog, e.kindState)
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := readLines(t, order); len(got) != 1 || got[0] != "3" {
		t.Errorf("loop devices attached when the cluster was created: %v, want 3", got)
	}
}

func readLines(t *testing.T, p string) []string {
	t.Helper()
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestLabFileMustBeAKindLab(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadLab(writeLab(t, dir, "servers", "kind-node")); err == nil || !strings.Contains(err.Error(), "target") {
		t.Errorf("a lab file of target servers: %v", err)
	}
}

func TestOnlyTheLockedNodeImage(t *testing.T) {
	for _, image := range []string{
		"docker.io/kindest/node:v1.36.1",
		"docker.io/kindest/node@sha256:" + strings.Repeat("3", 64),
		"kindest/node",
	} {
		e := newEnv(t, image)
		err := e.runner.Create(context.Background())
		if err == nil || !strings.Contains(err.Error(), "kind-node") {
			t.Errorf("%s: %v, want a refusal naming the lock entry kind-node", image, err)
		}
		if lines := readLines(t, e.kindLog); len(lines) != 0 {
			t.Errorf("%s: kind called: %v", image, lines)
		}
	}
	// The lock entry by name or its exact reference are accepted.
	for _, image := range []string{"kind-node", nodeImage} {
		if got, err := newEnv(t, image).runner.NodeImage(); err != nil || got != nodeImage {
			t.Errorf("%s: %q %v", image, got, err)
		}
	}
}

type kindConfig struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion"`
	Name       string `json:"name"`
	Networking struct {
		DisableDefaultCNI bool   `json:"disableDefaultCNI"`
		KubeProxyMode     string `json:"kubeProxyMode"`
		PodSubnet         string `json:"podSubnet"`
		ServiceSubnet     string `json:"serviceSubnet"`
	} `json:"networking"`
	Nodes []struct {
		Role                 string            `json:"role"`
		Labels               map[string]string `json:"labels"`
		KubeadmConfigPatches []string          `json:"kubeadmConfigPatches"`
		ExtraMounts          []struct {
			HostPath      string `json:"hostPath"`
			ContainerPath string `json:"containerPath"`
			ReadOnly      bool   `json:"readOnly"`
		} `json:"extraMounts"`
	} `json:"nodes"`
	ContainerdConfigPatches []string `json:"containerdConfigPatches"`
}

func TestRenderedKindConfiguration(t *testing.T) {
	e := newEnv(t, "kind-node")
	data, err := RenderConfig(e.lab)
	if err != nil {
		t.Fatal(err)
	}
	var c kindConfig
	if err := yaml.UnmarshalStrict(data, &c); err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if c.Kind != "Cluster" || c.APIVersion != "kind.x-k8s.io/v1alpha4" || c.Name != "officina-lab0" {
		t.Errorf("header %q %q %q", c.Kind, c.APIVersion, c.Name)
	}
	n := c.Networking
	if !n.DisableDefaultCNI || n.KubeProxyMode != "none" || n.PodSubnet != "10.42.0.0/16" || n.ServiceSubnet != "10.43.0.0/16" {
		t.Errorf("networking %+v, want the RKE2 settings of stage 1", n)
	}
	var roles []string
	nodeDirs := map[string]bool{}
	for i, node := range c.Nodes {
		roles = append(roles, node.Role)
		if node.Labels["officina-sdv.github.io/pool"] != "platform" {
			t.Errorf("node %d labels %v, want the platform pool", i, node.Labels)
		}
		mounts := map[string]string{}
		for _, m := range node.ExtraMounts {
			mounts[m.ContainerPath] = m.HostPath
		}
		if mounts["/var/lib/officina"] == "" || !strings.HasPrefix(mounts["/var/lib/officina"], filepath.Join(e.dir, "state")) {
			t.Errorf("node %d: /var/lib/officina from %q, want a directory of the runner's state", i, mounts["/var/lib/officina"])
		}
		nodeDirs[mounts["/var/lib/officina"]] = true
		if want := filepath.Join(e.dir, "state", "openbao-unseal"); mounts["/var/lib/officina/openbao-unseal"] != want {
			t.Errorf("node %d: unseal key directory from %q, want the shared %q", i, mounts["/var/lib/officina/openbao-unseal"], want)
		}
		if mounts["/etc/kubernetes/officina"] == "" {
			t.Errorf("node %d: the API server files are not mounted", i)
		}
		if mounts["/usr/local/share/ca-certificates/officina-lab-ca.crt"] != filepath.Join(e.dir, "ca.crt") {
			t.Errorf("node %d: the lab CA is not in the trust store: %v", i, mounts)
		}
		if mounts["/etc/containerd/certs.d/harbor.lab0.example.org"] == "" {
			t.Errorf("node %d: no containerd host configuration for harbor.lab0.example.org: %v", i, mounts)
		}
	}
	if !slices.Equal(roles, []string{"control-plane", "worker", "worker"}) {
		t.Errorf("roles %v, want one control plane and two workers", roles)
	}
	if len(nodeDirs) != 3 {
		t.Errorf("node directories %v, want one per node", nodeDirs)
	}
	patches := strings.Join(c.Nodes[0].KubeadmConfigPatches, "\n---\n")
	for _, want := range []string{
		"taints: []",                        // the control plane runs workloads
		"addon/coredns", "addon/kube-proxy", // no kubeadm CoreDNS and no kube-proxy
		"authentication-config: /etc/kubernetes/officina/authentication-config.yaml",
		"audit-policy-file: /etc/kubernetes/officina/audit-policy.yaml",
		"audit-webhook-config-file: /etc/kubernetes/officina/audit-webhook.kubeconfig",
		"audit-webhook-mode: batch",
	} {
		if !strings.Contains(patches, want) {
			t.Errorf("control-plane patches lack %q:\n%s", want, patches)
		}
	}
	if !strings.Contains(strings.Join(c.ContainerdConfigPatches, "\n"), "/etc/containerd/certs.d") {
		t.Errorf("containerd patches %v do not read the host configurations", c.ContainerdConfigPatches)
	}
}

// The API server files of the kind cluster are the stage-1 role files with
// the lab values substituted.
func TestAPIServerFilesAreTheStage1Files(t *testing.T) {
	e := newEnv(t, "kind-node")
	files, err := APIServerFiles(repoRoot, e.lab)
	if err != nil {
		t.Fatal(err)
	}
	read := func(rel string) string {
		data, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	auth := strings.ReplaceAll(read("bootloader/ansible/roles/apiserver_auth_config/templates/authentication-config.yaml.j2"),
		"{{ officina_dns_zone }}", "lab0.example.org")
	if string(files["authentication-config.yaml"]) != auth {
		t.Errorf("authentication-config.yaml differs from the stage-1 file:\n%s", files["authentication-config.yaml"])
	}
	if string(files["audit-policy.yaml"]) != read("bootloader/ansible/roles/rke2_server/files/audit-policy.yaml") {
		t.Error("audit-policy.yaml differs from the stage-1 file")
	}
	hook := string(files["audit-webhook.kubeconfig"])
	for _, want := range []string{"server: https://10.43.0.250:8443", "tls-server-name: audit-collector.officina-audit-collector.svc",
		"certificate-authority: /usr/local/share/ca-certificates/officina-lab-ca.crt"} {
		if !strings.Contains(hook, want) {
			t.Errorf("audit-webhook.kubeconfig lacks %q:\n%s", want, hook)
		}
	}
	if strings.Contains(hook, "{{") || strings.Contains(hook, "/etc/rancher/rke2") {
		t.Errorf("audit-webhook.kubeconfig keeps a template or an RKE2 path:\n%s", hook)
	}
}

func TestCreate(t *testing.T) {
	e := newEnv(t, "kind-node")
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	creates := 0
	for _, l := range readLines(t, e.kindLog) {
		if strings.HasPrefix(l, "create cluster") {
			creates++
			for _, want := range []string{"--name officina-lab0", "--image " + nodeImage, "--config ", "--kubeconfig " + e.lab.Kind.Kubeconfig} {
				if !strings.Contains(l, want) {
					t.Errorf("kind %q lacks %q", l, want)
				}
			}
		}
	}
	if creates != 1 {
		t.Fatalf("kind created %d clusters: %v", creates, readLines(t, e.kindLog))
	}
	// Three sparse files of 40 GiB, each on a loop device, printed as the
	// configuration's cephDevices.
	var devices []string
	for i, node := range []string{"officina-lab0-control-plane", "officina-lab0-worker", "officina-lab0-worker2"} {
		f := filepath.Join(e.dir, "state", "ceph", node+".img")
		st, err := os.Stat(f)
		if err != nil || st.Size() != 40<<30 {
			t.Fatalf("%s: %v %v, want a 40 GiB file", f, st, err)
		}
		dev := "/dev/loop" + string(rune('0'+2)) + string(rune('0'+i))
		devices = append(devices, dev)
		if !strings.Contains(e.out.String(), "{node: "+node+", device: "+dev+"}") {
			t.Errorf("output does not print %s on %s:\n%s", dev, node, e.out.String())
		}
	}
	if !strings.Contains(e.out.String(), "existingCluster:") || !strings.Contains(e.out.String(), "cephDevices:") {
		t.Errorf("output:\n%s", e.out.String())
	}
	// kind's default storage is deleted, so stage 2 installs the locked one.
	ctx := context.Background()
	if _, err := e.kube.StorageV1().StorageClasses().Get(ctx, "standard", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("StorageClass standard kept: %v", err)
	}
	if _, err := e.kube.CoreV1().Namespaces().Get(ctx, "local-path-storage", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("namespace local-path-storage kept: %v", err)
	}
	st, err := os.Stat(e.lab.Kind.Kubeconfig)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("kubeconfig %v %v, want mode 0600", st, err)
	}
	for _, d := range []string{"openbao-unseal", "apiserver"} {
		if _, err := os.Stat(filepath.Join(e.dir, "state", d)); err != nil {
			t.Errorf("state directory %s: %v", d, err)
		}
	}

	// A second create changes nothing and prints the same devices.
	e.out.Reset()
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	creates = 0
	for _, l := range readLines(t, e.kindLog) {
		if strings.HasPrefix(l, "create cluster") {
			creates++
		}
	}
	finds := 0
	for _, l := range readLines(t, e.losetupLog) {
		if strings.HasPrefix(l, "--find") {
			finds++
		}
	}
	if creates != 1 || finds != 3 {
		t.Errorf("second create: %d cluster creations, %d loop attachments, want 1 and 3", creates, finds)
	}
	for _, dev := range devices {
		if !strings.Contains(e.out.String(), dev) {
			t.Errorf("second create does not print %s:\n%s", dev, e.out.String())
		}
	}
}

func TestDelete(t *testing.T) {
	e := newEnv(t, "kind-node")
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.runner.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(readLines(t, e.kindLog), func(l string) bool { return strings.HasPrefix(l, "delete cluster --name officina-lab0") }) {
		t.Errorf("cluster not deleted: %v", readLines(t, e.kindLog))
	}
	detached := 0
	for _, l := range readLines(t, e.losetupLog) {
		if strings.HasPrefix(l, "-d /dev/loop") {
			detached++
		}
	}
	if detached != 3 {
		t.Errorf("%d loop devices detached, want 3", detached)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state directory kept: %v", err)
	}
	// Idempotent: a second delete finds nothing and succeeds.
	if err := e.runner.Delete(context.Background()); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	deletes := 0
	for _, l := range readLines(t, e.kindLog) {
		if strings.HasPrefix(l, "delete cluster") {
			deletes++
		}
	}
	if deletes != 1 {
		t.Errorf("%d cluster deletions, want 1", deletes)
	}
}
