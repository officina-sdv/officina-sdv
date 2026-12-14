// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader"
	"helm.sh/helm/v4/pkg/engine"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// FieldManager is the server-side apply field manager of the deployer.
const FieldManager = "officina-bootloader"

// LocalPathHelperVariable is the stage-2 OpenTofu variable that sets the
// image of the local-path provisioner's helper pods.
const LocalPathHelperVariable = "local_path_helper_image"

// Placeholders in add-on values, replaced from the lock before rendering.
const (
	placeholderImage      = "lock-image:"
	placeholderRepository = "lock-repository:"
	placeholderDigest     = "lock-digest:"
	// placeholderTagDigest is "<version>@<digest>", for charts that build
	// the image as <repository>:<tag>.
	placeholderTagDigest = "lock-tag-digest:"
)

// crictlPull pre-pulls an image on a node through RKE2's container runtime.
const crictlPull = "sudo -n env CONTAINER_RUNTIME_ENDPOINT=unix:///run/k3s/containerd/containerd.sock /var/lib/rancher/rke2/bin/crictl pull "

// addon is one stage-1 add-on, in apply order.
type addon struct {
	name string
	// manifest is set for an add-on applied as a plain manifest; otherwise
	// the add-on is a Helm chart.
	manifest string
}

// Addons are the stage-1 add-ons in the order they are applied: the Gateway
// API CRDs, then Cilium as soon as the first API server is up, then CoreDNS
// and metrics-server.
var addons = []addon{
	{name: "gateway-api-crds", manifest: "standard-install.yaml"},
	{name: "cilium"},
	{name: "coredns"},
	{name: "metrics-server"},
}

// AddonOptions configure rendering.
type AddonOptions struct {
	// AddonsDir holds one directory per add-on (bootloader/addons/).
	AddonsDir string
	Lock      *lock.Lock
	// LabValues are merged over each add-on's values.
	LabValues map[string]any
	// MirrorHost, when set, re-points every image to
	// <MirrorHost>/officina-mirror/<path>@<digest>.
	MirrorHost string
	// MirroredImages, when not nil, limits the re-point to the images whose
	// mirror reference (<repository>@<digest>, without tag) is in it: the
	// ones the cluster already runs from the lab mirror. Any other image,
	// such as one whose locked digest changed and which the mirror receives
	// only in stage 3, keeps its upstream reference.
	MirroredImages map[string]bool
	// Zone is the lab's DNS zone, which add-on values name as
	// {lab.dnsZone} (the cluster resolver's in-cluster names).
	Zone string
}

// placeholderZone in an add-on value is replaced by the lab's DNS zone.
const placeholderZone = "{lab.dnsZone}"

// RenderedAddon is the manifest of one add-on.
type RenderedAddon struct {
	Name     string
	Manifest []byte
	// Images are the image references of the manifest, sorted.
	Images []string
}

// addonRef is the optional reference file of an add-on directory, naming
// its lock entry (chart.yaml for a chart, crds.yaml for a manifest).
type addonRef struct {
	Component string `json:"component"`
	File      string `json:"file,omitempty"`
}

func readRef(dir, file, def string) (addonRef, error) {
	ref := addonRef{Component: def}
	data, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // the deployer's own add-on definitions
	if errors.Is(err, fs.ErrNotExist) {
		return ref, nil
	}
	if err != nil {
		return ref, err
	}
	if err := yaml.UnmarshalStrict(data, &ref); err != nil {
		return ref, fmt.Errorf("%s: %w", filepath.Join(dir, file), err)
	}
	if ref.Component == "" {
		ref.Component = def
	}
	return ref, nil
}

// RenderAddons renders every add-on with the Helm SDK, with images by
// digest from the lock, or from the lab mirror with the same digest.
func RenderAddons(o AddonOptions) ([]RenderedAddon, error) {
	if o.Lock == nil {
		return nil, errors.New("render add-ons: no lock")
	}
	out := make([]RenderedAddon, 0, len(addons))
	for _, a := range addons {
		dir := filepath.Join(o.AddonsDir, a.name)
		var manifest []byte
		var err error
		if a.manifest != "" {
			manifest, err = lockedManifest(dir, a, o.Lock)
		} else if manifest, err = renderChartAddon(dir, a.name, o); err == nil {
			manifest, err = InventoryLabels(manifest, "stage1", a.name)
		}
		if err != nil {
			return nil, fmt.Errorf("add-on %s: %w", a.name, err)
		}
		images, err := ManifestImages(manifest)
		if err != nil {
			return nil, fmt.Errorf("add-on %s: %w", a.name, err)
		}
		out = append(out, RenderedAddon{Name: a.name, Manifest: manifest, Images: images})
	}
	return out, nil
}

// lockedManifest returns a plain manifest whose SHA-256 must equal the
// digest of its lock entry.
func lockedManifest(dir string, a addon, l *lock.Lock) ([]byte, error) {
	ref, err := readRef(dir, "crds.yaml", a.name)
	if err != nil {
		return nil, err
	}
	file := a.manifest
	if ref.File != "" {
		file = ref.File
	}
	c, ok := l.Component(ref.Component)
	if !ok {
		return nil, fmt.Errorf("lock entry %s missing", ref.Component)
	}
	data, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // the deployer's own add-on definitions
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != c.Digest {
		return nil, fmt.Errorf("%s has %s, the lock entry %s pins %s", file, got, c.Name, c.Digest)
	}
	return data, nil
}

func renderChartAddon(dir, name string, o AddonOptions) ([]byte, error) {
	ref, err := readRef(dir, "chart.yaml", name)
	if err != nil {
		return nil, err
	}
	chartPath := filepath.Join(dir, "chart")
	if _, err := os.Stat(filepath.Join(chartPath, "Chart.yaml")); err != nil {
		// The image build places the chart archive, verified here against
		// the lock.
		chartPath = filepath.Join(dir, "chart.tgz")
		if err := verifyChartArchive(chartPath, ref.Component, o.Lock); err != nil {
			return nil, err
		}
	}
	ch, err := loader.Load(chartPath)
	if err != nil {
		return nil, fmt.Errorf("load chart: %w", err)
	}
	vals, err := common.ReadValuesFile(filepath.Join(dir, "values.yaml"))
	if err != nil {
		return nil, fmt.Errorf("values: %w", err)
	}
	resolved, err := resolvePlaceholders(map[string]any(vals), o)
	if err != nil {
		return nil, err
	}
	if resolved, err = resolveZone(resolved, o.Zone); err != nil {
		return nil, err
	}
	merged := mergeValues(resolved.(map[string]any), o.LabValues)
	rv, err := util.ToRenderValues(ch, merged, common.ReleaseOptions{Name: name, Namespace: "kube-system", IsInstall: true}, nil)
	if err != nil {
		return nil, err
	}
	files, err := engine.Render(ch, rv)
	if err != nil {
		return nil, fmt.Errorf("render: %w", err)
	}
	names := make([]string, 0, len(files))
	for n := range files {
		if strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		if strings.TrimSpace(files[n]) == "" {
			continue
		}
		b.WriteString("---\n")
		b.WriteString(strings.TrimRight(files[n], "\n"))
		b.WriteString("\n")
	}
	extra, err := extraManifests(dir)
	if err != nil {
		return nil, err
	}
	b.Write(extra)
	return namespacesFirst(b.Bytes()), nil
}

var (
	documentSeparator = regexp.MustCompile(`(?m)^---[ \t]*$`)
	namespaceKind     = regexp.MustCompile(`(?m)^kind:[ \t]*Namespace[ \t]*$`)
)

// namespacesFirst moves every Namespace document of a YAML stream to its
// front, keeping the order otherwise: kubectl applies a stream in order,
// and the chart's objects may live in a namespace that the add-on's own
// manifests create.
func namespacesFirst(stream []byte) []byte {
	var namespaces, rest []string
	for _, d := range documentSeparator.Split(string(stream), -1) {
		d = strings.Trim(d, "\n")
		switch {
		case strings.TrimSpace(d) == "":
		case namespaceKind.MatchString(d):
			namespaces = append(namespaces, d)
		default:
			rest = append(rest, d)
		}
	}
	var b strings.Builder
	for _, d := range append(namespaces, rest...) {
		b.WriteString("---\n")
		b.WriteString(d)
		b.WriteString("\n")
	}
	return []byte(b.String())
}

func verifyChartArchive(path, component string, l *lock.Lock) error {
	c, ok := l.Component(component)
	if !ok || c.Kind != lock.KindChart {
		return fmt.Errorf("chart lock entry %s missing", component)
	}
	data, err := os.ReadFile(path) //nolint:gosec // the deployer's own add-on definitions
	if err != nil {
		return fmt.Errorf("chart archive of %s: %w", component, err)
	}
	sum := sha256.Sum256(data)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != c.Digest {
		return fmt.Errorf("chart archive %s has %s, the lock pins %s", path, got, c.Digest)
	}
	return nil
}

// extraManifests returns the plain manifests that are applied together with
// a chart (every *.yaml except values.yaml and chart.yaml).
func extraManifests(dir string) ([]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".yaml") || n == "values.yaml" || n == "chart.yaml" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, n)) //nolint:gosec // the deployer's own add-on definitions
		if err != nil {
			return nil, err
		}
		b.WriteString("---\n")
		b.Write(bytes.TrimRight(data, "\n"))
		b.WriteString("\n")
	}
	return b.Bytes(), nil
}

// imageRef returns the repository of a locked image, upstream or mirrored.
func imageRepository(c lock.Component, mirror string) (string, error) {
	if mirror == "" {
		return c.Source, nil
	}
	p, err := lock.MirrorPath(c.Source)
	if err != nil {
		return "", err
	}
	return mirror + "/" + lock.MirrorProject + "/" + p, nil
}

func lockedImage(l *lock.Lock, name, mirror string) (lock.Component, string, error) {
	c, ok := l.Component(name)
	if !ok {
		return c, "", fmt.Errorf("lock entry %s missing", name)
	}
	if c.Kind != lock.KindImage || c.Digest == "" {
		return c, "", fmt.Errorf("lock entry %s is not an image pinned by digest", name)
	}
	repo, err := imageRepository(c, mirror)
	return c, repo, err
}

// imageMirror returns the mirror host a locked image is rendered from, or ""
// for its upstream reference.
func (o AddonOptions) imageMirror(name string) string {
	if o.MirrorHost == "" || o.MirroredImages == nil {
		return o.MirrorHost
	}
	c, ok := o.Lock.Component(name)
	if !ok {
		return o.MirrorHost // lockedImage reports the missing entry
	}
	repo, err := imageRepository(c, o.MirrorHost)
	if err != nil || o.MirroredImages[repo+"@"+c.Digest] {
		return o.MirrorHost
	}
	return ""
}

// resolvePlaceholders replaces the lock placeholders of a values tree.
func resolvePlaceholders(v any, o AddonOptions) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			r, err := resolvePlaceholders(e, o)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			r, err := resolvePlaceholders(e, o)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	case string:
		for _, p := range []string{placeholderImage, placeholderRepository, placeholderDigest, placeholderTagDigest} {
			name, ok := strings.CutPrefix(x, p)
			if !ok {
				continue
			}
			c, repo, err := lockedImage(o.Lock, name, o.imageMirror(name))
			if err != nil {
				return nil, err
			}
			switch p {
			case placeholderImage:
				return repo + "@" + c.Digest, nil
			case placeholderRepository:
				return repo, nil
			case placeholderTagDigest:
				return c.Version + "@" + c.Digest, nil
			default:
				return c.Digest, nil
			}
		}
		return x, nil
	default:
		return v, nil
	}
}

// resolveZone replaces {lab.dnsZone} in every string of a values tree, and
// refuses it when there is no zone.
func resolveZone(v any, zone string) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			r, err := resolveZone(e, zone)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			r, err := resolveZone(e, zone)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	case string:
		if !strings.Contains(x, placeholderZone) {
			return x, nil
		}
		if zone == "" {
			return nil, fmt.Errorf("add-on value %q names %s, but no lab zone is set", x, placeholderZone)
		}
		return strings.ReplaceAll(x, placeholderZone, zone), nil
	default:
		return v, nil
	}
}

// mergeValues merges over onto base, recursively for mappings.
func mergeValues(base, over map[string]any) map[string]any {
	out := maps.Clone(base)
	if out == nil {
		out = map[string]any{}
	}
	for k, v := range over {
		if bm, ok := out[k].(map[string]any); ok {
			if om, ok := v.(map[string]any); ok {
				out[k] = mergeValues(bm, om)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// ManifestImages returns every "image" value of a YAML stream, sorted.
func ManifestImages(manifest []byte) ([]string, error) {
	var out []string
	dec := yamlv3.NewDecoder(bytes.NewReader(manifest))
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("rendered manifest is not YAML: %w", err)
		}
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				for k, e := range x {
					if s, ok := e.(string); ok && k == "image" {
						out = append(out, s)
						continue
					}
					walk(e)
				}
			case []any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(doc)
	}
	slices.Sort(out)
	return out, nil
}

// Applier applies manifests with server-side apply.
type Applier interface {
	ServerSideApply(ctx context.Context, manifest []byte, fieldManager string) error
}

// ApplyAddons applies every rendered add-on in order with server-side apply
// and the deployer's field manager.
func ApplyAddons(ctx context.Context, a Applier, rendered []RenderedAddon) error {
	for _, r := range rendered {
		if err := a.ServerSideApply(ctx, r.Manifest, FieldManager); err != nil {
			return fmt.Errorf("apply add-on %s: %w", r.Name, err)
		}
	}
	return nil
}

// RepointOptions configure the re-point of the add-ons to the lab mirror.
type RepointOptions struct {
	AddonOptions
	// Nodes are the addresses of every node, pre-pulled over Transport.
	Nodes     []string
	Transport remote.Transport
	Applier   Applier
	// PrePull pre-pulls the mirror references on every node through
	// Kubernetes, when there are no Nodes (an existing cluster).
	PrePull func(ctx context.Context, refs []string) error
}

// RepointAddons renders the add-ons with mirror references, pre-pulls every
// mirror reference on every node, and only then applies them, so that no pod
// waits for a pull during the rollout.
func RepointAddons(ctx context.Context, o RepointOptions) error {
	if o.MirrorHost == "" {
		return errors.New("re-point add-ons: no mirror host")
	}
	rendered, err := RenderAddons(o.AddonOptions)
	if err != nil {
		return err
	}
	var refs []string
	for _, r := range rendered {
		refs = append(refs, r.Images...)
	}
	slices.Sort(refs)
	refs = slices.Compact(refs)
	if len(o.Nodes) == 0 {
		// An existing cluster has no servers to reach over SSH.
		if o.PrePull == nil {
			return errors.New("re-point add-ons: no node to pre-pull the mirror references on and no Kubernetes pre-pull")
		}
		if err := o.PrePull(ctx, refs); err != nil {
			return err
		}
	}
	for _, n := range o.Nodes {
		for _, ref := range refs {
			res, err := o.Transport.Run(ctx, n, crictlPull+shellQuote(ref), nil)
			if err != nil {
				return fmt.Errorf("pre-pull %s on %s: %w", ref, n, err)
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("pre-pull %s on %s: exit %d: %s", ref, n, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
			}
		}
	}
	return ApplyAddons(ctx, o.Applier, rendered)
}

// shellQuote quotes an argument for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// RunningMirror is what the cluster's add-ons already run from the lab
// mirror: the mirror host once stage 3 re-pointed them (Cilium's agent names
// the mirror), and the mirror references their workloads run.
type RunningMirror struct {
	Host string
	// Images are the mirror references (<repository>@<digest>, without tag)
	// of the add-on workloads; nil with a Host means every image.
	Images map[string]bool
}

// On returns the rendering options with the references the cluster runs:
// an image is taken from the mirror only when the cluster already runs its
// locked digest from there.
func (m RunningMirror) On(o AddonOptions) AddonOptions {
	o.MirrorHost, o.MirroredImages = m.Host, m.Images
	return o
}

// CurrentAddonMirror returns what the cluster's add-ons run from the lab
// mirror, and an empty RunningMirror before stage 3 re-pointed them or
// without a cluster, so that stage 1 and plan render the add-ons with the
// references the cluster runs. An image whose locked digest the cluster does
// not run from the mirror (a version bump) is rendered upstream: the mirror
// receives it only in stage 3, which re-points it afterwards.
func CurrentAddonMirror(ctx context.Context, kube kubernetes.Interface, cfg *config.Config) (RunningMirror, error) {
	if kube == nil {
		return RunningMirror{}, nil
	}
	ds, err := kube.AppsV1().DaemonSets("kube-system").Get(ctx, "cilium", metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return RunningMirror{}, nil
	}
	if err != nil {
		return RunningMirror{}, fmt.Errorf("read the Cilium agent: %w", err)
	}
	host := MirrorHost(cfg)
	if !slices.ContainsFunc(ds.Spec.Template.Spec.Containers, func(c corev1.Container) bool {
		return strings.HasPrefix(c.Image, host+"/")
	}) {
		return RunningMirror{}, nil
	}
	// The add-ons' workloads all live in kube-system.
	var pods []corev1.PodSpec
	daemonSets, err := kube.AppsV1().DaemonSets("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return RunningMirror{}, fmt.Errorf("list the add-on daemon sets: %w", err)
	}
	for _, d := range daemonSets.Items {
		pods = append(pods, d.Spec.Template.Spec)
	}
	deployments, err := kube.AppsV1().Deployments("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return RunningMirror{}, fmt.Errorf("list the add-on deployments: %w", err)
	}
	for _, d := range deployments.Items {
		pods = append(pods, d.Spec.Template.Spec)
	}
	running := RunningMirror{Host: host, Images: map[string]bool{}}
	for _, p := range pods {
		for _, c := range slices.Concat(p.InitContainers, p.Containers) {
			if strings.HasPrefix(c.Image, host+"/") {
				if ref, ok := withoutTag(c.Image); ok {
					running.Images[ref] = true
				}
			}
		}
	}
	return running, nil
}

// withoutTag returns <repository>@<digest> of an image reference by digest,
// dropping a tag before the digest.
func withoutTag(ref string) (string, bool) {
	name, digest, ok := strings.Cut(ref, "@")
	if !ok {
		return "", false
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return name + "@" + digest, true
}

// PrePullRunnerComponent is the add-on image whose container keeps the
// Kubernetes pre-pull pod running (it holds a sleep command).
const PrePullRunnerComponent = "cilium-agent"

// MirrorImageRef returns a locked image's mirror reference by digest.
func MirrorImageRef(l *lock.Lock, component, mirrorHost string) (string, error) {
	c, repo, err := lockedImage(l, component, mirrorHost)
	if err != nil {
		return "", err
	}
	return repo + "@" + c.Digest, nil
}

// Stage2Variables returns the stage-2 OpenTofu variables that depend on the
// mirror: the local-path helper image, upstream before signing and the
// signed mirror reference after, always with the locked digest.
func Stage2Variables(l *lock.Lock, mirrorHost string) (map[string]string, error) {
	c, repo, err := lockedImage(l, lock.LocalPathHelperComponent, mirrorHost)
	if err != nil {
		return nil, err
	}
	return map[string]string{LocalPathHelperVariable: repo + "@" + c.Digest}, nil
}

// Stage2Changes returns the variables whose value differs, sorted.
func Stage2Changes(current, wanted map[string]string) []string {
	var out []string
	for k, v := range wanted {
		if current[k] != v {
			out = append(out, k)
		}
	}
	for k := range current {
		if _, ok := wanted[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// KubectlApplier applies manifests with kubectl and the run's kubeconfig.
type KubectlApplier struct {
	Kubectl    string
	Kubeconfig string
}

// ServerSideApply implements Applier.
func (k KubectlApplier) ServerSideApply(ctx context.Context, manifest []byte, fieldManager string) error {
	_, err := k.run(ctx, manifest, "apply", "--server-side", "--force-conflicts", "--field-manager="+fieldManager, "-f", "-")
	return err
}

// notYetInCluster matches the kubectl diff refusals of objects whose
// namespace or kind the cluster does not have yet: an add-on that an upgrade
// adds.
var notYetInCluster = regexp.MustCompile(`namespaces "[^"]+" not found|no matches for kind "[^"]+" in version`)

// Diff returns `kubectl diff --server-side` of manifest against the cluster.
// When the server cannot compare because the manifest's namespace or kind
// does not exist yet, every object of the manifest is shown as new.
func (k KubectlApplier) Diff(ctx context.Context, manifest []byte) ([]byte, error) {
	out, err := k.run(ctx, manifest, "diff", "--server-side", "--field-manager="+FieldManager, "-f", "-")
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return out, nil // differences found
	}
	if err != nil && exit != nil && notYetInCluster.MatchString(err.Error()) {
		return newObjectsDiff(manifest)
	}
	return out, err
}

func (k KubectlApplier) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	bin := k.Kubectl
	if bin == "" {
		bin = "kubectl"
	}
	cmd := exec.CommandContext(ctx, bin, append([]string{"--kubeconfig", k.Kubeconfig}, args...)...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return stdout.Bytes(), fmt.Errorf("kubectl %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

// AddonDiffer is the planner's add-on diff: the rendered manifests against
// the cluster, or, without a cluster, every object as new.
type AddonDiffer struct {
	Options AddonOptions
	// Live diffs a manifest against the cluster; nil means no cluster.
	Live func(ctx context.Context, manifest []byte) ([]byte, error)
}

// Diff implements the planner's add-on differ.
func (d AddonDiffer) Diff(ctx context.Context) ([]byte, error) {
	rendered, err := RenderAddons(d.Options)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, r := range rendered {
		if d.Live != nil {
			out, err := d.Live(ctx, r.Manifest)
			if err != nil {
				return nil, err
			}
			b.Write(out)
			continue
		}
		created, err := newObjectsDiff(r.Manifest)
		if err != nil {
			return nil, err
		}
		b.Write(created)
	}
	return b.Bytes(), nil
}

// newObjectsDiff writes a kubectl-diff-shaped diff in which every object of
// the manifest is new.
func newObjectsDiff(manifest []byte) ([]byte, error) {
	var b bytes.Buffer
	dec := yamlv3.NewDecoder(bytes.NewReader(manifest))
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc == nil {
			continue
		}
		apiVersion, _ := doc["apiVersion"].(string)
		kind, _ := doc["kind"].(string)
		meta, _ := doc["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		ns, _ := meta["namespace"].(string)
		group, version, ok := strings.Cut(apiVersion, "/")
		if !ok {
			group, version = "", apiVersion
		}
		file := strings.TrimPrefix(strings.Join([]string{group, version, kind, ns, name}, "."), ".")
		body, err := yaml.Marshal(doc)
		if err != nil {
			return nil, err
		}
		lines := strings.Count(string(body), "\n")
		fmt.Fprintf(&b, "diff -u -N /tmp/LIVE/%s /tmp/MERGED/%s\n--- /tmp/LIVE/%s\n+++ /tmp/MERGED/%s\n@@ -0,0 +1,%d @@\n", file, file, file, file, lines)
		for line := range strings.Lines(string(body)) {
			b.WriteString("+" + line)
		}
	}
	return b.Bytes(), nil
}
