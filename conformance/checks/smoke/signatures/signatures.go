// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package signatures is the smoke check smoke.signatures: every running
// image is signed with the platform key or listed as a bootstrap exception
// for its namespace, admission refuses an unsigned image, and one image is
// verified independently with a key that never comes from the cluster.
package signatures

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.signatures"

// Check is the registration of smoke.signatures.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// OptionRecordHeader names a file holding this run's evidence record header
// (JSON), set when the smoke suite runs inside the deployer.
const OptionRecordHeader = "record-header"

// OptionCAFile names the lab CA certificate file (PEM), which cosign trusts
// to read the lab registry.
const OptionCAFile = "ca-file"

// NotVerifiedError is a verification that cosign refused, with its reason.
type NotVerifiedError struct {
	Reason string
}

func (e *NotVerifiedError) Error() string { return "not verified: " + e.Reason }

// addOns are the stage 1 add-ons, which must run from signed mirror
// references and are never exceptions.
var addOns = []string{"cilium", "coredns", "metrics-server"}

// Image is one running image digest.
type Image struct {
	Namespace string `json:"namespace"`
	Image     string `json:"image"`
	Digest    string `json:"digest"`
	Mirror    bool   `json:"mirror"`
	Signed    bool   `json:"signed"`
	Exception bool   `json:"exception"`
}

// Verification is the independent verification of one image.
type Verification struct {
	Image          string `json:"image"`
	KeySource      string `json:"keySource"`
	KeyFingerprint string `json:"keyFingerprint"`
	Verified       bool   `json:"verified"`
	// Reason is cosign's reason when the verification failed.
	Reason string `json:"reason,omitempty"`
}

// Source reads the lab and the stored evidence.
type Source interface {
	Pods(ctx context.Context) ([]corev1.Pod, error)
	// Signed reports whether the lab registry holds a platform-key
	// signature for a mirror reference repository@digest.
	Signed(ctx context.Context, ref string) (bool, error)
	// DryRunUnsigned creates, in a server-side dry-run, a pod with an
	// unsigned image in a namespace without exceptions.
	DryRunUnsigned(ctx context.Context) (refused bool, message string, err error)
	// StoredRecord returns the latest stored evidence record, or nil.
	StoredRecord(ctx context.Context) (*StoredRecord, error)
	// Verify runs cosign verify for a reference with a public key.
	Verify(ctx context.Context, publicKeyPEM, ref string) (bool, error)
}

// Input is the lab under test.
type Input struct {
	Mirror     string // harbor.<zone>/officina-mirror
	Exceptions *labkit.BootstrapExceptions
	// Current is this run's evidence record header, nil outside the deployer.
	Current *Header
	// ExistingCluster marks a lab on an existing cluster: its static
	// control-plane pods run images of the locked kind node image.
	ExistingCluster bool
}

// PartStaticControlPlane is the part that does not apply on an existing
// cluster.
const PartStaticControlPlane = "static-control-plane"

// staticControlPlane are the name prefixes of the static control-plane
// pods in kube-system.
var staticControlPlane = []string{"etcd-", "kube-apiserver-", "kube-controller-manager-", "kube-scheduler-"}

// IsStaticControlPlane reports a static control-plane pod.
func IsStaticControlPlane(namespace, name string) bool {
	if namespace != "kube-system" {
		return false
	}
	for _, p := range staticControlPlane {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func imageOf(p corev1.Pod, status corev1.ContainerStatus) string {
	for _, c := range append(append([]corev1.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
		if c.Name == status.Name {
			return c.Image
		}
	}
	return status.Image
}

// RunningImages lists every image digest of the pods, completed ones
// included, per namespace.
func RunningImages(pods []corev1.Pod) []Image {
	seen := map[string]bool{}
	var out []Image
	for _, p := range pods {
		for _, st := range append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
			d := labkit.Digest(st.ImageID)
			if d == "" {
				d = labkit.Digest(imageOf(p, st))
			}
			repo := labkit.Repository(imageOf(p, st))
			k := p.Namespace + " " + repo + "@" + d
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, Image{Namespace: p.Namespace, Image: repo, Digest: d})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Namespace+out[i].Image+out[i].Digest < out[j].Namespace+out[j].Image+out[j].Digest
	})
	return out
}

func isAddOn(img Image) bool {
	if img.Namespace != "kube-system" {
		return false
	}
	base := img.Image[strings.LastIndex(img.Image, "/")+1:]
	for _, a := range addOns {
		if strings.HasPrefix(base, a) {
			return true
		}
	}
	return false
}

// Evaluate checks every running image, the admission refusal and the
// independent verification.
func Evaluate(ctx context.Context, src Source, in Input) (checks.Report, error) {
	var p labkit.Problems
	pods, err := src.Pods(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if in.ExistingCluster {
		pods = slices.DeleteFunc(slices.Clone(pods), func(p corev1.Pod) bool { return IsStaticControlPlane(p.Namespace, p.Name) })
	}
	images := RunningImages(pods)
	var verifyRef string
	for i := range images {
		img := &images[i]
		img.Mirror = strings.HasPrefix(img.Image, in.Mirror+"/")
		img.Exception = in.Exceptions.AllowsUnsigned(img.Namespace, img.Image, img.Digest)
		if img.Digest == "" {
			p.Addf("%s in %s does not run by digest", img.Image, img.Namespace)
			continue
		}
		if img.Mirror {
			if img.Signed, err = src.Signed(ctx, img.Image+"@"+img.Digest); err != nil {
				return checks.Report{}, err
			}
			if img.Signed && verifyRef == "" {
				verifyRef = img.Image + "@" + img.Digest
			}
		}
		if isAddOn(*img) && (!img.Mirror || !img.Signed || img.Exception) {
			p.Addf("add-on image %s@%s must run from a signed mirror reference and is not an exception", img.Image, img.Digest)
		}
		if !img.Signed && !img.Exception {
			p.Addf("image %s@%s in %s is neither signed with the platform key nor a bootstrap exception of its namespace", img.Image, img.Digest, img.Namespace)
		}
	}

	refusedOK, msg, err := src.DryRunUnsigned(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if !refusedOK {
		p.Addf("admission accepted a pod with an unsigned image")
	}

	v := Verification{Image: verifyRef}
	stored, err := src.StoredRecord(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	key, err := SelectKey(stored, in.Current)
	switch {
	case err != nil:
		p.Addf("independent verification: %v", err)
	case verifyRef == "":
		v.KeySource, v.KeyFingerprint = key.Source, key.Fingerprint
		p.Addf("independent verification: no signed mirror image is running")
	default:
		v.KeySource, v.KeyFingerprint = key.Source, key.Fingerprint
		var nv *NotVerifiedError
		v.Verified, err = src.Verify(ctx, key.PEM, verifyRef)
		switch {
		case errors.As(err, &nv):
			v.Reason = nv.Reason
		case err != nil:
			return checks.Report{}, err
		}
		if !v.Verified {
			why := ""
			if v.Reason != "" {
				why = ": " + v.Reason
			}
			p.Addf("independent verification of %s with the %s key failed%s", verifyRef, key.Source, why)
		}
	}
	if images == nil {
		images = []Image{}
	}
	details := map[string]any{
		"images":                   images,
		"unsignedAdmissionRefused": refusedOK,
		"refusalMessage":           msg,
		"independentVerification":  v,
	}
	if in.ExistingCluster {
		details["notApplicable"] = []checks.NotApplicablePart{{Part: PartStaticControlPlane, Reason: checks.ReasonExistingCluster}}
	}
	return p.Report(details), nil
}

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	h, err := labkit.NewHarbor(env)
	if err != nil {
		return nil, err
	}
	s3, err := labkit.RoleS3(ctx, env, k, "export-reader", labkit.MaxSTSDuration)
	if err != nil {
		return nil, err
	}
	return &LabSource{Kube: k, Harbor: h, S3: s3, Lab: env.Lab.Name, Mirror: "harbor." + env.Lab.DNSZone + "/officina-mirror",
		CAFile: env.Option(OptionCAFile)}, nil
}

func currentHeader(env *checks.Env) (*Header, error) {
	path := env.Option(OptionRecordHeader)
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // named by the deployer
	if err != nil {
		return nil, err
	}
	var h Header
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, fmt.Errorf("record header: %w", err)
	}
	return &h, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	exc, err := labkit.LoadBootstrapExceptions(env.RepoRoot)
	if err != nil {
		return checks.Report{}, err
	}
	cur, err := currentHeader(env)
	if err != nil {
		return checks.Report{}, err
	}
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	var k *labkit.Kube
	if ls, ok := src.(*LabSource); ok {
		k = ls.Kube
	}
	lab, err := labkit.LabOf(ctx, env, k)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, Input{Mirror: "harbor." + env.Lab.DNSZone + "/officina-mirror", Exceptions: exc, Current: cur,
		ExistingCluster: lab.ExistingCluster()})
}

// LabSource reads the lab's cluster, registry and evidence bucket.
type LabSource struct {
	Kube   *labkit.Kube
	Harbor *labkit.Harbor
	S3     *labkit.S3
	Lab    string
	Mirror string
	// Cosign is the cosign binary; "cosign" on the path when empty.
	Cosign string
	// CAFile is the lab CA (PEM) cosign trusts; the system roots when empty.
	CAFile string
}

// Pods lists every pod of every namespace.
func (s *LabSource) Pods(ctx context.Context) ([]corev1.Pod, error) { return s.Kube.Pods(ctx, "") }

// Signed reports whether the registry holds a cosign signature accessory
// for the artefact.
func (s *LabSource) Signed(ctx context.Context, ref string) (bool, error) {
	repoRef, digest, _ := strings.Cut(ref, "@")
	repo := strings.TrimPrefix(repoRef, s.Mirror+"/")
	var acc []struct {
		Type string `json:"type"`
	}
	if err := s.Harbor.Get(ctx, labkit.ArtefactsPath("officina-mirror", repo, digest)+"/accessories", &acc); err != nil {
		return false, err
	}
	for _, a := range acc {
		if a.Type == "signature.cosign" {
			return true, nil
		}
	}
	return false, nil
}

// unsignedImage is an upstream reference by digest that is never signed with
// the platform key (the upstream curl image the smoke probes mirror).
const unsignedImage = "docker.io/curlimages/curl@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"

// DryRunUnsigned asks admission to create a pod with an unsigned image in
// officina-smoke, without persisting it.
func (s *LabSource) DryRunUnsigned(ctx context.Context) (bool, string, error) {
	no, yes := false, true
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "smoke-unsigned-", Namespace: "officina-smoke"},
		Spec: corev1.PodSpec{
			AutomountServiceAccountToken: &no,
			SecurityContext:              &corev1.PodSecurityContext{RunAsNonRoot: &yes, SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
			Containers: []corev1.Container{{Name: "unsigned", Image: unsignedImage, SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: &no, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			}}},
		},
	}
	_, err := s.Kube.Core.CoreV1().Pods("officina-smoke").Create(ctx, pod, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	if err == nil {
		return false, "", nil
	}
	return true, err.Error(), nil
}

// StoredRecord reads the latest stored evidence record of the lab.
func (s *LabSource) StoredRecord(ctx context.Context) (*StoredRecord, error) {
	key, rec, err := labkit.NewestRecord(ctx, s.S3, s.Lab)
	if err != nil || rec == nil {
		return nil, err
	}
	return &StoredRecord{Key: key, Header: Header{SigningPublicKey: rec.Header.SigningPublicKey, SigningKeyFingerprint: rec.Header.SigningKeyFingerprint}}, nil
}

// Verify runs cosign verify with the key written to a temporary file,
// without the transparency log. cosign reads the lab registry trusting the
// lab CA, with the run's read-only registry account. A verification cosign
// refuses returns a *NotVerifiedError with cosign's last output line.
func (s *LabSource) Verify(ctx context.Context, publicKeyPEM, ref string) (bool, error) {
	dir, err := os.MkdirTemp("", "officina-smoke-key-")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	keyFile := filepath.Join(dir, "platform.pub")
	if err := os.WriteFile(keyFile, []byte(publicKeyPEM), 0o600); err != nil {
		return false, err
	}
	env := append(os.Environ(), "DOCKER_CONFIG="+dir)
	if s.CAFile != "" {
		env = append(env, "SSL_CERT_FILE="+s.CAFile)
	}
	auths := map[string]any{}
	if s.Harbor != nil && s.Harbor.User != "" {
		host, _, _ := strings.Cut(ref, "/")
		auths[host] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(s.Harbor.User + ":" + s.Harbor.Password))}
	}
	cfg, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		return false, err
	}
	bin := s.Cosign
	if bin == "" {
		bin = "cosign"
	}
	cmd := exec.CommandContext(ctx, bin, "verify", "--key", keyFile, "--insecure-ignore-tlog=true", ref) //nolint:gosec // fixed arguments
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &out
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &ee):
		return false, &NotVerifiedError{Reason: lastLine(out.String(), 300)}
	default:
		return false, fmt.Errorf("cosign: %w", err)
	}
}

// lastLine returns the last non-empty line of s, at most n bytes of it.
func lastLine(s string, n int) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > n {
		s = s[:n]
	}
	return s
}
