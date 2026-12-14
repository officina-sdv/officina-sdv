// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// Paths of the API server's static pod on the control-plane node.
const (
	apiServerManifest = "/etc/kubernetes/manifests/kube-apiserver.yaml"
	// manifestDraft is outside the manifest directory, so the kubelet never
	// reads a half-written manifest.
	manifestDraft    = "/etc/kubernetes/kube-apiserver.yaml.officina"
	kubectlOnNodes   = "/usr/bin/kubectl"
	kubectlInPod     = "/usr/local/bin/kubectl"
	kubectlVolume    = "officina-kubectl"
	apiServerName    = "kube-apiserver"
	probeServer      = "https://127.0.0.1:6443"
	probeCA          = "/etc/kubernetes/pki/ca.crt"
	probeClientCert  = "/etc/kubernetes/pki/apiserver-kubelet-client.crt"
	probeClientKey   = "/etc/kubernetes/pki/apiserver-kubelet-client.key"
	livezPath        = "/livez"
	readyzPath       = "/readyz"
	probeAnswerReady = "ok"
)

// probeCommand is the API server probe as on RKE2: a kubectl request with
// the API server's client certificate, which needs no anonymous access.
func probeCommand(path string) []string {
	return []string{kubectlInPod, "get", "--raw=" + path, "--server=" + probeServer,
		"--certificate-authority=" + probeCA, "--client-certificate=" + probeClientCert, "--client-key=" + probeClientKey}
}

// AuthenticatedProbes returns the kube-apiserver static pod manifest with
// kubeadm's anonymous HTTPS probes replaced by kubectl requests with the
// API server's client certificate (the node's static kubectl, mounted
// read-only), keeping their timings. The stage-1 authentication
// configuration refuses anonymous /livez and /readyz requests, so kubeadm's
// probes would fail and the startup probe would kill the API server. It
// reports whether the manifest changed; an unchanged manifest is returned
// as it is.
func AuthenticatedProbes(manifest []byte) ([]byte, bool, error) {
	var pod corev1.Pod
	if err := yaml.Unmarshal(manifest, &pod); err != nil {
		return nil, false, fmt.Errorf("%s: %w", apiServerManifest, err)
	}
	var c *corev1.Container
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == apiServerName {
			c = &pod.Spec.Containers[i]
		}
	}
	if c == nil {
		return nil, false, fmt.Errorf("%s: no %s container", apiServerManifest, apiServerName)
	}
	changed := false
	for _, p := range []struct {
		probe **corev1.Probe
		path  string
	}{{&c.LivenessProbe, livezPath}, {&c.ReadinessProbe, readyzPath}, {&c.StartupProbe, livezPath}} {
		if *p.probe == nil {
			*p.probe = &corev1.Probe{}
		}
		want := corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: probeCommand(p.path)}}
		if h := (*p.probe).ProbeHandler; h.Exec != nil && h.HTTPGet == nil && h.TCPSocket == nil && h.GRPC == nil &&
			slices.Equal(h.Exec.Command, want.Exec.Command) {
			continue
		}
		(*p.probe).ProbeHandler = want
		changed = true
	}
	if !slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == kubectlVolume }) {
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: kubectlVolume, MountPath: kubectlInPod, ReadOnly: true})
		changed = true
	}
	if !slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == kubectlVolume }) {
		file := corev1.HostPathFile
		pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: kubectlVolume,
			VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: kubectlOnNodes, Type: &file}}})
		changed = true
	}
	if !changed {
		return manifest, false, nil
	}
	out, err := yaml.Marshal(&pod)
	return out, true, err
}

// apiServerProbes gives the control plane's API server the authenticated
// probes. When the manifest changes, it waits for the new API server
// container and runs its liveness probe in it.
func (r *Runner) apiServerProbes(ctx context.Context) error {
	cp := r.Lab.Nodes()[0]
	current, err := r.run(ctx, "engine", "exec", cp, "cat", apiServerManifest)
	if err != nil {
		return err
	}
	manifest, changed, err := AuthenticatedProbes([]byte(current))
	if err != nil || !changed {
		return err
	}
	before, err := r.apiServerContainers(ctx)
	if err != nil {
		return err
	}
	if _, err := r.runInput(ctx, manifest, "engine", "exec", "-i", cp, "sh", "-c",
		"cat > "+manifestDraft+" && mv "+manifestDraft+" "+apiServerManifest); err != nil {
		return err
	}
	timeout, poll := r.waits()
	deadline := time.Now().Add(timeout)
	last := "no new " + apiServerName + " container"
	for {
		ids, err := r.apiServerContainers(ctx)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if slices.Contains(before, id) {
				continue
			}
			out, err := r.run(ctx, "engine", append([]string{"exec", cp, "crictl", "exec", id}, probeCommand(livezPath)...)...)
			if err == nil && strings.TrimSpace(out) == probeAnswerReady {
				return nil
			}
			last = strings.TrimSpace(out)
			if err != nil {
				last = err.Error()
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the API server's authenticated %s probe did not answer %q after the new manifest: %s",
				livezPath, probeAnswerReady, last)
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), errors.New(last))
		case <-time.After(poll):
		}
	}
}

// apiServerContainers lists the running kube-apiserver containers of the
// control-plane node.
func (r *Runner) apiServerContainers(ctx context.Context) ([]string, error) {
	out, err := r.run(ctx, "engine", "exec", r.Lab.Nodes()[0], "crictl", "ps", "--name", apiServerName, "-q")
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// waits returns the bound of a wait for the API server after a restart (3
// minutes when zero) and the probe interval (2 s when zero).
func (r *Runner) waits() (timeout, poll time.Duration) {
	timeout, poll = r.RestartTimeout, r.Poll
	if timeout == 0 {
		timeout = 3 * time.Minute
	}
	if poll == 0 {
		poll = 2 * time.Second
	}
	return timeout, poll
}
