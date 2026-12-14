// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

func kubeadmManifest(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "kube-apiserver.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func apiServerContainer(t *testing.T, manifest []byte) (*corev1.Pod, *corev1.Container) {
	t.Helper()
	var pod corev1.Pod
	if err := yaml.UnmarshalStrict(manifest, &pod); err != nil {
		t.Fatalf("manifest: %v\n%s", err, manifest)
	}
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == "kube-apiserver" {
			return &pod, &pod.Spec.Containers[i]
		}
	}
	t.Fatalf("no kube-apiserver container:\n%s", manifest)
	return nil, nil
}

// kubeadm probes the API server with anonymous HTTPS requests to /livez and
// /readyz, which the stage-1 authentication configuration refuses (401), so
// the startup probe kills the API server after about four minutes. As on
// RKE2, the probes become kubectl requests with the API server's client
// certificate; their timings, and everything else in the manifest, stay.
func TestAuthenticatedProbes(t *testing.T) {
	in := kubeadmManifest(t)
	out, changed, err := AuthenticatedProbes(in)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("kubeadm's manifest reported as unchanged")
	}
	inPod, before := apiServerContainer(t, in)
	outPod, after := apiServerContainer(t, out)

	for _, p := range []struct {
		name          string
		before, after *corev1.Probe
		path          string
	}{
		{"liveness", before.LivenessProbe, after.LivenessProbe, "/livez"},
		{"readiness", before.ReadinessProbe, after.ReadinessProbe, "/readyz"},
		{"startup", before.StartupProbe, after.StartupProbe, "/livez"},
	} {
		if p.after == nil || p.after.HTTPGet != nil || p.after.TCPSocket != nil || p.after.Exec == nil {
			t.Errorf("%s probe %+v, want an exec probe only", p.name, p.after)
			continue
		}
		cmd := p.after.Exec.Command
		want := []string{
			"/usr/local/bin/kubectl", "get", "--raw=" + p.path, "--server=https://127.0.0.1:6443",
			"--certificate-authority=/etc/kubernetes/pki/ca.crt",
			"--client-certificate=/etc/kubernetes/pki/apiserver-kubelet-client.crt",
			"--client-key=/etc/kubernetes/pki/apiserver-kubelet-client.key",
		}
		if !slices.Equal(cmd, want) {
			t.Errorf("%s probe command %q, want %q", p.name, cmd, want)
		}
		b, a := *p.before, *p.after
		b.ProbeHandler, a.ProbeHandler = corev1.ProbeHandler{}, corev1.ProbeHandler{}
		if b != a {
			t.Errorf("%s probe timings %+v, want kubeadm's %+v", p.name, a, b)
		}
	}

	var mount *corev1.VolumeMount
	for i := range after.VolumeMounts {
		if after.VolumeMounts[i].MountPath == "/usr/local/bin/kubectl" {
			mount = &after.VolumeMounts[i]
		}
	}
	if mount == nil || !mount.ReadOnly {
		t.Fatalf("volume mounts %+v, want the node's kubectl read-only at /usr/local/bin/kubectl", after.VolumeMounts)
	}
	var vol *corev1.Volume
	for i := range outPod.Spec.Volumes {
		if outPod.Spec.Volumes[i].Name == mount.Name {
			vol = &outPod.Spec.Volumes[i]
		}
	}
	if vol == nil || vol.HostPath == nil || vol.HostPath.Path != "/usr/bin/kubectl" ||
		vol.HostPath.Type == nil || *vol.HostPath.Type != corev1.HostPathFile {
		t.Fatalf("volume %+v, want hostPath /usr/bin/kubectl of type File", vol)
	}

	// Nothing else changes.
	if !slices.Equal(before.Command, after.Command) || before.Image != after.Image {
		t.Errorf("command or image changed:\n%q\n%q", before.Command, after.Command)
	}
	if len(outPod.Spec.Volumes) != len(inPod.Spec.Volumes)+1 || len(after.VolumeMounts) != len(before.VolumeMounts)+1 {
		t.Errorf("volumes %d→%d, mounts %d→%d, want one more each",
			len(inPod.Spec.Volumes), len(outPod.Spec.Volumes), len(before.VolumeMounts), len(after.VolumeMounts))
	}

	again, changed, err := AuthenticatedProbes(out)
	if err != nil || changed || string(again) != string(out) {
		t.Errorf("second pass: changed %v, err %v, want the manifest unchanged", changed, err)
	}
}

func TestAuthenticatedProbesNeedsTheAPIServerContainer(t *testing.T) {
	if _, _, err := AuthenticatedProbes([]byte("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: etcd\n")); err == nil {
		t.Fatal("a manifest without the kube-apiserver container was accepted")
	}
}

// The kind lab of the feasibility run: the API server is down, killed by its
// anonymous startup probe. Create writes the manifest with the
// authenticated probes (through a file outside the manifest directory, then
// a rename, so the kubelet never reads half a file), waits for the new API
// server container and runs its liveness probe in it.
func TestCreateMakesTheAPIServerProbesAuthenticated(t *testing.T) {
	e := newAuthEnv(t)
	if err := os.WriteFile(e.engineState+".down", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	written := []byte(e.read(e.engineState + ".manifest"))
	want, _, err := AuthenticatedProbes(kubeadmManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if string(written) != string(want) {
		t.Errorf("manifest written on the node:\n%s\nwant:\n%s", written, want)
	}
	log := strings.Join(readLines(t, e.engineLog), "\n")
	for _, w := range []string{
		"exec officina-lab0-control-plane cat /etc/kubernetes/manifests/kube-apiserver.yaml",
		"exec -i officina-lab0-control-plane sh -c cat > /etc/kubernetes/kube-apiserver.yaml.officina && mv /etc/kubernetes/kube-apiserver.yaml.officina /etc/kubernetes/manifests/kube-apiserver.yaml",
		"exec officina-lab0-control-plane crictl exec apiserver-2 /usr/local/bin/kubectl get --raw=/livez",
	} {
		if !strings.Contains(log, w) {
			t.Errorf("engine calls lack %q:\n%s", w, log)
		}
	}
	if got := e.read(e.engineState + ".restarted"); got != e.stage1() {
		t.Errorf("the API server restarted with:\n%s\nwant the stage-1 file", got)
	}

	// A second create leaves the manifest alone.
	if err := os.WriteFile(e.engineLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := count(readLines(t, e.engineLog), "exec -i officina-lab0-control-plane sh -c "); n != 0 {
		t.Errorf("%d manifest writes on a cluster with authenticated probes, want none", n)
	}
}

// When the new API server's probe does not answer ok, create fails and
// names the probe.
func TestCreateFailsWhenTheAuthenticatedProbeFails(t *testing.T) {
	e := newAuthEnv(t)
	if err := os.WriteFile(e.engineState+".probe", []byte("Unauthorized"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := e.runner.Create(context.Background())
	if err == nil || !strings.Contains(err.Error(), "/livez") {
		t.Fatalf("create: %v, want an error naming the /livez probe", err)
	}
}
