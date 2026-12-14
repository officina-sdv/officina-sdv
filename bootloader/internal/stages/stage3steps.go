// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authentication/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// OpenBao in the cluster.
const (
	OpenBaoNamespace   = "openbao"
	openBaoStatefulSet = "openbao"
	openBaoReplicas    = 3
	openBaoPort        = 8200
	// deployerRole is the Kubernetes auth role and service account of the
	// deployer in OpenBao.
	deployerRole = "officina-bootloader"
)

// Stage3Namespaces hold the releases of stage 3 whose workloads must be ready.
var Stage3Namespaces = []string{OpenBaoNamespace, HarborNamespace, "external-secrets", ArgoCDNamespace, "officina-sweeper"}

// Poller bounds a wait.
type Poller struct {
	Timeout  time.Duration
	Interval time.Duration
}

// Wait polls cond until it reports done, or fails after the timeout naming
// what it waited for and the state of the last attempt that completed
// before the timeout.
func (p Poller) Wait(ctx context.Context, what string, cond func(ctx context.Context) (bool, string, error)) error {
	timeout, interval := p.Timeout, p.Interval
	if timeout == 0 {
		timeout = 30 * time.Minute
	}
	if interval == 0 {
		interval = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	last := ""
	for {
		ok, msg, err := cond(ctx)
		if err == nil && ok {
			return nil
		}
		if err != nil {
			msg = err.Error()
		}
		// An attempt that the wait's own deadline cut short says nothing
		// about what was waited for: the last completed attempt stays.
		if ctx.Err() == nil || last == "" {
			last = msg
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s: timed out: %s", what, last)
		case <-time.After(interval):
		}
	}
}

// OpenBaoPodClient returns an OpenBao client that reaches a pod through the
// API server's pod proxy with the run's credential, so OpenBao can be
// initialised before any Service routes to it.
func OpenBaoPodClient(rc *rest.Config, pod string) (*openbao.Client, error) {
	tr, err := rest.TransportFor(rc)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(rc.Host, "/") + fmt.Sprintf("/api/v1/namespaces/%s/pods/http:%s:%d/proxy", OpenBaoNamespace, pod, openBaoPort)
	return openbao.NewClient(base, &http.Client{Transport: tr, Timeout: time.Minute}), nil
}

// WaitPodRunning waits until a pod runs (OpenBao's pods stay unready until it
// is initialised).
func WaitPodRunning(ctx context.Context, kube kubernetes.Interface, namespace, name string, p Poller) error {
	return p.Wait(ctx, "pod "+namespace+"/"+name, func(ctx context.Context) (bool, string, error) {
		pod, err := kube.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, "", err
		}
		return pod.Status.Phase == corev1.PodRunning, "phase " + string(pod.Status.Phase), nil
	})
}

// ResetOpenBaoStorage deletes OpenBao's Raft storage: it scales the
// StatefulSet to zero, deletes the data claims of every replica once no pod
// is left, and scales back. The audit volumes are kept.
func ResetOpenBaoStorage(ctx context.Context, kube kubernetes.Interface, p Poller) error {
	sts := kube.AppsV1().StatefulSets(OpenBaoNamespace)
	scale := func(n int32) error {
		_, err := sts.UpdateScale(ctx, openBaoStatefulSet, &autoscalingv1.Scale{
			ObjectMeta: metav1.ObjectMeta{Name: openBaoStatefulSet, Namespace: OpenBaoNamespace},
			Spec:       autoscalingv1.ScaleSpec{Replicas: n},
		}, metav1.UpdateOptions{})
		return err
	}
	if err := scale(0); err != nil {
		return err
	}
	err := p.Wait(ctx, "OpenBao pods to stop", func(ctx context.Context) (bool, string, error) {
		pods, err := kube.CoreV1().Pods(OpenBaoNamespace).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=openbao,component=server"})
		if err != nil {
			return false, "", err
		}
		return len(pods.Items) == 0, fmt.Sprintf("%d pods left", len(pods.Items)), nil
	})
	if err != nil {
		return err
	}
	for i := range openBaoReplicas {
		name := fmt.Sprintf("data-%s-%d", openBaoStatefulSet, i)
		if err := kube.CoreV1().PersistentVolumeClaims(OpenBaoNamespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return scale(openBaoReplicas)
}

// revisionLabel is the label with which the StatefulSet controller marks
// the revision of the pod template a pod was started from.
const revisionLabel = "controller-revision-hash"

// ReplaceStaleOpenBaoPods replaces the secret store's pods that run an
// earlier pod template than the StatefulSet's current one, and returns the
// pods it replaced. The StatefulSet uses the OnDelete strategy, so a pod
// takes a changed template only when it is deleted, and only the deployer
// may delete pods in that namespace.
//
// It replaces one pod at a time, the highest ordinal first: it deletes a
// pod only when every other replica is ready, and goes on only when the pod
// the StatefulSet starts in its place runs the current template and is
// ready (its readiness probe passes only when it is unsealed). A
// replacement that does not become ready within the poller's limit is an
// error; the pods not yet replaced are left as they are, so at most one
// replica is down and the secret store keeps its majority.
func ReplaceStaleOpenBaoPods(ctx context.Context, kube kubernetes.Interface, p Poller) ([]string, error) {
	// The revision of the current template, once the StatefulSet controller
	// has seen the release stage 3 just applied.
	var sts *appsv1.StatefulSet
	err := p.Wait(ctx, "the secret store's StatefulSet to report its current pod template", func(ctx context.Context) (bool, string, error) {
		s, err := kube.AppsV1().StatefulSets(OpenBaoNamespace).Get(ctx, openBaoStatefulSet, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return true, "not installed", nil
		}
		if err != nil {
			return false, "", err
		}
		sts = s
		return s.Status.ObservedGeneration >= s.Generation, "its controller has not seen the last change yet", nil
	})
	if err != nil || sts == nil {
		return nil, err
	}
	current := sts.Status.UpdateRevision
	if current == "" {
		return nil, nil
	}
	replicas := 1
	if sts.Spec.Replicas != nil {
		replicas = int(*sts.Spec.Replicas)
	}
	pods := kube.CoreV1().Pods(OpenBaoNamespace)
	name := func(ordinal int) string { return fmt.Sprintf("%s-%d", openBaoStatefulSet, ordinal) }
	var replaced []string
	for ordinal := replicas - 1; ordinal >= 0; ordinal-- {
		pod, err := pods.Get(ctx, name(ordinal), metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue // the StatefulSet starts it from the current template
		}
		if err != nil {
			return replaced, err
		}
		if pod.Labels[revisionLabel] == current {
			continue
		}
		err = p.Wait(ctx, "the other replicas of the secret store before "+pod.Name+" is replaced", func(ctx context.Context) (bool, string, error) {
			var notReady []string
			for other := range replicas {
				if other == ordinal {
					continue
				}
				o, err := pods.Get(ctx, name(other), metav1.GetOptions{})
				if err != nil && !apierrors.IsNotFound(err) {
					return false, "", err
				}
				if err != nil || o.DeletionTimestamp != nil || !podIsReady(o) {
					notReady = append(notReady, name(other))
				}
			}
			return len(notReady) == 0, "not ready: " + strings.Join(notReady, ", "), nil
		})
		if err != nil {
			return replaced, fmt.Errorf("%s runs an earlier pod template and was not replaced: %w", pod.Name, err)
		}
		uid := pod.UID
		if err := pods.Delete(ctx, pod.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); err != nil && !apierrors.IsNotFound(err) {
			return replaced, fmt.Errorf("replace %s: %w", pod.Name, err)
		}
		err = p.Wait(ctx, "the secret store's pod "+pod.Name+" to be ready from the current template", func(ctx context.Context) (bool, string, error) {
			again, err := pods.Get(ctx, pod.Name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				return false, "not started again yet", nil
			}
			if err != nil {
				return false, "", err
			}
			switch {
			case again.UID == uid || again.DeletionTimestamp != nil:
				return false, "still stopping", nil
			case again.Labels[revisionLabel] != current:
				return false, "started from the template " + again.Labels[revisionLabel], nil
			case !podIsReady(again):
				return false, "not ready", nil
			}
			return true, "ready", nil
		})
		if err != nil {
			return replaced, fmt.Errorf("%s was replaced and did not become ready; the pods not yet replaced were left unchanged: %w", pod.Name, err)
		}
		replaced = append(replaced, pod.Name)
	}
	return replaced, nil
}

func podIsReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// DeployerToken logs the deployer into OpenBao with Kubernetes auth, using a
// short-lived token of service account officina-system/officina-bootloader.
func DeployerToken(ctx context.Context, kube kubernetes.Interface, c *openbao.Client) (string, error) {
	exp := int64(600)
	tr, err := kube.CoreV1().ServiceAccounts(SystemNamespace).CreateToken(ctx, deployerRole,
		&authv1.TokenRequest{Spec: authv1.TokenRequestSpec{ExpirationSeconds: &exp}}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("service account token: %w", err)
	}
	return c.LoginKubernetes(ctx, deployerRole, tr.Status.Token)
}

// KeycloakDBValues returns new passwords of the identity provider's two
// database login roles; they are written to OpenBao only when missing.
func KeycloakDBValues() (map[string]string, error) {
	a, err := randomString(32)
	if err != nil {
		return nil, err
	}
	b, err := randomString(32)
	if err != nil {
		return nil, err
	}
	return map[string]string{"keycloak_a": a, "keycloak_b": b}, nil
}

// WaitWorkloadsReady waits until every Deployment and StatefulSet in the
// namespaces has all its replicas ready. A namespace that does not exist is
// skipped (a release this run does not install).
func WaitWorkloadsReady(ctx context.Context, kube kubernetes.Interface, namespaces []string, p Poller) error {
	return p.Wait(ctx, "stage-3 releases", func(ctx context.Context) (bool, string, error) {
		var notReady []string
		for _, ns := range namespaces {
			if _, err := kube.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); apierrors.IsNotFound(err) {
				continue
			}
			ds, err := kube.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				return false, "", err
			}
			for _, d := range ds.Items {
				if !deploymentReady(d) {
					notReady = append(notReady, ns+"/"+d.Name)
				}
			}
			ss, err := kube.AppsV1().StatefulSets(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				return false, "", err
			}
			for _, s := range ss.Items {
				want := int32(1)
				if s.Spec.Replicas != nil {
					want = *s.Spec.Replicas
				}
				if s.Status.ReadyReplicas < want {
					notReady = append(notReady, ns+"/"+s.Name)
				}
			}
		}
		sort.Strings(notReady)
		return len(notReady) == 0, "not ready: " + strings.Join(notReady, ", "), nil
	})
}

func deploymentReady(d appsv1.Deployment) bool {
	want := int32(1)
	if d.Spec.Replicas != nil {
		want = *d.Spec.Replicas
	}
	return d.Status.ReadyReplicas >= want
}

// LabHTTPClient trusts the system roots and the lab CA (the gateway's
// certificates are issued by it).
func LabHTTPClient(caPEM []byte) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the CA certificate is not PEM")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: tr, Timeout: 2 * time.Minute}, nil
}

// HarborAdminPassword reads Harbor's admin password from the Secret the
// deployer created; it is used only to configure Harbor and never logged.
func HarborAdminPassword(ctx context.Context, kube kubernetes.Interface) (string, error) {
	s, err := kube.CoreV1().Secrets(HarborNamespace).Get(ctx, HarborAdminSecret, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("read Secret %s/%s: %w", HarborNamespace, HarborAdminSecret, err)
	}
	v := string(s.Data[HarborAdminPasswordKey])
	if v == "" {
		return "", fmt.Errorf("the Secret %s/%s holds no password", HarborNamespace, HarborAdminSecret)
	}
	return v, nil
}

// SigningKeyPublished reports whether the platform signing public key is
// published (the mirror was signed by an earlier run).
func SigningKeyPublished(ctx context.Context, kube kubernetes.Interface) (string, error) {
	cm, err := kube.CoreV1().ConfigMaps(SystemNamespace).Get(ctx, openbao.SigningKeyConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return cm.Data[openbao.SigningKeyField], nil
}
