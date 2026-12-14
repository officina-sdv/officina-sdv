// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// The object store's CA bundle: the cluster CA, which signs the API server
// that serves the service-account issuer's discovery document and keys.
const (
	// IssuerCABundleSecret is the Secret the object store names as its
	// gateway's CA bundle (objectStore.issuerCABundleSecret of the
	// object-store chart).
	IssuerCABundleSecret = "rgw-issuer-ca" //nolint:gosec // a Secret name, not a credential
	issuerCANamespace    = "rook-ceph"
	issuerCAKey          = "cabundle"
	rootCAConfigMap      = "kube-root-ca.crt"
)

// EnsureIssuerCABundle writes the cluster CA (kube-system/kube-root-ca.crt,
// the CA the storage job takes the issuer's thumbprint from) and the lab CA
// (which the identity provider's certificate chains to) into the object
// store's CA bundle Secret, creating rook-ceph when the GitOps engine has not
// created it yet, and updating the Secret when either CA changed. The
// gateway uses the bundle in place of its own trusted certificates. It
// reports whether it wrote anything. The bundle holds certificates only.
//
// A running gateway keeps the bundle it loaded, so when the bundle was
// written, the gateway pods are deleted: their Deployment, owned by the
// storage operator, starts new pods that load it. Before the object store
// exists there are none.
func EnsureIssuerCABundle(ctx context.Context, kube kubernetes.Interface, labCA []byte) (bool, error) {
	changed, err := writeIssuerCABundle(ctx, kube, labCA)
	if err != nil || !changed {
		return changed, err
	}
	return true, restartGateways(ctx, kube)
}

// gatewayPodLabel selects the object store's gateway pods.
const gatewayPodLabel = "app=rook-ceph-rgw"

// restartGateways deletes the gateway pods of rook-ceph, one request each.
func restartGateways(ctx context.Context, kube kubernetes.Interface) error {
	pods := kube.CoreV1().Pods(issuerCANamespace)
	list, err := pods.List(ctx, metav1.ListOptions{LabelSelector: gatewayPodLabel})
	if err != nil {
		return fmt.Errorf("list the object store's gateway pods: %w", err)
	}
	for _, p := range list.Items {
		if err := pods.Delete(ctx, p.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("restart gateway pod %s/%s: %w", issuerCANamespace, p.Name, err)
		}
	}
	return nil
}

func writeIssuerCABundle(ctx context.Context, kube kubernetes.Interface, labCA []byte) (bool, error) {
	cm, err := kube.CoreV1().ConfigMaps("kube-system").Get(ctx, rootCAConfigMap, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("read the cluster CA (kube-system/%s): %w", rootCAConfigMap, err)
	}
	cluster := []byte(cm.Data["ca.crt"])
	if len(bytes.TrimSpace(cluster)) == 0 {
		return false, errors.New("kube-system/" + rootCAConfigMap + " holds no ca.crt")
	}
	if len(bytes.TrimSpace(labCA)) == 0 {
		return false, errors.New("no lab CA for the object store's CA bundle")
	}
	ca := append(withNewline(cluster), withNewline(labCA)...)
	if _, err := kube.CoreV1().Namespaces().Get(ctx, issuerCANamespace, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: issuerCANamespace}}
		if _, err := kube.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{FieldManager: FieldManager}); err != nil && !apierrors.IsAlreadyExists(err) {
			return false, fmt.Errorf("create namespace %s: %w", issuerCANamespace, err)
		}
	} else if err != nil {
		return false, fmt.Errorf("read namespace %s: %w", issuerCANamespace, err)
	}
	secrets := kube.CoreV1().Secrets(issuerCANamespace)
	cur, err := secrets.Get(ctx, IssuerCABundleSecret, metav1.GetOptions{})
	switch {
	case err == nil && bytes.Equal(cur.Data[issuerCAKey], ca):
		return false, nil
	case err == nil:
		cur.Data = map[string][]byte{issuerCAKey: ca}
		if _, err := secrets.Update(ctx, cur, metav1.UpdateOptions{FieldManager: FieldManager}); err != nil {
			return false, fmt.Errorf("update Secret %s/%s: %w", issuerCANamespace, IssuerCABundleSecret, err)
		}
		return true, nil
	case !apierrors.IsNotFound(err):
		return false, fmt.Errorf("read Secret %s/%s: %w", issuerCANamespace, IssuerCABundleSecret, err)
	}
	_, err = secrets.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: IssuerCABundleSecret, Namespace: issuerCANamespace,
			Labels: map[string]string{"officina-sdv.github.io/installed-by": FieldManager},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{issuerCAKey: ca},
	}, metav1.CreateOptions{FieldManager: FieldManager})
	if err != nil {
		return false, fmt.Errorf("create Secret %s/%s: %w", issuerCANamespace, IssuerCABundleSecret, err)
	}
	return true, nil
}

// withNewline returns a copy of b that ends with a newline.
func withNewline(b []byte) []byte {
	out := bytes.Clone(b)
	if !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	return out
}
