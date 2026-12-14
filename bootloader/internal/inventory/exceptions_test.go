// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package inventory_test

import (
	"context"
	"testing"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// upstream returns "<source>:<version>@<digest>" of a locked image, as the
// stage-2 and stage-3 charts reference it.
func upstream(t *testing.T, l *lock.Lock, name string) string {
	t.Helper()
	c, ok := l.Component(name)
	if !ok {
		t.Fatalf("the lock has no %s", name)
	}
	return c.Source + ":" + c.Version + "@" + c.Digest
}

// The images that run before signed-image admission exists (the bootstrap
// exception list of the repository) are not unsigned deviations in their own
// namespace, whether the lock flags their chart or the image; the same image
// in another namespace, and a locked image the list does not name, still
// need a signature.
func TestBootstrapExceptionListImagesAreNotUnsigned(t *testing.T) {
	l, err := lock.Load("../../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := lock.LoadBootstrapExceptions("../../../charts/officina-sdv/bootstrap-exceptions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	certManager := upstream(t, l, "cert-manager-controller")
	harborCore := upstream(t, l, "harbor-core")
	bao := upstream(t, l, "openbao-image")
	ceph := upstream(t, l, "ceph")
	kube := fake.NewClientset(
		pod("cert-manager", "cert-manager-0", map[string][2]string{"controller": {certManager, certManager}}),
		pod("harbor", "harbor-core-0", map[string][2]string{"core": {harborCore, harborCore}}),
		pod("openbao", "openbao-0", map[string][2]string{"openbao": {bao, bao}}),
		// The same exception image outside its namespace.
		pod("default", "stray-cert-manager", map[string][2]string{"controller": {certManager, certManager}}),
		// A locked image the list does not name, upstream in a listed namespace.
		pod("harbor", "stray-ceph", map[string][2]string{"ceph": {ceph, ceph}}),
	)
	m, err := inventory.Build(context.Background(), inventory.Input{
		Lock: l, DNSZone: zone, Identity: verifiedIdentity(t), DeployerVersion: revision,
		Signatures: signatures{}, Kube: kube, Exceptions: ex,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"cert-manager-0", "harbor-core-0", "openbao-0"} {
		if d := devsOf(m, p); len(d) != 0 {
			t.Errorf("bootstrap exception %s reported as deviation: %+v", p, d)
		}
	}
	for _, p := range []string{"stray-cert-manager", "stray-ceph"} {
		if !deviation(m, p, inventory.ReasonUnsigned) {
			t.Errorf("pod %s: no unsigned deviation in %+v", p, m.Deviations)
		}
	}
}
