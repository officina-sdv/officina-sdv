// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import "testing"

// The object gateway trusts the CA bundle the deployer writes (the cluster
// CA), so that the STS can fetch the service-account issuer's keys from the
// API server over TLS.
func TestObjectGatewayTrustsTheIssuerCA(t *testing.T) {
	docs, ok := renderApplications(t, nil)["object-store"]
	if !ok {
		t.Fatal("no Application object-store")
	}
	store := named(docs, "CephObjectStore", "officina")
	if store == nil {
		t.Fatal("no CephObjectStore officina")
	}
	if ref := dig(store, "spec", "gateway", "caBundleRef"); ref != "rgw-issuer-ca" {
		t.Errorf("gateway caBundleRef %v, want rgw-issuer-ca", ref)
	}
}
