// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"maps"
	"testing"
)

// The storage job signs its requests as the object store's administration
// user. The object gateway serves each administrative API only to a caller
// that holds the capability of that API: buckets, users and their keys,
// roles, identity providers, and the inline policy of a user. Without the
// last one the gateway refuses to write or read the audit collector's
// policy, and the job can never finish. smoke.sts lists the users through
// the metadata API, which needs read on metadata; nothing writes metadata.
// The user holds exactly these capabilities and no other, so the key the
// job reads opens nothing else.
func TestGatewayAdministrationUserCapabilities(t *testing.T) {
	want := map[string]string{
		"bucket":        "*",
		"user":          "*",
		"roles":         "*",
		"oidc-provider": "*",
		"user-policy":   "*",
		"metadata":      "read",
	}
	user := named(renderApplications(t, nil)["object-store"], "CephObjectStoreUser", "officina-rgw-admin")
	if user == nil {
		t.Fatal("the object store renders no administration user")
	}
	got := map[string]string{}
	for k, v := range anyMap(dig(user, "spec", "capabilities")) {
		got[k], _ = v.(string)
	}
	if !maps.Equal(got, want) {
		t.Errorf("the administration user's capabilities are %v, want exactly %v", got, want)
	}
}
