// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package keycloak_test

import (
	"context"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/keycloak"
)

var manyLoginsBase = time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)

// Every stored login of a user since a time, across pages, not only the
// newest.
func TestLoginsSince(t *testing.T) {
	_, a, _ := connect(t)
	l, ok := a.(interface {
		LoginsSince(ctx context.Context, realm, userID string, since time.Time) ([]time.Time, error)
	})
	if !ok {
		t.Fatal("the admin client cannot list logins")
	}
	since := manyLoginsBase.Add(30 * time.Minute)
	got, err := l.LoginsSince(context.Background(), "officina", "id-7", since)
	if err != nil {
		t.Fatal(err)
	}
	// Logins at minutes 31 to 149 after the base are after since.
	if len(got) != 119 {
		t.Fatalf("%d logins since %v, want 119", len(got), since)
	}
	for _, at := range got {
		if !at.After(since) {
			t.Errorf("login %v is not after %v", at, since)
		}
	}
	var _ = keycloak.Connector{}
}
