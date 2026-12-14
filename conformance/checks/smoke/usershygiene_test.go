// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package smoke

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type fakeUsers struct {
	names   []string
	deleted []string
}

func (f *fakeUsers) Users(context.Context) ([]string, error) { return f.names, nil }
func (f *fakeUsers) DeleteUser(_ context.Context, name string) error {
	f.deleted = append(f.deleted, name)
	return nil
}

// The run hygiene removes the run's smoke users, and only those.
func TestKubeCleanerRemovesTheRunsSmokeUsers(t *testing.T) {
	u := &fakeUsers{names: []string{"smoke-officina-admin-01M6RUN", "smoke-officina-viewer-01M6RUN", "smoke-officina-admin-01M6OTHER"}}
	got, err := KubeCleaner{Users: u}.DeleteUsers(context.Background(), "01M6RUN")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"smoke-officina-admin-01M6RUN", "smoke-officina-viewer-01M6RUN"}
	if !slices.Equal(got, want) || !slices.Equal(u.deleted, want) {
		t.Errorf("removed %v (deleted %v), want %v", got, u.deleted, want)
	}
	if _, err := (KubeCleaner{}).DeleteUsers(context.Background(), "01M6RUN"); !errors.Is(err, ErrNotCreated) {
		t.Errorf("without the identity provider client: %v, want not created", err)
	}
}
