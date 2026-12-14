// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
)

// The run renews its certificate while its clients, and the programs it
// started, read the certificate files. A renewal replaces each file as a
// whole: a reader never sees a file that is cut short or half written, and
// one that opened a file before the renewal still reads the earlier one
// completely. The files keep their names and mode, and nothing else is left
// in the run directory.
func TestRenewalReplacesTheCredentialFilesWhole(t *testing.T) {
	srv := &signingServer{Fake: &remotetest.Fake{}, t: t, ca: newClientCA(t)}
	req := request(t, srv)
	ctx := context.Background()
	first, err := identity.ClientCertificate(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{first.KeyFile, first.CertFile, first.CAFile, first.Kubeconfig}
	before := map[string][]byte{}
	open := map[string]*os.File{}
	for _, p := range paths {
		data, err := os.ReadFile(p) //nolint:gosec // the test's own run directory
		if err != nil {
			t.Fatal(err)
		}
		before[p] = data
		f, err := os.Open(p) //nolint:gosec // the test's own run directory
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		open[p] = f
	}

	renewed, err := identity.ClientCertificate(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.KeyFile != first.KeyFile || renewed.CertFile != first.CertFile || renewed.Kubeconfig != first.Kubeconfig {
		t.Errorf("the renewed credential moved: %+v, first %+v", renewed, first)
	}
	for _, p := range paths {
		held, err := io.ReadAll(open[p])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(held, before[p]) {
			t.Errorf("%s: a reader that opened it before the renewal read %d bytes that are not the %d of the earlier file", p, len(held), len(before[p]))
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", p, info.Mode().Perm())
		}
	}
	for _, p := range []string{first.KeyFile, first.CertFile} {
		now, err := os.ReadFile(p) //nolint:gosec // the test's own run directory
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(now, before[p]) {
			t.Errorf("%s was not renewed", p)
		}
	}
	entries, err := os.ReadDir(req.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(paths) {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("the run directory holds %v, want only the %d credential files", names, len(paths))
	}
}
