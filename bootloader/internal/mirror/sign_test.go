// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// fakeCosign writes a cosign stand-in that records its arguments, its
// secret-store environment and its registry configuration, and fails verify
// for references containing "unsigned".
func fakeCosign(t *testing.T) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls")
	bin = filepath.Join(dir, "cosign")
	script := "#!/bin/sh\n" +
		"echo \"$* VAULT_ADDR=$VAULT_ADDR VAULT_TOKEN=$VAULT_TOKEN\" >> " + log + "\n" +
		"cat \"$DOCKER_CONFIG/config.json\" >> " + log + "; echo >> " + log + "\n" +
		"case \"$1 $*\" in verify*unsigned*) echo 'no signatures found' >&2; exit 10;; esac\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { //nolint:gosec // test script
		t.Fatal(err)
	}
	return bin, log
}

func TestCosignSigner(t *testing.T) {
	bin, log := fakeCosign(t)
	s := mirror.CosignSigner{
		Binary:        bin,
		OpenBaoAddr:   "https://openbao.openbao.svc:8200",
		Token:         func(context.Context) (string, error) { return "bootloader-token", nil },
		PublicKeyFile: "/run/officina/cosign.pub",
		Robot:         &mirror.Robot{Name: "robot$officina-mirror+run1", Secret: "s3cret"},
		WorkDir:       t.TempDir(),
	}
	ctx := context.Background()
	ref := "harbor.lab.example/officina-mirror/library/debian@sha256:aa"
	if err := s.Sign(ctx, ref, mirror.SignOptions{Key: mirror.SigningKeyURI, Recursive: true}); err != nil {
		t.Fatal(err)
	}
	ok, err := s.Signed(ctx, ref)
	if err != nil || !ok {
		t.Errorf("signed: %v %v", ok, err)
	}
	ok, err = s.Signed(ctx, "harbor.lab.example/officina-mirror/unsigned@sha256:bb")
	if err != nil || ok {
		t.Errorf("unsigned: %v %v", ok, err)
	}
	if err := s.Sign(ctx, ref, mirror.SignOptions{Key: "awskms://other"}); err == nil {
		t.Error("a key outside the secret store was accepted")
	}

	data, err := os.ReadFile(log) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	calls := string(data)
	for _, want := range []string{
		"sign --yes --key hashivault://officina-platform-signing --signing-config " + filepath.Join(s.WorkDir, "cosign-signing-config.json") +
			" --recursive " + ref,
		"VAULT_ADDR=https://openbao.openbao.svc:8200 VAULT_TOKEN=bootloader-token",
		"verify --key /run/officina/cosign.pub --insecure-ignore-tlog=true " + ref,
		`"harbor.lab.example"`,
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("cosign calls lack %q:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "sigstore.dev") {
		t.Error("a call names the public transparency log")
	}
	// The temporary registry configuration is removed.
	entries, _ := os.ReadDir(s.WorkDir)
	if len(entries) != 0 {
		t.Errorf("registry configuration left behind: %v", entries)
	}
}
