// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMountedCephConfiguration(t *testing.T) {
	input := "c=10.0.0.3:6789,a=10.0.0.1:6789,b=10.0.0.2:3300"
	conf, err := MonitorConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conf, "v2:10.0.0.1:3300") || strings.Contains(conf, "6789") || !strings.Contains(conf, "auth_client_required = cephx") {
		t.Fatal("unsafe monitor config")
	}
	for _, raw := range []string{"", "a=10.0.0.1:6789", "a=10.0.0.1:6789,a=10.0.0.2:6789,c=10.0.0.3:6789", "a=10.0.0.1:6789,b=10.0.0.1:6789,c=10.0.0.3:6789", "a=10.0.0.1:9999,b=10.0.0.2:6789,c=10.0.0.3:6789", "a=localhost:6789,b=10.0.0.2:6789,c=10.0.0.3:6789", "a=127.0.0.1:6789,b=10.0.0.2:6789,c=10.0.0.3:6789", "a=10.0.0.1:6789\nkey=x,b=10.0.0.2:6789,c=10.0.0.3:6789"} {
		if _, err := MonitorConfig(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	root := t.TempDir()
	key := filepath.Join(root, "projected-key")
	mon := filepath.Join(root, "projected-mon")
	work := filepath.Join(root, "private")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mon, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	configPath, keyPath, err := PrepareMounts(mon, key, work)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configPath, keyPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("mode: %v %v", info, err)
		}
	}
	if err := os.WriteFile(key, []byte("bad\n[client.admin]\nkey = injected"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PrepareMounts(mon, key, work); err == nil || strings.Contains(err.Error(), "injected") {
		t.Fatal("invalid secret accepted or leaked")
	}
}
func TestSelfInstall(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "source")
	dst := filepath.Join(root, "binary")
	if err := os.WriteFile(src, []byte("synthetic executable"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InstallBinary(src, dst, 1024); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dst)
	if err != nil || info.Mode().Perm() != 0555 {
		t.Fatalf("mode: %v %v", info, err)
	}
	if err := InstallBinary(src, dst, 1024); err == nil {
		t.Fatal("overwrote existing binary")
	}
	if err := InstallBinary(src, filepath.Join(root, "small"), 1); err == nil {
		t.Fatal("exceeded bound")
	}
	if _, err := os.Stat(filepath.Join(root, "small")); !os.IsNotExist(err) {
		t.Fatal("left partial executable")
	}
}
