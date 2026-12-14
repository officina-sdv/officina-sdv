// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLock(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "components.lock.yaml")
	data := "apiVersion: platform.officina-sdv.github.io/v1alpha1\nkind: ComponentLock\ncomponents:\n" + body
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func entryYAML(name, version, source, digest string) string {
	return fmt.Sprintf("  - name: %s\n    kind: binary\n    version: %s\n    source: %s\n    digest: %s\n"+
		"    licence: Apache-2.0\n    stage: deployer\n", name, version, source, digest)
}

func TestReportsVersion(t *testing.T) {
	cases := []struct {
		out, v string
		want   bool
	}{
		{"OpenTofu v1.13.2\non linux_amd64", "1.13.2", true},
		{"golangci-lint has version 2.15.0 built with go1.27.3", "v2.15.0", true},
		{"yamllint 1.38.0", "1.38.0", true},
		{"yamllint 1.38.01", "1.38.0", false},
		{"yamllint 11.38.0", "1.38.0", false},
		{"ansible-lint 26.10.1 using ansible-core:2.21.5", "2.21.5", true},
		{"tool 1.2.3", "1.2.4", false},
		{"ansible-lint \x1b[1;36m26.10.1\x1b[0m using", "26.10.1", true},
	}
	for _, c := range cases {
		if got := reportsVersion(c.out, c.v); got != c.want {
			t.Errorf("reportsVersion(%q, %q) = %v", c.out, c.v, got)
		}
	}
}

func TestVerify(t *testing.T) {
	lock := writeLock(t, entryYAML("echo-tool", "1.2.3", "https://example.invalid/x", "sha256:"+strings.Repeat("0", 64)))
	var out, errb bytes.Buffer
	if rc := run([]string{"--verify", "echo-tool", "--lock", lock, "--", "echo", "echo-tool 1.2.3"}, &out, &errb); rc != 0 {
		t.Fatalf("matching version: exit %d: %s", rc, errb.String())
	}
	errb.Reset()
	if rc := run([]string{"--verify", "echo-tool", "--lock", lock, "--", "echo", "echo-tool 9.9.9"}, &out, &errb); rc != 1 {
		t.Fatalf("other version: exit %d", rc)
	}
	if !strings.Contains(errb.String(), "echo-tool") {
		t.Errorf("message does not name the tool: %s", errb.String())
	}
	errb.Reset()
	if rc := run([]string{"--verify", "missing", "--lock", lock, "--", "echo", "1.2.3"}, &out, &errb); rc != 1 ||
		!strings.Contains(errb.String(), "not in the component lock") {
		t.Fatalf("missing entry: exit %d: %s", rc, errb.String())
	}
	errb.Reset()
	if rc := run([]string{"--verify", "echo-tool", "--lock", filepath.Join(t.TempDir(), "none.yaml"), "--", "echo", "1.2.3"}, &out, &errb); rc != 1 {
		t.Fatalf("missing lock: exit %d", rc)
	}
	if rc := run([]string{"--verify", "echo-tool", "--lock", lock}, &out, &errb); rc != 2 {
		t.Fatalf("no command: exit %d", rc)
	}
}

func tarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: "dist/" + name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInstall(t *testing.T) {
	plain := []byte("#!/bin/sh\necho plain\n")
	archive := tarGz(t, "tofu", []byte("#!/bin/sh\necho tofu\n"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plain":
			_, _ = w.Write(plain)
		case "/tofu.tar.gz":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	lock := writeLock(t,
		entryYAML("plain", "1.0.0", srv.URL+"/plain", "sha256:"+sha256Hex(plain))+
			entryYAML("opentofu", "1.13.2", srv.URL+"/tofu.tar.gz", "sha256:"+sha256Hex(archive))+
			entryYAML("tampered", "1.0.0", srv.URL+"/plain", "sha256:"+strings.Repeat("a", 64)))
	bin := t.TempDir()
	var out, errb bytes.Buffer
	if rc := run([]string{"--install", "--bin", bin, "--lock", lock, "plain", "opentofu"}, &out, &errb); rc != 0 {
		t.Fatalf("install: exit %d: %s", rc, errb.String())
	}
	for name, want := range map[string]string{"plain": "echo plain", "tofu": "echo tofu"} {
		got, err := os.ReadFile(filepath.Join(bin, name))
		if err != nil || !strings.Contains(string(got), want) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	// The CI jobs name the tools before --bin.
	ciBin := t.TempDir()
	if rc := run([]string{"--install", "plain", "--bin", ciBin, "--lock", lock}, &out, &errb); rc != 0 {
		t.Fatalf("names before --bin: exit %d: %s", rc, errb.String())
	}
	if _, err := os.Stat(filepath.Join(ciBin, "plain")); err != nil {
		t.Errorf("names before --bin: %v", err)
	}
	errb.Reset()
	if rc := run([]string{"--install", "--bin", bin, "--lock", lock, "tampered"}, &out, &errb); rc != 1 ||
		!strings.Contains(errb.String(), "SHA-256") {
		t.Fatalf("tampered: exit %d: %s", rc, errb.String())
	}
	if _, err := os.Stat(filepath.Join(bin, "tampered")); err == nil {
		t.Error("tampered download was installed")
	}
}

func TestExtractMissingExecutable(t *testing.T) {
	if _, err := extract("x.tar.gz", tarGz(t, "other", []byte("x")), "tofu"); err == nil {
		t.Fatal("missing executable accepted")
	}
	if _, err := extract("x.zip", []byte("not a zip"), "tofu"); err == nil {
		t.Fatal("broken zip accepted")
	}
}

// A Python tool is installed with the interpreter named by --python, so the
// hashed requirements can be tried against the Python version of another host.
func TestInstallPythonInterpreter(t *testing.T) {
	root := t.TempDir()
	req := []byte("pytool==1.0.0 --hash=sha256:" + strings.Repeat("0", 64) + "\n")
	for p, data := range map[string][]byte{
		"ci/requirements/pytool.txt": req,
		"charts/officina-sdv/components.lock.yaml": []byte("components:\n" +
			entryYAML("pytool", "1.0.0", "ci/requirements/pytool.txt", "sha256:"+sha256Hex(req))),
	} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Stands in for `python -m venv <dir>`: the environment's pip records its
	// arguments and creates the tool's executable.
	python := filepath.Join(root, "fake-python")
	script := "#!/bin/sh\nmkdir -p \"$3/bin\"\n" +
		"printf '#!/bin/sh\\necho \"$@\" > \"%s/pip-args\"\\n: > \"%s/bin/pytool\"\\n' \"$3\" \"$3\" > \"$3/bin/pip\"\n" +
		"chmod +x \"$3/bin/pip\"\n"
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil { //nolint:gosec // test executable
		t.Fatal(err)
	}
	bin := filepath.Join(root, "tools", "bin")
	lock := filepath.Join(root, "charts", "officina-sdv", "components.lock.yaml")
	var out, errb bytes.Buffer
	if rc := run([]string{"--install", "pytool", "--python", python, "--bin", bin, "--lock", lock}, &out, &errb); rc != 0 {
		t.Fatalf("install: exit %d: %s", rc, errb.String())
	}
	args, err := os.ReadFile(filepath.Join(root, "tools", "venv-pytool", "pip-args"))
	if err != nil || !strings.Contains(string(args), "--require-hashes") {
		t.Fatalf("pip of the chosen interpreter did not run with --require-hashes: %q %v", args, err)
	}
	if _, err := os.Stat(filepath.Join(bin, "pytool")); err != nil {
		t.Errorf("executable not linked: %v", err)
	}
}
