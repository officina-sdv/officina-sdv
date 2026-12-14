// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	lockFixture       = "testdata/lock.yaml"
	exceptionsFixture = "testdata/exceptions.yaml"
	testDate          = "2026-10-30"

	cleanHex    = "1111111111111111111111111111111111111111111111111111111111111111"
	exceptedHex = "2222222222222222222222222222222222222222222222222222222222222222"
	expiredHex  = "3333333333333333333333333333333333333333333333333333333333333333"
	chartHex    = "4444444444444444444444444444444444444444444444444444444444444444"
)

// stubSource is a fake scanner. It logs its arguments, fails for digests with
// a fail-<hex> file, and prints <hex>.json (or an empty report) otherwise.
const stubSource = `package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	dir := os.Getenv("PRESCAN_STUB_DIR")
	f, _ := os.OpenFile(filepath.Join(dir, "calls.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	fmt.Fprintln(f, strings.Join(os.Args[1:], " "))
	f.Close()
	ref := os.Args[len(os.Args)-1]
	_, hex, _ := strings.Cut(ref, "@sha256:")
	if _, err := os.Stat(filepath.Join(dir, "fail-"+hex)); err == nil {
		fmt.Fprintln(os.Stderr, "scan failed: registry timeout")
		os.Exit(3)
	}
	data, err := os.ReadFile(filepath.Join(dir, hex+".json"))
	if err != nil {
		data = []byte("{\"Results\":[]}")
	}
	os.Stdout.Write(data)
}
`

type stub struct {
	bin string
	dir string
}

func buildStub(t *testing.T, name string) stub {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module stub\n\ngo 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(stubSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	bin := filepath.Join(binDir, name)
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go tool not found: %v", err)
	}
	cmd := exec.Command(goBin, "build", "-o", bin, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build stub: %v\n%s", err, out)
	}
	dir := t.TempDir()
	t.Setenv("PRESCAN_STUB_DIR", dir)
	return stub{bin: bin, dir: dir}
}

func (s stub) report(t *testing.T, hex string, vulns ...[2]string) {
	t.Helper()
	type vuln struct {
		VulnerabilityID string `json:"VulnerabilityID"`
		Severity        string `json:"Severity"`
		PkgName         string `json:"PkgName"`
	}
	var vs []vuln
	for _, v := range vulns {
		vs = append(vs, vuln{VulnerabilityID: v[0], Severity: v[1], PkgName: "libexample"})
	}
	doc := map[string]any{"Results": []map[string]any{{"Target": "image", "Vulnerabilities": vs}}}
	data, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(s.dir, hex+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s stub) fail(t *testing.T, hex string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "fail-"+hex), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s stub) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, "calls.log"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func runPrescan(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	getenv := func(k string) string { return env[k] }
	code := run(args, getenv, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func baseArgs(s stub, extra ...string) []string {
	return append([]string{"--lock", lockFixture, "--exceptions", exceptionsFixture, "--scanner", s.bin, "--date", testDate}, extra...)
}

func TestRefusedInCI(t *testing.T) {
	s := buildStub(t, "scanner")
	code, _, stderr := runPrescan(t, map[string]string{"CI": "true"}, baseArgs(s)...)
	if code == 0 {
		t.Fatal("prescan ran with CI=true")
	}
	if !strings.Contains(stderr, "CI=true") {
		t.Errorf("refusal does not name CI=true: %q", stderr)
	}
	if c := s.calls(t); len(c) != 0 {
		t.Errorf("scanner called %d times in CI", len(c))
	}
}

func TestScansEveryImageByDigest(t *testing.T) {
	s := buildStub(t, "scanner")
	code, stdout, stderr := runPrescan(t, nil, baseArgs(s)...)
	if code != 0 {
		t.Fatalf("exit %d with no findings\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	calls := s.calls(t)
	if len(calls) != 3 {
		t.Fatalf("scanner calls: got %d, want 3 (one per image): %v", len(calls), calls)
	}
	for _, hex := range []string{cleanHex, exceptedHex, expiredHex} {
		found := false
		for _, c := range calls {
			if strings.HasSuffix(c, "@sha256:"+hex) {
				found = true
				if !strings.HasPrefix(c, "image ") || !strings.Contains(c, "--format json") || !strings.Contains(c, "--severity CRITICAL") {
					t.Errorf("unexpected scanner arguments: %q", c)
				}
			}
		}
		if !found {
			t.Errorf("digest %s not scanned by digest", hex[:8])
		}
	}
	for _, c := range calls {
		if strings.Contains(c, chartHex) {
			t.Errorf("chart entry scanned: %q", c)
		}
		ref := c[strings.LastIndex(c, " ")+1:]
		repo, _, _ := strings.Cut(ref, "@")
		if strings.Contains(repo[strings.LastIndex(repo, "/")+1:], ":") {
			t.Errorf("image scanned by tag: %q", ref)
		}
	}
}

func TestExceptedFindingPasses(t *testing.T) {
	s := buildStub(t, "scanner")
	s.report(t, exceptedHex, [2]string{"CVE-2026-10001", "CRITICAL"})
	code, stdout, stderr := runPrescan(t, nil, baseArgs(s)...)
	if code != 0 {
		t.Fatalf("exit %d for an excepted finding\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "CVE-2026-10001") || !strings.Contains(stdout, "excepted-image") {
		t.Errorf("finding not listed: %s", stdout)
	}
}

func TestExpiredExceptionDoesNotCover(t *testing.T) {
	s := buildStub(t, "scanner")
	s.report(t, expiredHex, [2]string{"CVE-2026-10002", "CRITICAL"})
	code, stdout, _ := runPrescan(t, nil, baseArgs(s, "--output", "json")...)
	if code != 1 {
		t.Fatalf("exit %d, want 1 for a finding under an expired exception", code)
	}
	r := decode(t, stdout)
	if len(r.Findings) != 1 || r.Findings[0].Excepted {
		t.Fatalf("findings: %+v", r.Findings)
	}
}

func TestUnexceptedFindingFails(t *testing.T) {
	s := buildStub(t, "scanner")
	// The exception for CVE-2026-10001 names another component, so it does not cover clean-image.
	s.report(t, cleanHex, [2]string{"CVE-2026-10001", "CRITICAL"}, [2]string{"CVE-2026-20000", "HIGH"})
	code, stdout, _ := runPrescan(t, nil, baseArgs(s)...)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stdout, "clean-image") || !strings.Contains(stdout, "CVE-2026-10001") {
		t.Errorf("finding not named: %s", stdout)
	}
	if strings.Contains(stdout, "CVE-2026-20000") {
		t.Errorf("non-critical finding listed: %s", stdout)
	}
}

type result struct {
	Findings []struct {
		Image         string `json:"image"`
		Digest        string `json:"digest"`
		Vulnerability string `json:"vulnerability"`
		Excepted      bool   `json:"excepted"`
	} `json:"findings"`
	Errors []struct {
		Image  string `json:"image"`
		Digest string `json:"digest"`
		Error  string `json:"error"`
	} `json:"errors"`
	Pass bool `json:"pass"`
}

func decode(t *testing.T, s string) result {
	t.Helper()
	var r result
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatalf("JSON output: %v\n%s", err, s)
	}
	return r
}

func TestJSONOutput(t *testing.T) {
	s := buildStub(t, "scanner")
	s.report(t, exceptedHex, [2]string{"CVE-2026-10001", "CRITICAL"})
	s.report(t, cleanHex, [2]string{"GHSA-abcd-efgh-ijkl", "CRITICAL"})
	code, stdout, _ := runPrescan(t, nil, baseArgs(s, "--output", "json")...)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	r := decode(t, stdout)
	if r.Pass {
		t.Error("pass true with an uncovered finding")
	}
	got := map[string]bool{}
	for _, f := range r.Findings {
		if f.Image == "" || !strings.HasPrefix(f.Digest, "sha256:") {
			t.Errorf("incomplete finding: %+v", f)
		}
		got[f.Vulnerability] = f.Excepted
	}
	if ex, ok := got["CVE-2026-10001"]; !ok || !ex {
		t.Errorf("CVE-2026-10001 should be listed as excepted: %+v", r.Findings)
	}
	if ex, ok := got["GHSA-abcd-efgh-ijkl"]; !ok || ex {
		t.Errorf("GHSA finding should be listed as not excepted: %+v", r.Findings)
	}
}

func TestScannerFailureIsError(t *testing.T) {
	s := buildStub(t, "scanner")
	s.fail(t, cleanHex)
	code, stdout, stderr := runPrescan(t, nil, baseArgs(s, "--output", "json")...)
	if code == 0 {
		t.Fatal("scanner failure passed")
	}
	r := decode(t, stdout)
	if r.Pass || len(r.Errors) != 1 || r.Errors[0].Image != "clean-image" || r.Errors[0].Digest != "sha256:"+cleanHex {
		t.Fatalf("errors: %+v (stderr %s)", r.Errors, stderr)
	}
	code, stdout, _ = runPrescan(t, nil, baseArgs(s)...)
	if code == 0 || !strings.Contains(stdout+stderr, "clean-image") {
		t.Fatalf("text output does not name the failing image (exit %d): %s", code, stdout)
	}
}

func TestScannerFromLock(t *testing.T) {
	s := buildStub(t, "trivy")
	t.Setenv("PATH", filepath.Dir(s.bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	code, stdout, stderr := runPrescan(t, nil, "--lock", lockFixture, "--exceptions", exceptionsFixture, "--date", testDate)
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if len(s.calls(t)) != 3 {
		t.Fatalf("scanner from the lock not used")
	}

	// A lock without the scanner entry is refused.
	noScanner := filepath.Join(t.TempDir(), "lock.yaml")
	data, err := os.ReadFile(lockFixture)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := string(data[:bytes.Index(data, []byte("  - name: trivy"))])
	if err := os.WriteFile(noScanner, []byte(trimmed), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runPrescan(t, nil, "--lock", noScanner, "--exceptions", exceptionsFixture, "--date", testDate)
	if code == 0 || !strings.Contains(stderr, "trivy") {
		t.Fatalf("lock without the scanner accepted (exit %d): %s", code, stderr)
	}
}

func TestInvalidInputsAreRefused(t *testing.T) {
	s := buildStub(t, "scanner")
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("apiVersion: x\nkind: ComponentLock\ncomponents: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runPrescan(t, nil, "--lock", bad, "--exceptions", exceptionsFixture, "--scanner", s.bin, "--date", testDate); code == 0 {
		t.Error("invalid lock accepted")
	}
	if code, _, _ := runPrescan(t, nil, "--lock", lockFixture, "--exceptions", bad, "--scanner", s.bin, "--date", testDate); code == 0 {
		t.Error("invalid exceptions accepted")
	}
	if code, _, _ := runPrescan(t, nil, "--exceptions", exceptionsFixture, "--scanner", s.bin); code == 0 {
		t.Error("missing --lock accepted")
	}
}
