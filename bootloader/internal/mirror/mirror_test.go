// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// today is the fixed date of every run in this file.
var today = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

// recordingRegistry is an in-process OCI registry that records the
// Authorization header and the method of every request.
type recordingRegistry struct {
	*httptest.Server
	mu       sync.Mutex
	requests []*http.Request
}

func newRegistry(t *testing.T) *recordingRegistry {
	t.Helper()
	r := &recordingRegistry{}
	h := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.requests = append(r.requests, req.Clone(context.Background()))
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *recordingRegistry) host() string { return strings.TrimPrefix(r.URL, "http://") }

// pushes returns the requests that upload content (blobs or manifests).
func (r *recordingRegistry) pushes() []*http.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*http.Request
	for _, q := range r.requests {
		if q.Method == http.MethodPut || q.Method == http.MethodPost || q.Method == http.MethodPatch {
			out = append(out, q)
		}
	}
	return out
}

// fakeHarbor is the scan and robot-account side of Harbor.
type fakeHarbor struct {
	mu          sync.Mutex
	robots      []time.Duration
	scans       []string
	reportCalls int
	// pending is the number of report calls answered "Running" before "Success".
	pending  int
	findings map[string][]mirror.Vulnerability // digest -> findings
}

func (h *fakeHarbor) CreateRobot(_ context.Context, project string, ttl time.Duration) (mirror.Robot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if project != lock.MirrorProject {
		return mirror.Robot{}, errors.New("robot for an unexpected project " + project)
	}
	h.robots = append(h.robots, ttl)
	return mirror.Robot{Name: "robot$officina-mirror+push", Secret: "robot-secret-value", ExpiresAt: today.Add(ttl)}, nil
}

func (h *fakeHarbor) Scan(_ context.Context, repository, digest string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.scans = append(h.scans, repository+"@"+digest)
	return nil
}

func (h *fakeHarbor) ScanReport(_ context.Context, _, digest string) (mirror.ScanReport, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reportCalls++
	if h.pending > 0 {
		h.pending--
		return mirror.ScanReport{Status: mirror.ScanRunning}, nil
	}
	return mirror.ScanReport{Status: mirror.ScanSuccess, Vulnerabilities: h.findings[digest]}, nil
}

// fakeSigner records signatures; signed holds references already signed.
type fakeSigner struct {
	mu     sync.Mutex
	signed map[string]bool
	calls  []string
	opts   []mirror.SignOptions
	// order records "sign" relative to the scan report calls of harbor.
	harbor      *fakeHarbor
	reportsSeen []int
}

func (s *fakeSigner) Sign(_ context.Context, ref string, o mirror.SignOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signed == nil {
		s.signed = map[string]bool{}
	}
	s.signed[ref] = true
	s.calls = append(s.calls, ref)
	s.opts = append(s.opts, o)
	if s.harbor != nil {
		s.harbor.mu.Lock()
		s.reportsSeen = append(s.reportsSeen, s.harbor.reportCalls)
		s.harbor.mu.Unlock()
	}
	return nil
}

func (s *fakeSigner) Signed(_ context.Context, ref string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signed[ref], nil
}

type fixture struct {
	upstream, harbor *recordingRegistry
	scan             *fakeHarbor
	signer           *fakeSigner
	comp             lock.Component
	digest           string
	opts             mirror.Options
}

// newFixture pushes one random image index upstream, tagged with its version,
// and locks it by its index digest.
func newFixture(t *testing.T, exceptions string) *fixture {
	t.Helper()
	f := &fixture{upstream: newRegistry(t), harbor: newRegistry(t), scan: &fakeHarbor{findings: map[string][]mirror.Vulnerability{}}}
	f.signer = &fakeSigner{harbor: f.scan}
	idx, err := random.Index(512, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	d, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}
	f.digest = d.String()
	tag, err := name.NewTag(f.upstream.host()+"/example/app:1.0.0", name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(tag, idx); err != nil {
		t.Fatal(err)
	}
	f.comp = lock.Component{Name: "example-app", Kind: lock.KindImage, Version: "1.0.0",
		Source: f.upstream.host() + "/example/app", Digest: f.digest, Licence: "Apache-2.0", Stage: "gitops"}
	exc, err := lock.ParseVulnerabilityExceptions([]byte(exceptions))
	if err != nil {
		t.Fatal(err)
	}
	f.opts = mirror.Options{
		Lock:         &lock.Lock{Components: []lock.Component{f.comp}},
		Exceptions:   exc,
		MirrorHost:   f.harbor.host(),
		Harbor:       f.scan,
		Signer:       f.signer,
		Now:          func() time.Time { return today },
		Insecure:     true,
		PollInterval: time.Millisecond,
	}
	return f
}

const noExceptions = `apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: VulnerabilityExceptions
exceptions: []
`

func exceptionFor(vuln, component, expires string) string {
	return `apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: VulnerabilityExceptions
exceptions:
  - vulnerability: ` + vuln + `
    components: [` + component + `]
    reason: The affected code path is not reachable in the lab.
    expires: "` + expires + `"
    approver: Officina SDV maintainers
`
}

func (f *fixture) mirrorRef() string {
	return f.harbor.host() + "/" + lock.MirrorProject + "/example/app@" + f.digest
}

func exitCode(t *testing.T, err error) int {
	t.Helper()
	var c interface{ ExitCode() int }
	if !errors.As(err, &c) {
		t.Fatalf("error %v carries no exit status", err)
	}
	return c.ExitCode()
}

func mirrorDigest(t *testing.T, ref string) v1.Hash {
	t.Helper()
	r, err := name.ParseReference(ref, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	desc, err := remote.Head(r)
	if err != nil {
		t.Fatalf("mirror %s: %v", ref, err)
	}
	return desc.Digest
}

func TestCopyKeepsIndexDigestAndSigns(t *testing.T) {
	f := newFixture(t, noExceptions)
	f.scan.pending = 3
	res, err := mirror.Promote(context.Background(), f.opts, f.comp)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if res.MirrorRef != f.mirrorRef() || !res.Copied || !res.Signed {
		t.Errorf("result: %+v", res)
	}
	if got := mirrorDigest(t, f.mirrorRef()); got.String() != f.digest {
		t.Errorf("mirror digest %s, locked %s", got, f.digest)
	}
	// The deployer waits for the scan before it signs.
	if len(f.scan.scans) != 1 || len(f.signer.reportsSeen) != 1 || f.signer.reportsSeen[0] != 4 {
		t.Errorf("scan before sign: scans %v, report calls seen at signing %v", f.scan.scans, f.signer.reportsSeen)
	}
	if len(f.signer.calls) != 1 || f.signer.calls[0] != f.mirrorRef() {
		t.Fatalf("signatures: %v", f.signer.calls)
	}
	if o := f.signer.opts[0]; o.Key != "openbao://officina-platform-signing" || !o.Recursive {
		t.Errorf("sign options: %+v", o)
	}
	// Pushes use a robot account that expires after one day.
	if len(f.scan.robots) != 1 || f.scan.robots[0] != 24*time.Hour {
		t.Errorf("robot accounts: %v", f.scan.robots)
	}
	pushes := f.harbor.pushes()
	if len(pushes) == 0 {
		t.Fatal("nothing pushed to the mirror")
	}
	for _, p := range pushes {
		user, pass, ok := p.BasicAuth()
		if !ok || user != "robot$officina-mirror+push" || pass != "robot-secret-value" {
			t.Errorf("%s %s pushed without the robot account", p.Method, p.URL.Path)
		}
	}
}

func TestDigestMismatchHasNoTagFallback(t *testing.T) {
	f := newFixture(t, noExceptions)
	f.comp.Digest = "sha256:" + strings.Repeat("0", 64)
	f.opts.Lock = &lock.Lock{Components: []lock.Component{f.comp}}
	_, err := mirror.Promote(context.Background(), f.opts, f.comp)
	if err == nil {
		t.Fatal("a digest that the source does not hold was accepted")
	}
	if exitCode(t, err) != 8 || !strings.Contains(err.Error(), "example-app") {
		t.Errorf("error %v: want exit 8 naming example-app", err)
	}
	if len(f.harbor.pushes()) != 0 || len(f.signer.calls) != 0 {
		t.Errorf("fell back to the tag: %d pushes, signatures %v", len(f.harbor.pushes()), f.signer.calls)
	}
}

func TestScanGate(t *testing.T) {
	critical := []mirror.Vulnerability{{ID: "CVE-2026-20001", Severity: "Critical", Package: "libexample"}}
	cases := []struct {
		name       string
		exceptions string
		findings   []mirror.Vulnerability
		pass       bool
	}{
		{"critical not excepted", noExceptions, critical, false},
		{"critical with expired exception", exceptionFor("CVE-2026-20001", "example-app", "2026-10-29"), critical, false},
		{"critical excepted for another component", exceptionFor("CVE-2026-20001", "other", "2026-12-01"), critical, false},
		{"critical with unexpired exception", exceptionFor("CVE-2026-20001", "example-app", "2026-12-01"), critical, true},
		{"high only", noExceptions, []mirror.Vulnerability{{ID: "CVE-2026-20002", Severity: "High", Package: "libexample"}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, c.exceptions)
			f.scan.findings[f.digest] = c.findings
			_, err := mirror.Promote(context.Background(), f.opts, f.comp)
			if c.pass {
				if err != nil {
					t.Fatalf("promote: %v", err)
				}
				if len(f.signer.calls) != 1 {
					t.Errorf("signatures: %v", f.signer.calls)
				}
				return
			}
			if err == nil {
				t.Fatal("an unexcepted critical finding passed the gate")
			}
			if exitCode(t, err) != 8 || !strings.Contains(err.Error(), "CVE-2026-20001") {
				t.Errorf("error %v: want exit 8 naming the finding", err)
			}
			if len(f.signer.calls) != 0 {
				t.Errorf("image signed despite the finding: %v", f.signer.calls)
			}
		})
	}
}

func TestRepromotionRunsTheGate(t *testing.T) {
	f := newFixture(t, noExceptions)
	ctx := context.Background()
	if _, err := mirror.Promote(ctx, f.opts, f.comp); err != nil {
		t.Fatalf("first promotion: %v", err)
	}
	pushed := len(f.harbor.pushes())

	// Already present, scanned and signed: no copy, no new signature.
	res, err := mirror.Promote(ctx, f.opts, f.comp)
	if err != nil {
		t.Fatalf("re-promotion: %v", err)
	}
	if res.Copied || res.Signed || len(f.harbor.pushes()) != pushed || len(f.signer.calls) != 1 {
		t.Errorf("re-promotion copied or signed again: %+v, pushes %d→%d, signatures %v",
			res, pushed, len(f.harbor.pushes()), f.signer.calls)
	}

	// A new critical finding in the latest report refuses the digest.
	f.scan.findings[f.digest] = []mirror.Vulnerability{{ID: "CVE-2026-30003", Severity: "Critical", Package: "libnew"}}
	reports := f.scan.reportCalls
	_, err = mirror.Promote(ctx, f.opts, f.comp)
	if err == nil {
		t.Fatal("re-promotion ignored a new critical finding")
	}
	if exitCode(t, err) != 8 || !strings.Contains(err.Error(), f.digest) || !strings.Contains(err.Error(), "CVE-2026-30003") {
		t.Errorf("error %v: want exit 8 naming the digest and the finding", err)
	}
	if f.scan.reportCalls == reports {
		t.Error("re-promotion did not read the latest scan report")
	}

	// A re-sign of the signed digest runs the gate first.
	resign := f.opts
	resign.Resign = true
	if _, err := mirror.Promote(ctx, resign, f.comp); err == nil || len(f.signer.calls) != 1 {
		t.Errorf("re-sign passed the gate or signed: %v, signatures %v", err, f.signer.calls)
	}

	// Once an unexpired exception lists the finding, the gate passes again.
	exc, err := lock.ParseVulnerabilityExceptions([]byte(exceptionFor("CVE-2026-30003", "example-app", "2026-12-01")))
	if err != nil {
		t.Fatal(err)
	}
	f.opts.Exceptions = exc
	if _, err := mirror.Promote(ctx, f.opts, f.comp); err != nil {
		t.Errorf("gate with exception: %v", err)
	}
	resign.Exceptions = exc
	if _, err := mirror.Promote(ctx, resign, f.comp); err != nil || len(f.signer.calls) != 2 {
		t.Errorf("re-sign with exception: %v, signatures %v", err, f.signer.calls)
	}
}

func TestPromoteAllStopsBeforeUse(t *testing.T) {
	f := newFixture(t, noExceptions)
	f.scan.findings[f.digest] = []mirror.Vulnerability{{ID: "CVE-2026-20001", Severity: "Critical", Package: "libexample"}}
	res, err := mirror.PromoteAll(context.Background(), f.opts)
	if err == nil || exitCode(t, err) != 8 {
		t.Fatalf("promote all: %v", err)
	}
	for _, r := range res {
		if r.Component == "example-app" && r.Signed {
			t.Errorf("refused image reported as usable: %+v", r)
		}
	}
}
