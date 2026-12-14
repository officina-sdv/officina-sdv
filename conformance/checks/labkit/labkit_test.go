// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

const repoRoot = "../../.."

func TestRepositoryFiles(t *testing.T) {
	b, err := LoadBootstrapExceptions(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	anyDigest := "sha256:" + strings.Repeat("1", 64)
	if !b.AllowsUnsigned("kube-system", "docker.io/rancher/klipper-helm", anyDigest) || b.AllowsUnsigned("default", "docker.io/rancher/klipper-helm", anyDigest) {
		t.Error("signature exceptions not applied per namespace")
	}
	// The secret store is an exception only at the digest the lock pins.
	lk, err := LoadLock(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	locked := ""
	for _, c := range lk.Components {
		if c.Name == "openbao-image" {
			locked = c.Digest
		}
	}
	const bao = "quay.io/openbao/openbao"
	if locked == "" || !b.AllowsUnsigned("openbao", bao, locked) {
		t.Errorf("the secret store's image at the locked digest %q is not an exception", locked)
	}
	if b.AllowsUnsigned("openbao", bao, anyDigest) || b.AllowsUnsigned("openbao", bao, "") || b.AllowsUnsigned("default", bao, locked) {
		t.Error("the secret store's image is an exception at another digest, without a digest or in another namespace")
	}
	if ps := b.PodSecurityFor("kube-system"); ps == nil || ps.Level != "privileged" || len(ps.Components) == 0 {
		t.Errorf("kube-system exception = %+v", ps)
	}
	if b.PodSecurityFor("default") != nil {
		t.Error("default has no Pod Security exception")
	}
	v, err := LoadVulnerabilityExceptions(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	today := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	if !v.Covers("CVE-2021-36159", "image-scan-fixture", today) || v.Covers("CVE-2021-36159", "harbor-core", today) {
		t.Error("vulnerability exceptions not applied per component")
	}
	if v.Covers("CVE-2021-36159", "image-scan-fixture", today.AddDate(5, 0, 0)) {
		t.Error("an expired exception still covers its finding")
	}
	l, err := LoadLock(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	e := l.Components[0]
	for _, c := range l.Components {
		if c.Kind == "image" {
			e = c
			break
		}
	}
	if got := l.ImageByDigest(e.Digest); got == nil || got.Name != e.Name {
		t.Errorf("ImageByDigest(%s) = %+v", e.Digest, got)
	}
}

func TestImageHelpers(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	cases := map[string]string{
		"harbor.lab1.example.org/officina-mirror/coredns@" + d: "harbor.lab1.example.org/officina-mirror/coredns",
		"docker.io/library/busybox:1.36":                       "docker.io/library/busybox",
		"registry:5000/x/y:tag@" + d:                           "registry:5000/x/y",
		"registry:5000/x/y":                                    "registry:5000/x/y",
	}
	for in, want := range cases {
		if got := Repository(in); got != want {
			t.Errorf("Repository(%s) = %s, want %s", in, got, want)
		}
	}
	if Digest("docker-pullable://x@"+d) != d || Digest("x:latest") != "" {
		t.Error("Digest does not extract the digest")
	}
	if Host("192.0.2.11:2222") != "192.0.2.11" || Host("192.0.2.11") != "192.0.2.11" {
		t.Error("Host does not strip the port")
	}
}

func TestLabConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "lab.yaml")
	if err := os.WriteFile(cfgPath, []byte("lab: {name: lab1, dnsZone: lab1.example.org}\ningress: {address: 192.0.2.10}\nservers:\n  - {hostname: node1, address: 192.0.2.11}\ncertificateAuthority: {certificate: /etc/officina/ca.crt}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadLabConfig(&checks.Env{Lab: checks.Lab{ConfigPath: cfgPath}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Path("/etc/officina/ca.crt") != filepath.Join(dir, "ca.crt") || c.Path("/other") != "/other" {
		t.Error("Path does not map the configuration mount")
	}
	if !reflect.DeepEqual(c.ServerAddresses(), []string{"192.0.2.11"}) || c.RetentionDays() != 1095 {
		t.Errorf("config = %+v", c)
	}
	if _, err := c.CAPool(); err == nil {
		t.Error("CAPool read a missing file")
	}
	var ue *checks.UnreachableError
	if _, err := LoadLabConfig(&checks.Env{}); !errors.As(err, &ue) {
		t.Errorf("no configuration: %v", err)
	}
}

func TestContainerDeployer(t *testing.T) {
	d := &ContainerDeployer{Image: "registry/officina-bootloader@sha256:1", ConfigDir: "/lab", StateDir: "/state",
		Exec: func(ctx context.Context, _ string, _ ...string) *exec.Cmd { return exec.CommandContext(ctx, "false") }}
	argv := d.Argv([]string{"plan", "--output", "json"})
	want := []string{"podman", "run", "--rm", "-i", "-v", "/lab:/etc/officina:ro", "-v", "/lab/secrets:/run/secrets/officina:ro",
		"-v", "/state:/var/lib/officina-bootloader", "--tmpfs", "/run/officina:rw,noexec,nosuid,size=16m",
		"-e", "OFFICINA_DEPLOYER_IMAGE=registry/officina-bootloader@sha256:1", "registry/officina-bootloader@sha256:1", "plan", "--output", "json"}
	if !reflect.DeepEqual(argv, want) {
		t.Errorf("argv =\n%v\nwant\n%v", argv, want)
	}
	res, err := d.Run(context.Background(), []string{"versions"}, nil)
	if err != nil || res.ExitCode != 1 {
		t.Errorf("result %+v, err %v; want exit 1", res, err)
	}
	d.Exec = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/nonexistent/engine")
	}
	var ue *checks.UnreachableError
	if _, err := d.Run(context.Background(), nil, nil); !errors.As(err, &ue) {
		t.Errorf("missing engine: %v, want unreachable", err)
	}
	if _, err := NewDeployer(&checks.Env{}); !errors.As(err, &ue) {
		t.Errorf("NewDeployer without image: %v", err)
	}
	dep, err := NewDeployer(&checks.Env{Lab: checks.Lab{ConfigPath: "/x/lab/lab.yaml"}, Options: map[string]string{OptionDeployerImage: "img@sha256:1"}})
	if err != nil || dep.(*ContainerDeployer).StateDir != "/x/state" {
		t.Errorf("deployer %+v, err %v", dep, err)
	}
	d.Exec = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "echo one; echo two >&2; printf three; exit 6")
	}
	var lines []string
	res, err = d.RunStream(context.Background(), nil, nil, func(l string) { lines = append(lines, l) })
	if err != nil || res.ExitCode != 6 || string(res.Stdout) != "one\nthree" || len(lines) != 2 {
		t.Errorf("stream result %+v, lines %q, err %v", res, lines, err)
	}
	if !reflect.DeepEqual(OperatorArgs(&checks.Env{}), []string{"--operator", "conformance"}) {
		t.Error("default operator")
	}
}

func TestS3Client(t *testing.T) {
	var seen []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Has("versions"):
			_, _ = w.Write([]byte(`<ListVersionsResult><IsTruncated>false</IsTruncated>
<Version><Key>records/lab1/a.json</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest><LastModified>2026-11-01T10:00:00Z</LastModified></Version>
<DeleteMarker><Key>smoke/x</Key><VersionId>m1</VersionId><IsLatest>true</IsLatest><LastModified>2026-11-01T10:00:00Z</LastModified></DeleteMarker>
</ListVersionsResult>`))
		case r.Method == http.MethodGet && q.Has("versioning"):
			_, _ = w.Write([]byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`))
		case r.Method == http.MethodGet && q.Has("object-lock"):
			_, _ = w.Write([]byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1095</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
		case r.Method == http.MethodDelete && q.Get("versionId") == "":
			w.Header().Set("x-amz-delete-marker", "true")
			w.Header().Set("x-amz-version-id", "m2")
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
		case r.Method == http.MethodPut && q.Has("retention"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
		case r.Method == http.MethodPut:
			w.Header().Set("x-amz-version-id", "v9")
		case r.Method == http.MethodGet:
			w.Header().Set("x-amz-object-lock-retain-until-date", "2029-11-01T00:00:00Z")
			_, _ = w.Write([]byte("body"))
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c := &S3{Endpoint: srv.URL, Creds: Credentials{AccessKeyID: "AK", SecretAccessKey: "SK", SessionToken: "ST"}}
	vs, err := c.ListVersions(ctx, EvidenceBucket, "records/lab1/")
	if err != nil || len(vs) != 2 || !vs[1].DeleteMarker || vs[0].VersionID != "v1" {
		t.Fatalf("versions %+v, err %v", vs, err)
	}
	if NewestRecordKey("lab1", vs) != "records/lab1/a.json" {
		t.Error("NewestRecordKey")
	}
	if s, err := c.BucketVersioning(ctx, EvidenceBucket); err != nil || s != "Enabled" {
		t.Errorf("versioning %q, err %v", s, err)
	}
	if l, err := c.ObjectLockConfiguration(ctx, EvidenceBucket); err != nil || l != (ObjectLock{"Enabled", "COMPLIANCE", 1095}) {
		t.Errorf("lock %+v, err %v", l, err)
	}
	if m, err := c.Delete(ctx, EvidenceBucket, "smoke/x", "", false); err != nil || m != "m2" {
		t.Errorf("marker %q, err %v", m, err)
	}
	_, err = c.Delete(ctx, EvidenceBucket, "smoke/x", "v1", true)
	if e, ok := Refused(err); !ok || e.Code != "AccessDenied" || e.Status != 403 {
		t.Errorf("version delete: %v, want AccessDenied", err)
	}
	if err := c.PutRetention(ctx, EvidenceBucket, "smoke/x", "v1", "COMPLIANCE", time.Now()); err == nil {
		t.Error("retention refusal not reported")
	}
	if v, err := c.Put(ctx, EvidenceBucket, "smoke/x", []byte("x"), LockHeaders(time.Now())); err != nil || v != "v9" {
		t.Errorf("put %q, err %v", v, err)
	}
	if o, err := c.Get(ctx, EvidenceBucket, "smoke/x", "v1"); err != nil || string(o.Body) != "body" || o.RetainUntil == "" {
		t.Errorf("get %+v, err %v", o, err)
	}
	last := seen[len(seen)-1]
	if !strings.HasPrefix(last.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AK/") || last.Header.Get("X-Amz-Security-Token") != "ST" {
		t.Errorf("request not signed: %v", last.Header)
	}
	if !strings.Contains(last.Header.Get("Authorization"), "SignedHeaders=host;x-amz-checksum-mode;x-amz-content-sha256;x-amz-date;x-amz-security-token") {
		t.Errorf("signed headers: %s", last.Header.Get("Authorization"))
	}
	var ue *checks.UnreachableError
	if _, err := (&S3{Endpoint: "http://127.0.0.1:1"}).ListKeys(ctx, "b", ""); !errors.As(err, &ue) {
		t.Errorf("unreachable store: %v", err)
	}
}

func TestAssumeRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("WebIdentityToken") != "good" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`))
			return
		}
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>AK</AccessKeyId><SecretAccessKey>SK</SecretAccessKey><SessionToken>ST</SessionToken><Expiration>2026-11-01T13:00:00Z</Expiration>
</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	defer srv.Close()
	c, err := AssumeRoleWithWebIdentity(context.Background(), nil, srv.URL, "worm-probe", "good", 15*time.Minute)
	if err != nil || c.AccessKeyID != "AK" || c.Expiration.IsZero() {
		t.Errorf("credentials %+v, err %v", c, err)
	}
	_, err = AssumeRoleWithWebIdentity(context.Background(), nil, srv.URL, "worm-probe", "bad", 15*time.Minute)
	if _, ok := Refused(err); !ok || strings.Contains(err.Error(), "bad") {
		t.Errorf("refused assume: %v", err)
	}
	// The security token service's error code is inside <Error>; the
	// refusal names it, so that a run shows why a role was refused.
	if e, ok := Refused(err); !ok || e.Code != "AccessDenied" || !strings.Contains(err.Error(), "AccessDenied") {
		t.Errorf("refusal without its code: %v", err)
	}
	if _, err := AssumeRoleWithWebIdentity(context.Background(), nil, srv.URL, "x", "good", 2*time.Hour); err == nil {
		t.Error("a lifetime over one hour was requested")
	}
}

// The probe role may delete and overwrite in the write-once buckets, so its
// sessions stay short: no more than fifteen minutes are ever requested, and
// a request for more never reaches the token service.
func TestProbeRoleSessionsAreShort(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		asked = append(asked, r.Form.Get("RoleArn")+" "+r.Form.Get("DurationSeconds"))
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>AK</AccessKeyId><SecretAccessKey>SK</SecretAccessKey><SessionToken>ST</SessionToken><Expiration>2026-11-01T13:00:00Z</Expiration>
</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	defer srv.Close()
	ctx := context.Background()
	for _, d := range []time.Duration{15*time.Minute + time.Second, time.Hour} {
		if _, err := AssumeRoleWithWebIdentity(ctx, nil, srv.URL, "worm-probe", "good", d); err == nil {
			t.Errorf("a probe session of %s was requested", d)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("a refused request reached the token service: %v", asked)
	}
	if _, err := AssumeRoleWithWebIdentity(ctx, nil, srv.URL, "worm-probe", "good", 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := AssumeRoleWithWebIdentity(ctx, nil, srv.URL, "export-reader", "good", time.Hour); err != nil {
		t.Fatal(err)
	}
	want := []string{"arn:aws:iam:::role/worm-probe 900", "arn:aws:iam:::role/export-reader 3600"}
	if !slices.Equal(asked, want) {
		t.Errorf("requests %v, want %v", asked, want)
	}
}

func TestProblemsReport(t *testing.T) {
	var p Problems
	if p.Report(nil).Verdict != checks.Pass {
		t.Error("no problem must pass")
	}
	p.Addf("bad %d", 1)
	if r := p.Report(map[string]any{"x": 1}); r.Verdict != checks.Fail || r.Observations[0] != "bad 1" {
		t.Errorf("report %+v", r)
	}
}
