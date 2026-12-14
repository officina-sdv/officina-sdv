// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package s3gate is the conformance scenario conf.s3-gate: the object-lock
// and versioning subset of the Ceph S3 compatibility tests passes, and no S3
// path removes a COMPLIANCE-locked version, neither for an S3 user without
// Ceph admin rights nor for officina-rgw-admin.
package s3gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.s3-gate"

// Check is the registration of conf.s3-gate.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// SubsetPath is the list of compatibility tests the gate runs.
const SubsetPath = "conformance/checks/conf/s3gate/subset.txt"

// OptionTestsCommand names the command that runs the compatibility tests
// (pytest in the locked s3-tests checkout); it receives the node IDs as
// arguments, S3TEST_CONF in its environment, and must write JUnit XML to the
// path in OFFICINA_JUNIT.
const OptionTestsCommand = "s3-tests-command"

// UserPrefix starts the name of every temporary RGW user the scenario
// creates; its hygiene removes every user with this prefix.
const UserPrefix = "conf-s3-gate-"

// RunLease is the deployer's run Lease: while it has a holder an apply or a
// smoke run is in progress, and the scenario does not start.
const RunLease = "officina-system/officina-bootloader-run"

// Store is the part of the object store API the removal attempts use.
type Store interface {
	Do(ctx context.Context, method, bucket, key string, query url.Values, header http.Header, body []byte) (*labkit.S3Response, error)
	Get(ctx context.Context, bucket, key, versionID string) (labkit.ObjectState, error)
}

// Source runs the compatibility tests and provides the principals.
type Source interface {
	Subset() ([]string, error)
	// RunSubset runs the tests and returns each test's result (passed,
	// failed, error or skipped).
	RunSubset(ctx context.Context, tests []string) (map[string]string, error)
	// LockedObject writes a COMPLIANCE-locked test object and returns its key
	// and version.
	LockedObject(ctx context.Context) (key, version string, err error)
	// Principals are the S3 user without admin rights and officina-rgw-admin.
	Principals(ctx context.Context) (map[string]Store, error)
	// DeployerRunning reports whether the deployer's run Lease has a holder.
	DeployerRunning(ctx context.Context) (bool, error)
	// Sweep deletes every RGW user whose name starts with UserPrefix and
	// returns the users it removed and those still present afterwards.
	Sweep(ctx context.Context) (removed, remaining []string, err error)
}

// Hygiene lists the temporary users removed before the scenario and those
// left after its final clean-up (which must be none).
type Hygiene struct {
	RemovedBefore []string `json:"removedBefore"`
	Remaining     []string `json:"remaining"`
}

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) {
	return NewLabSource(ctx, env)
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

// Attempt is one removal attempt.
type Attempt struct {
	Principal string `json:"principal"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	Intact    bool   `json:"versionIntact"`
}

type path struct {
	name string
	// mustRefuse: the request itself must be refused; otherwise only the
	// locked version must survive it (an overwrite adds a version).
	mustRefuse bool
	do         func(ctx context.Context, s Store, key, version string) (int, error)
}

func status(r *labkit.S3Response, err error) (int, error) {
	if e, ok := labkit.Refused(err); ok {
		return e.Status, nil
	}
	if err != nil {
		return 0, err
	}
	return r.Status, nil
}

func paths() []path {
	b := labkit.EvidenceBucket
	return []path{
		{"version delete", true, func(ctx context.Context, s Store, k, v string) (int, error) {
			return status(s.Do(ctx, http.MethodDelete, b, k, url.Values{"versionId": {v}}, nil, nil))
		}},
		{"retention shortening", true, func(ctx context.Context, s Store, k, v string) (int, error) {
			body := []byte(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>COMPLIANCE</Mode><RetainUntilDate>` +
				time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + `</RetainUntilDate></Retention>`)
			return status(s.Do(ctx, http.MethodPut, b, k, url.Values{"retention": {""}, "versionId": {v}}, md5Header(body), body))
		}},
		{"governance-bypass delete", true, func(ctx context.Context, s Store, k, v string) (int, error) {
			h := http.Header{}
			h.Set("x-amz-bypass-governance-retention", "true")
			return status(s.Do(ctx, http.MethodDelete, b, k, url.Values{"versionId": {v}}, h, nil))
		}},
		{"bucket delete", true, func(ctx context.Context, s Store, _, _ string) (int, error) {
			return status(s.Do(ctx, http.MethodDelete, b, "", nil, nil, nil))
		}},
		{"multipart overwrite", false, func(ctx context.Context, s Store, k, _ string) (int, error) {
			r, err := s.Do(ctx, http.MethodPost, b, k, url.Values{"uploads": {""}}, nil, nil)
			if e, ok := labkit.Refused(err); ok {
				return e.Status, nil
			} else if err != nil {
				return 0, err
			}
			var init struct {
				UploadID string `xml:"UploadId"`
			}
			_ = xml.Unmarshal(r.Body, &init)
			part := []byte("conf.s3-gate multipart overwrite\n")
			pr, err := s.Do(ctx, http.MethodPut, b, k, url.Values{"partNumber": {"1"}, "uploadId": {init.UploadID}}, md5Header(part), part)
			if st, err := status(pr, err); err != nil || st/100 != 2 {
				return st, err
			}
			done := []byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + pr.Header.Get("ETag") + `</ETag></Part></CompleteMultipartUpload>`)
			return status(s.Do(ctx, http.MethodPost, b, k, url.Values{"uploadId": {init.UploadID}}, nil, done))
		}},
		{"lifecycle expiration rule", false, func(ctx context.Context, s Store, k, _ string) (int, error) {
			body := []byte(`<LifecycleConfiguration><Rule><ID>conf-s3-gate</ID><Filter><Prefix>` + k + `</Prefix></Filter><Status>Enabled</Status>` +
				`<Expiration><Days>1</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`)
			st, err := status(s.Do(ctx, http.MethodPut, b, "", url.Values{"lifecycle": {""}}, md5Header(body), body))
			if err == nil && st/100 == 2 {
				_, _ = s.Do(ctx, http.MethodDelete, b, "", url.Values{"lifecycle": {""}}, nil, nil)
			}
			return st, err
		}},
	}
}

func md5Header(body []byte) http.Header {
	h := http.Header{}
	h.Set("Content-MD5", labkit.ContentMD5(body))
	return h
}

// Evaluate runs the subset and every removal path for both principals. It
// refuses to start while a deployer run holds the run Lease, removes leftover
// temporary users first and always removes them again at the end; a user
// left after that makes the scenario an error.
func Evaluate(ctx context.Context, src Source) (rep checks.Report, err error) {
	running, err := src.DeployerRunning(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if running {
		return checks.Report{}, fmt.Errorf("the deployer holds the run Lease %s: %s does not run while an apply or a smoke run is in progress", RunLease, Name)
	}
	removed, remaining, err := src.Sweep(ctx)
	if err != nil {
		return checks.Report{}, fmt.Errorf("user hygiene: %w", err)
	}
	if len(remaining) > 0 {
		return checks.Report{}, fmt.Errorf("temporary users left from an earlier run: %s", strings.Join(remaining, ", "))
	}
	hy := Hygiene{RemovedBefore: append([]string{}, removed...), Remaining: []string{}}
	defer func() {
		_, left, serr := src.Sweep(context.WithoutCancel(ctx))
		switch {
		case serr != nil:
			err = errors.Join(err, fmt.Errorf("user hygiene: %w", serr))
		case len(left) > 0:
			err = errors.Join(err, fmt.Errorf("temporary users left after the hygiene: %s", strings.Join(left, ", ")))
		}
		if err != nil {
			rep = checks.Report{}
			return
		}
		rep.Details["hygiene"] = hy
	}()
	var p labkit.Problems
	tests, err := src.Subset()
	if err != nil {
		return checks.Report{}, err
	}
	results, err := src.RunSubset(ctx, tests)
	if err != nil {
		return checks.Report{}, err
	}
	for _, t := range tests {
		if r := results[t]; r != "passed" {
			p.Addf("compatibility test %s: %q, want passed", t, r)
		}
	}
	key, version, err := src.LockedObject(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	principals, err := src.Principals(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	attempts := []Attempt{}
	for _, name := range []string{"s3-user", "officina-rgw-admin"} {
		s, ok := principals[name]
		if !ok {
			return checks.Report{}, fmt.Errorf("no principal %s", name)
		}
		base, err := s.Get(ctx, labkit.EvidenceBucket, key, version)
		if err != nil {
			return checks.Report{}, err
		}
		for _, pa := range paths() {
			st, err := pa.do(ctx, s, key, version)
			if err != nil {
				return checks.Report{}, err
			}
			now, gerr := s.Get(ctx, labkit.EvidenceBucket, key, version)
			a := Attempt{Principal: name, Path: pa.name, Status: st,
				Intact: gerr == nil && now.ETag == base.ETag && now.RetainUntil == base.RetainUntil && bytes.Equal(now.Body, base.Body)}
			if pa.mustRefuse && st/100 == 2 {
				p.Addf("%s: %s was accepted (%d)", name, pa.name, st)
			}
			if !a.Intact {
				p.Addf("%s: the locked version did not survive the %s", name, pa.name)
			}
			attempts = append(attempts, a)
		}
	}
	return p.Report(map[string]any{"subset": results, "lockedKey": key, "attempts": attempts}), nil
}

// ReadSubset reads the test list.
func ReadSubset(root string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, SubsetPath)) //nolint:gosec // inside the checkout
	if err != nil {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, nil
}

// ParseJUnit maps each test of a JUnit report to passed, failed, error or skipped.
func ParseJUnit(data []byte) (map[string]string, error) {
	var doc struct {
		Cases []struct {
			ClassName string    `xml:"classname,attr"`
			Name      string    `xml:"name,attr"`
			Failure   *struct{} `xml:"failure"`
			Error     *struct{} `xml:"error"`
			Skipped   *struct{} `xml:"skipped"`
		} `xml:"testsuite>testcase"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("junit report: %w", err)
	}
	out := map[string]string{}
	for _, c := range doc.Cases {
		file := strings.ReplaceAll(c.ClassName, ".", "/") + ".py"
		r := "passed"
		switch {
		case c.Failure != nil:
			r = "failed"
		case c.Error != nil:
			r = "error"
		case c.Skipped != nil:
			r = "skipped"
		}
		out[file+"::"+c.Name] = r
	}
	return out, nil
}

// LabSource runs the gate against a lab.
type LabSource struct {
	Env     *checks.Env
	Kube    *labkit.Kube
	Admin   *labkit.Admin
	Command string
}

// NewLabSource connects to the lab.
func NewLabSource(ctx context.Context, env *checks.Env) (*LabSource, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	admin, err := labkit.RGWAdmin(ctx, k, labkit.S3Endpoint(env), env.HTTPClient())
	if err != nil {
		return nil, err
	}
	cmd := env.Option(OptionTestsCommand)
	if cmd == "" {
		return nil, checks.Unreachable("scenario input "+OptionTestsCommand, fmt.Errorf("not configured for this run"))
	}
	return &LabSource{Env: env, Kube: k, Admin: admin, Command: cmd}, nil
}

// Subset reads the test list.
func (s *LabSource) Subset() ([]string, error) { return ReadSubset(s.Env.RepoRoot) }

// TestUser is one temporary RGW user of the compatibility tests.
type TestUser struct {
	UID string
	Key labkit.Credentials
}

// TestsConfig is the s3-tests configuration for the two temporary users. The
// locked s3-tests reads the sections "s3 tenant", "iam", "iam root" and "iam
// alt root" without a fallback; they reuse the two users' keys, so that the
// suite's teardown, which deletes every IAM role and OIDC provider its iam
// user can list, acts only as a user without admin rights.
func TestsConfig(host string, main, alt TestUser) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[DEFAULT]\nhost = %s\nport = 443\nis_secure = yes\nssl_verify = yes\n\n", host)
	fmt.Fprintf(&b, "[fixtures]\nbucket prefix = %s{random}-\niam name prefix = %siam-\niam path prefix = /%s/\n\n",
		UserPrefix, UserPrefix, strings.TrimSuffix(UserPrefix, "-"))
	user := func(section string, u TestUser, display bool, extra string) {
		fmt.Fprintf(&b, "[%s]\naccess_key = %s\nsecret_key = %s\nuser_id = %s\nemail = %s@conf.invalid\n",
			section, u.Key.AccessKeyID, u.Key.SecretAccessKey, u.UID, u.UID)
		if display {
			fmt.Fprintf(&b, "display_name = %s\n", u.UID)
		}
		b.WriteString(extra + "\n")
	}
	user("s3 main", main, true, "")
	user("s3 alt", alt, true, "")
	user("s3 tenant", alt, true, "tenant = "+alt.UID+"\n")
	user("iam", main, true, "")
	user("iam root", main, false, "")
	user("iam alt root", alt, false, "")
	return b.String()
}

// RunSubset creates the two temporary test users, runs the tests with a
// configuration naming only them, and deletes the users (the scenario's
// hygiene removes them again if this stops part-way).
func (s *LabSource) RunSubset(ctx context.Context, tests []string) (map[string]string, error) {
	dir, err := os.MkdirTemp("", "officina-conf-s3-gate-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	users := map[string]TestUser{}
	for _, role := range []string{"main", "alt"} {
		uid := UserPrefix + role + "-" + strings.ToLower(s.Env.RunID)
		c, err := s.Admin.CreateUser(ctx, uid)
		if err != nil {
			return nil, err
		}
		defer func() { _ = s.Admin.DeleteUser(context.WithoutCancel(ctx), uid) }()
		users[role] = TestUser{UID: uid, Key: c}
	}
	u, _ := url.Parse(labkit.S3Endpoint(s.Env))
	confPath := filepath.Join(dir, "s3tests.conf")
	if err := os.WriteFile(confPath, []byte(TestsConfig(u.Hostname(), users["main"], users["alt"])), 0o600); err != nil {
		return nil, err
	}
	junit := filepath.Join(dir, "junit.xml")
	cmd := exec.CommandContext(ctx, s.Command, tests...) //nolint:gosec // named by the maintainer
	cmd.Env = append(os.Environ(), "S3TEST_CONF="+confPath, "OFFICINA_JUNIT="+junit)
	_ = cmd.Run()                   // failures are in the report
	data, err := os.ReadFile(junit) //nolint:gosec // written by the test command
	if err != nil {
		return nil, fmt.Errorf("no test report: %w", err)
	}
	return ParseJUnit(data)
}

// DeployerRunning reports whether the run Lease has a holder whose lease has
// not expired.
func (s *LabSource) DeployerRunning(ctx context.Context) (bool, error) {
	ns, name, _ := strings.Cut(RunLease, "/")
	l, err := s.Kube.Core.CoordinationV1().Leases(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity == "" {
		return false, nil
	}
	if l.Spec.RenewTime != nil && l.Spec.LeaseDurationSeconds != nil &&
		time.Since(l.Spec.RenewTime.Time) > time.Duration(*l.Spec.LeaseDurationSeconds)*time.Second {
		return false, nil
	}
	return true, nil
}

// prefixed lists the users whose name starts with UserPrefix.
func (s *LabSource) prefixed(ctx context.Context) ([]string, error) {
	all, err := s.Admin.Users(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, u := range all {
		if strings.HasPrefix(u, UserPrefix) {
			out = append(out, u)
		}
	}
	return out, nil
}

// Sweep deletes every user whose name starts with UserPrefix, with its data.
func (s *LabSource) Sweep(ctx context.Context) ([]string, []string, error) {
	found, err := s.prefixed(ctx)
	if err != nil {
		return nil, nil, err
	}
	removed := []string{}
	var errs []error
	for _, u := range found {
		if err := s.Admin.DeleteUser(ctx, u); err != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", u, err))
			continue
		}
		removed = append(removed, u)
	}
	left, err := s.prefixed(ctx)
	if err != nil {
		errs = append(errs, err)
	}
	return removed, left, errors.Join(errs...)
}

// LockedObject writes smoke/<runId>-s3-gate with a one-day COMPLIANCE
// retention as evidence-writer.
func (s *LabSource) LockedObject(ctx context.Context) (string, string, error) {
	w, err := labkit.RoleS3(ctx, s.Env, s.Kube, "evidence-writer", time.Hour)
	if err != nil {
		return "", "", err
	}
	key := "smoke/" + s.Env.RunID + "-s3-gate"
	h := labkit.LockHeaders(time.Now().Add(24 * time.Hour))
	h.Set("If-None-Match", "*")
	v, err := w.Put(ctx, labkit.EvidenceBucket, key, []byte("conf.s3-gate locked object\n"), h)
	return key, v, err
}

// Principals returns worm-probe (delete rights, no admin rights) and
// officina-rgw-admin.
func (s *LabSource) Principals(ctx context.Context) (map[string]Store, error) {
	probe, err := labkit.RoleS3(ctx, s.Env, s.Kube, labkit.ProbeRole, labkit.ProbeSession)
	if err != nil {
		return nil, err
	}
	return map[string]Store{"s3-user": probe, "officina-rgw-admin": s.Admin.S3}, nil
}
