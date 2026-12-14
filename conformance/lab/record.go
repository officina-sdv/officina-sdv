// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

const (
	recordAPIVersion = "evidence.officina-sdv.github.io/v1alpha1"
	recordKind       = "ConformanceRun"

	// ModeVerify passes only if every selected check passes.
	ModeVerify = "verify"
	// ModeExpectRed passes only if every selected check fails or errors.
	ModeExpectRed = "expect-red"

	localLab = "local"
)

// Record is one ConformanceRun.
type Record struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	RunID      string `json:"runId"`
	Mode       string `json:"mode"`
	LabName    string `json:"labName,omitempty"`
	LabProfile string `json:"labProfile,omitempty"`
	LabTarget  string `json:"labTarget,omitempty"`
	// NotApplicable lists the selected checks that did not run because they
	// do not apply to the lab's profile or to an existing-cluster lab.
	NotApplicable          []checks.NotApplicableEntry `json:"notApplicable,omitempty"`
	GitRevision            string                      `json:"gitRevision"`
	DeployerDigest         string                      `json:"deployerDigest,omitempty"`
	ComponentsLockDigest   string                      `json:"componentsLockDigest,omitempty"`
	Runner                 RunnerInfo                  `json:"runner"`
	StartedAt              time.Time                   `json:"startedAt"`
	EndedAt                time.Time                   `json:"endedAt"`
	Verdict                string                      `json:"verdict"`
	Suites                 []SuiteResult               `json:"suites"`
	InstallEvidenceRecords []string                    `json:"installEvidenceRecords,omitempty"`
	Artefacts              []Artefact                  `json:"artefacts,omitempty"`
}

// RunnerInfo identifies the runner: an image by digest, or a binary by its
// build information.
type RunnerInfo struct {
	Image        string            `json:"image,omitempty"`
	Digest       string            `json:"digest,omitempty"`
	Binary       *BinaryInfo       `json:"binary,omitempty"`
	Operator     Operator          `json:"operator"`
	ToolVersions map[string]string `json:"toolVersions,omitempty"`
}

// BinaryInfo identifies a runner built from a clean checkout.
type BinaryInfo struct {
	GoVersion   string `json:"goVersion"`
	VCSRevision string `json:"vcsRevision"`
	VCSModified bool   `json:"vcsModified"`
	SHA256      string `json:"sha256"`
}

// Operator is who ran the runner.
type Operator struct {
	Username     string `json:"username"`
	Verified     bool   `json:"verified"`
	OSUser       string `json:"osUser,omitempty"`
	DeclaredName string `json:"declaredName,omitempty"`
}

// SuiteResult is the result of one suite of a run.
type SuiteResult struct {
	Suite   checks.Suite    `json:"suite"`
	Verdict string          `json:"verdict"`
	Checks  []checks.Result `json:"checks"`
}

// Artefact is a file stored next to the record.
type Artefact struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256"`
}

// Validate validates the record against the public schema.
func (r *Record) Validate() error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return schemas.ValidateJSON("conformance-run", data)
}

func (r *Record) lab() string {
	if r.LabName == "" {
		return localLab
	}
	return r.LabName
}

func buildSetting(bi *debug.BuildInfo, key string) string {
	for _, s := range bi.Settings {
		if s.Key == key {
			return s.Value
		}
	}
	return ""
}

// binaryFromBuildInfo identifies the running binary. A binary built from a
// modified checkout, or without version control information, is refused.
func binaryFromBuildInfo(bi *debug.BuildInfo, exe string) (*BinaryInfo, error) {
	if bi == nil {
		return nil, errors.New("no build information in the runner binary")
	}
	rev := buildSetting(bi, "vcs.revision")
	if len(rev) != 40 {
		return nil, errors.New("the runner binary carries no version control revision; build it from a git checkout")
	}
	if buildSetting(bi, "vcs.modified") != "false" {
		return nil, errors.New("the runner binary was built from a checkout with uncommitted changes")
	}
	data, err := os.ReadFile(exe) //nolint:gosec // the runner's own executable
	if err != nil {
		return nil, fmt.Errorf("read runner binary: %w", err)
	}
	sum := sha256.Sum256(data)
	return &BinaryInfo{GoVersion: bi.GoVersion, VCSRevision: rev, VCSModified: false, SHA256: hex.EncodeToString(sum[:])}, nil
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// checkClean refuses a run from a checkout with uncommitted changes, or with a
// binary built from another revision or from a modified tree.
func checkClean(repo string, bi *debug.BuildInfo) error {
	if bi == nil {
		return errors.New("no build information in the runner binary")
	}
	if buildSetting(bi, "vcs.modified") != "false" {
		return errors.New("the runner was built from a checkout with uncommitted changes; commit them first")
	}
	rev := buildSetting(bi, "vcs.revision")
	head, err := git(repo, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if rev != head {
		return fmt.Errorf("the runner was built from %s, the checkout is at %s", rev, head)
	}
	status, err := git(repo, "status", "--porcelain")
	if err != nil {
		return err
	}
	if status != "" {
		return errors.New("the checkout has uncommitted changes")
	}
	return nil
}

// objectKey is the key of a record in the evidence bucket.
func objectKey(lab string, started time.Time, runID string) string {
	if lab == "" {
		lab = localLab
	}
	t := started.UTC()
	return fmt.Sprintf("conformance/%s/%04d/%02d/%s.json", lab, t.Year(), int(t.Month()), runID)
}

// artefactKey is the key of a file attached to a record.
func artefactKey(lab string, started time.Time, runID, name string) string {
	return strings.TrimSuffix(objectKey(lab, started, runID), ".json") + "/" + name
}

// Store keeps records pending in the state directory and uploads them.
type Store struct {
	StateDir  string
	Bucket    string
	Retention time.Duration
	// S3 is nil when no bucket is reachable for this run (local runs).
	S3  *S3Client
	Now func() time.Time
}

// SaveResult reports where a record went.
type SaveResult struct {
	RunID       string
	Key         string
	SHA256      string
	Uploaded    bool
	PendingPath string
	UploadError error
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Save attaches the artefact files, writes the record as pending with its
// checksum file, and uploads it when a bucket is configured. A record that
// cannot be uploaded stays pending; that is not an error.
func (s *Store) Save(ctx context.Context, rec *Record, artefacts []string) (SaveResult, error) {
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return SaveResult{}, err
	}
	if len(artefacts) > 0 {
		dir := filepath.Join(s.StateDir, rec.RunID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return SaveResult{}, err
		}
		for _, p := range artefacts {
			data, err := os.ReadFile(p) //nolint:gosec // artefact paths come from the operator
			if err != nil {
				return SaveResult{}, fmt.Errorf("artefact: %w", err)
			}
			name := filepath.Base(p)
			if err := writeAtomic(filepath.Join(dir, name), data); err != nil {
				return SaveResult{}, err
			}
			rec.Artefacts = append(rec.Artefacts, Artefact{Key: artefactKey(rec.lab(), rec.StartedAt, rec.RunID, name), SHA256: sha256Hex(data)})
		}
	}
	if err := rec.Validate(); err != nil {
		return SaveResult{}, fmt.Errorf("record does not match the schema: %w", err)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return SaveResult{}, err
	}
	data = append(data, '\n')
	sum := sha256Hex(data)
	path := filepath.Join(s.StateDir, rec.RunID+".json")
	if err := writeAtomic(path, data); err != nil {
		return SaveResult{}, err
	}
	if err := writeAtomic(path+".sha256", []byte(sum+"  "+rec.RunID+".json\n")); err != nil {
		return SaveResult{}, err
	}
	res := SaveResult{RunID: rec.RunID, Key: objectKey(rec.lab(), rec.StartedAt, rec.RunID), SHA256: sum, PendingPath: path}
	if s.S3 == nil {
		return res, nil
	}
	if err := s.upload(ctx, rec.RunID, rec.lab(), rec.StartedAt, rec.Artefacts, data); err != nil {
		res.UploadError = err
		return res, nil
	}
	res.Uploaded = true
	res.PendingPath = ""
	return res, nil
}

func (s *Store) upload(ctx context.Context, runID, lab string, started time.Time, arts []Artefact, data []byte) error {
	for _, a := range arts {
		name := a.Key[strings.LastIndex(a.Key, "/")+1:]
		body, err := os.ReadFile(filepath.Join(s.StateDir, runID, name))
		if err != nil {
			return fmt.Errorf("artefact %s: %w", name, err)
		}
		if sha256Hex(body) != a.SHA256 {
			return fmt.Errorf("artefact %s no longer matches its checksum", name)
		}
		if _, err := s.S3.PutObject(ctx, s.Bucket, a.Key, body, lockHeaders(s.now(), s.Retention)); err != nil {
			return err
		}
	}
	if _, err := s.S3.PutObject(ctx, s.Bucket, objectKey(lab, started, runID), data, lockHeaders(s.now(), s.Retention)); err != nil {
		return err
	}
	path := filepath.Join(s.StateDir, runID+".json")
	_ = os.Remove(path)
	_ = os.Remove(path + ".sha256")
	_ = os.RemoveAll(filepath.Join(s.StateDir, runID))
	return nil
}

// UploadPending uploads every pending record unchanged, with its checksum.
// A record whose content no longer matches its checksum file is refused and
// kept.
func (s *Store) UploadPending(ctx context.Context) ([]SaveResult, []error) {
	var results []SaveResult
	var errs []error
	if s.S3 == nil {
		return nil, []error{errors.New("no bucket configured")}
	}
	entries, err := os.ReadDir(s.StateDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, []error{err}
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(s.StateDir, name)
		data, err := os.ReadFile(path) //nolint:gosec // inside the state directory
		if err != nil {
			errs = append(errs, err)
			continue
		}
		sumLine, err := os.ReadFile(path + ".sha256") //nolint:gosec // inside the state directory
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: no checksum file: %w", name, err))
			continue
		}
		want := strings.Fields(string(sumLine))
		sum := sha256Hex(data)
		if len(want) == 0 || want[0] != sum {
			errs = append(errs, fmt.Errorf("%s: content does not match its checksum; refused", name))
			continue
		}
		var rec Record
		if err := json.Unmarshal(data, &rec); err != nil || rec.RunID+".json" != name {
			errs = append(errs, fmt.Errorf("%s: not a pending record", name))
			continue
		}
		if err := s.upload(ctx, rec.RunID, rec.lab(), rec.StartedAt, rec.Artefacts, data); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		results = append(results, SaveResult{RunID: rec.RunID, Key: objectKey(rec.lab(), rec.StartedAt, rec.RunID), SHA256: sum, Uploaded: true})
	}
	return results, errs
}

// lockHeaders are the headers of a write-once upload.
func lockHeaders(now time.Time, retention time.Duration) http.Header {
	h := http.Header{}
	h.Set("x-amz-object-lock-mode", "COMPLIANCE")
	h.Set("x-amz-object-lock-retain-until-date", now.Add(retention).UTC().Format(time.RFC3339))
	h.Set("If-None-Match", "*")
	return h
}

// Credentials are temporary object store credentials.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// CredentialSource provides object store credentials.
type CredentialSource interface {
	Credentials(ctx context.Context) (Credentials, error)
}

// S3Client is a minimal path-style S3 client.
type S3Client struct {
	Endpoint string
	Region   string
	Creds    CredentialSource
	HTTP     *http.Client
}

// PutObject writes one object with a SHA-256 checksum and the given headers.
// It returns the version ID reported by the store.
func (c *S3Client) PutObject(ctx context.Context, bucket, key string, body []byte, headers http.Header) (string, error) {
	creds, err := c.Creds.Credentials(ctx)
	if err != nil {
		return "", fmt.Errorf("credentials: %w", err)
	}
	u := strings.TrimSuffix(c.Endpoint, "/") + "/" + bucket + "/" + (&url.URL{Path: key}).EscapedPath()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	for k, v := range headers {
		req.Header[k] = v
	}
	sum := sha256.Sum256(body)
	req.Header.Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(sum[:]))
	req.Header.Set("x-amz-content-sha256", hex.EncodeToString(sum[:]))
	now := time.Now().UTC()
	req.Header.Set("X-Amz-Date", now.Format("20060102T150405Z"))
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	region := c.Region
	if region == "" {
		region = "us-east-1"
	}
	req.Header.Set("Authorization", sigV4Authorization(req, body, creds, region, now))
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", checks.Unreachable("object store", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("put %s/%s: %s: %s", bucket, key, resp.Status, strings.TrimSpace(string(msg)))
	}
	return resp.Header.Get("x-amz-version-id"), nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

// sigV4Authorization computes the AWS Signature Version 4 header of a request.
// It signs the host, If-None-Match and every x-amz-* header.
func sigV4Authorization(req *http.Request, body []byte, creds Credentials, region string, now time.Time) string {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	headers := map[string]string{"host": host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") || lk == "if-none-match" {
			headers[lk] = strings.TrimSpace(strings.Join(v, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	payload := req.Header.Get("x-amz-content-sha256")
	if payload == "" {
		payload = sha256Hex(body)
	}
	canonical := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.Query().Encode(),
		canonHeaders.String(),
		signed,
		payload,
	}, "\n")
	date := now.UTC().Format("20060102")
	scope := date + "/" + region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + now.UTC().Format("20060102T150405Z") + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	return "AWS4-HMAC-SHA256 Credential=" + creds.AccessKeyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig
}

// WebIdentitySTS obtains credentials for an object store role with a
// projected service-account token (AssumeRoleWithWebIdentity).
type WebIdentitySTS struct {
	Endpoint  string
	Role      string
	TokenFile string
	Duration  time.Duration
	HTTP      *http.Client
}

// maxSTSDuration is the longest credential lifetime a role may request.
const maxSTSDuration = time.Hour

// Credentials calls AssumeRoleWithWebIdentity.
func (w *WebIdentitySTS) Credentials(ctx context.Context) (Credentials, error) {
	d := w.Duration
	if d == 0 {
		d = maxSTSDuration
	}
	if d > maxSTSDuration {
		return Credentials{}, fmt.Errorf("requested credential lifetime %s exceeds %s", d, maxSTSDuration)
	}
	token, err := os.ReadFile(w.TokenFile)
	if err != nil {
		return Credentials{}, fmt.Errorf("web identity token: %w", err)
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {"arn:aws:iam:::role/" + w.Role},
		"RoleSessionName":  {"officina-conformance"},
		"WebIdentityToken": {strings.TrimSpace(string(token))},
		"DurationSeconds":  {strconv.Itoa(int(d.Seconds()))},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.Endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := w.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Credentials{}, checks.Unreachable("security token service", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		// The response body never carries the token; it is safe to show.
		return Credentials{}, fmt.Errorf("assume role %s: %s", w.Role, resp.Status)
	}
	var out struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
				Expiration      string `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if err := xml.Unmarshal(body, &out); err != nil {
		return Credentials{}, fmt.Errorf("assume role %s: invalid response", w.Role)
	}
	c := out.Result.Credentials
	exp, _ := time.Parse(time.RFC3339, c.Expiration)
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return Credentials{}, fmt.Errorf("assume role %s: no credentials in the response", w.Role)
	}
	return Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expiration: exp}, nil
}
