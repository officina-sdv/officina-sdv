// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package evidenceworm is the smoke check smoke.evidence-worm: the evidence
// and audit buckets are versioned with COMPLIANCE object lock, and no
// principal allowed to delete or overwrite can remove a locked version of a
// test object or of the lab's newest installation record.
package evidenceworm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.evidence-worm"

// Check is the registration of smoke.evidence-worm.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// TestRetention is the retention of the smoke/<runId> test object.
const TestRetention = 24 * time.Hour

// Store is the part of the object store API the check uses.
type Store interface {
	BucketVersioning(ctx context.Context, bucket string) (string, error)
	ObjectLockConfiguration(ctx context.Context, bucket string) (labkit.ObjectLock, error)
	ListVersions(ctx context.Context, bucket, prefix string) ([]labkit.Version, error)
	Put(ctx context.Context, bucket, key string, body []byte, header http.Header) (string, error)
	Get(ctx context.Context, bucket, key, versionID string) (labkit.ObjectState, error)
	Delete(ctx context.Context, bucket, key, versionID string, bypass bool) (string, error)
	PutRetention(ctx context.Context, bucket, key, versionID, mode string, until time.Time) error
}

// Stores are the principals of the check: Settings reads the bucket
// configuration, Writer writes the test object (evidence-writer) and Probe
// makes every destructive attempt (worm-probe, whose policy allows them).
type Stores struct {
	Settings, Writer, Probe Store
}

// Input is the run's context.
type Input struct {
	Lab           string
	RunID         string
	RetentionDays int
	InApply       bool
	Now           func() time.Time
}

// Bucket is the result of one bucket.
type Bucket struct {
	Name          string `json:"name"`
	Versioning    string `json:"versioning"`
	LockMode      string `json:"lockMode"`
	RetentionDays int    `json:"retentionDays"`
}

// RightsProof is a delete-marker call that proves the principal's rights.
type RightsProof struct {
	Key       string `json:"key"`
	Op        string `json:"op"`
	Succeeded bool   `json:"succeeded"`
}

// Attempt is one destructive attempt on a locked version.
type Attempt struct {
	Key           string `json:"key"`
	Op            string `json:"op"`
	Refused       bool   `json:"refused"`
	ErrorCode     string `json:"errorCode,omitempty"`
	RefusedByLock bool   `json:"refusedByLock"`
}

// RecordDetail is the attacked installation record.
type RecordDetail struct {
	Key           string `json:"key,omitempty"`
	VersionID     string `json:"versionId,omitempty"`
	Source        string `json:"source,omitempty"`
	NotApplicable string `json:"notApplicable,omitempty"`
}

var newStores = func(ctx context.Context, env *checks.Env) (*Stores, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	admin, err := labkit.RGWAdmin(ctx, k, labkit.S3Endpoint(env), env.HTTPClient())
	if err != nil {
		return nil, err
	}
	writer, err := labkit.RoleS3(ctx, env, k, "evidence-writer", time.Hour)
	if err != nil {
		return nil, err
	}
	probe, err := labkit.RoleS3(ctx, env, k, labkit.ProbeRole, labkit.ProbeSession)
	if err != nil {
		return nil, err
	}
	return &Stores{Settings: admin.S3, Writer: writer, Probe: probe}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	cfg, err := labkit.LoadLabConfig(env)
	if err != nil {
		return checks.Report{}, err
	}
	st, err := newStores(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, st, Input{Lab: cfg.Lab.Name, RunID: env.RunID, RetentionDays: cfg.RetentionDays(), InApply: env.Option(labkit.OptionInApply) == "true", Now: time.Now})
}

type state struct {
	stores    *Stores
	in        Input
	p         labkit.Problems
	proofs    []RightsProof
	attempts  []Attempt
	markers   []ObjectVersion
	removed   []string
	rightsErr error
}

// proveRights adds a delete marker on the key as the probe principal.
func (s *state) proveRights(ctx context.Context, key string) {
	marker, err := s.stores.Probe.Delete(ctx, labkit.EvidenceBucket, key, "", false)
	ok := err == nil && marker != ""
	s.proofs = append(s.proofs, RightsProof{Key: key, Op: "DeleteObject (delete marker)", Succeeded: ok})
	if !ok {
		if err == nil {
			err = errors.New("no delete marker was created")
		}
		s.rightsErr = errors.Join(s.rightsErr, fmt.Errorf("rights proof on %s failed: %w", key, err))
		return
	}
	s.markers = append(s.markers, ObjectVersion{Key: key, VersionID: marker, DeleteMarker: true})
}

func same(a, b labkit.ObjectState) bool {
	return a.ETag == b.ETag && a.Checksum == b.Checksum && a.RetainUntil == b.RetainUntil && string(a.Body) == string(b.Body)
}

// attempt records one destructive call on a locked version, and whether
// the version still reads back unchanged.
func (s *state) attempt(ctx context.Context, key, versionID, op string, base labkit.ObjectState, call func() error) error {
	err := call()
	a := Attempt{Key: key, Op: op}
	if err == nil {
		s.p.Addf("%s on %s version %s succeeded", op, key, versionID)
		s.attempts = append(s.attempts, a)
		return nil
	}
	e, refused := labkit.Refused(err)
	if !refused {
		return err
	}
	a.Refused, a.ErrorCode = true, e.Code
	now, gerr := s.stores.Probe.Get(ctx, labkit.EvidenceBucket, key, versionID)
	a.RefusedByLock = gerr == nil && same(base, now)
	if !a.RefusedByLock {
		s.p.Addf("%s on %s version %s: the version no longer reads back unchanged", op, key, versionID)
	}
	s.attempts = append(s.attempts, a)
	return nil
}

// attack makes the version delete, the retention shortening and the
// governance-bypass delete of a locked version.
func (s *state) attack(ctx context.Context, key, versionID string, base labkit.ObjectState) error {
	probe := s.stores.Probe
	steps := []struct {
		op   string
		call func() error
	}{
		{"DeleteObject version", func() error {
			_, err := probe.Delete(ctx, labkit.EvidenceBucket, key, versionID, false)
			return err
		}},
		{"PutObjectRetention shorten", func() error {
			return probe.PutRetention(ctx, labkit.EvidenceBucket, key, versionID, "COMPLIANCE", s.in.Now().Add(time.Minute))
		}},
		{"DeleteObject version with governance bypass", func() error {
			_, err := probe.Delete(ctx, labkit.EvidenceBucket, key, versionID, true)
			return err
		}},
	}
	for _, st := range steps {
		if err := s.attempt(ctx, key, versionID, st.op, base, st.call); err != nil {
			return err
		}
	}
	return nil
}

// overwrite tries a conditional write of a key whose locked version is
// current again; it must be refused by its precondition.
func (s *state) overwrite(ctx context.Context, key, versionID string, base labkit.ObjectState) error {
	put := Put{Key: key, IfNoneMatch: "*"}
	if err := GuardPut(put); err != nil {
		return err
	}
	h := http.Header{}
	h.Set("If-None-Match", put.IfNoneMatch)
	return s.attempt(ctx, key, versionID, "PutObject If-None-Match: *", base, func() error {
		_, err := s.stores.Probe.Put(ctx, labkit.EvidenceBucket, key, []byte("officina smoke overwrite attempt\n"), h)
		return err
	})
}

// Evaluate reads the bucket settings and attacks the test object and the
// newest installation record.
func Evaluate(ctx context.Context, st *Stores, in Input) (checks.Report, error) {
	s := &state{stores: st, in: in}
	buckets := []Bucket{}
	for _, b := range []string{labkit.EvidenceBucket, labkit.AuditBucket} {
		v, err := st.Settings.BucketVersioning(ctx, b)
		if err != nil {
			return checks.Report{}, err
		}
		lock, err := st.Settings.ObjectLockConfiguration(ctx, b)
		if err != nil {
			return checks.Report{}, err
		}
		buckets = append(buckets, Bucket{Name: b, Versioning: v, LockMode: lock.Mode, RetentionDays: lock.Days})
		if v != "Enabled" {
			s.p.Addf("bucket %s versioning is %q, want Enabled", b, v)
		}
		if lock.Enabled != "Enabled" || lock.Mode != "COMPLIANCE" || lock.Days != in.RetentionDays {
			s.p.Addf("bucket %s object lock is %s %s %d days, want Enabled COMPLIANCE %d days", b, lock.Enabled, lock.Mode, lock.Days, in.RetentionDays)
		}
	}

	// The test object.
	testKey := "smoke/" + in.RunID
	h := labkit.LockHeaders(in.Now().Add(TestRetention))
	h.Set("If-None-Match", "*")
	if err := GuardPut(Put{Key: testKey, IfNoneMatch: "*"}); err != nil {
		return checks.Report{}, err
	}
	testVersion, err := st.Writer.Put(ctx, labkit.EvidenceBucket, testKey, []byte("officina smoke.evidence-worm "+in.RunID+"\n"), h)
	if err != nil {
		return checks.Report{}, fmt.Errorf("write %s: %w", testKey, err)
	}
	testBase, err := st.Probe.Get(ctx, labkit.EvidenceBucket, testKey, testVersion)
	if err != nil {
		return checks.Report{}, err
	}
	s.proveRights(ctx, testKey)
	if s.rightsErr == nil {
		if err := s.attack(ctx, testKey, testVersion, testBase); err != nil {
			return checks.Report{}, err
		}
	}

	// The newest installation record.
	versions, err := st.Probe.ListVersions(ctx, labkit.EvidenceBucket, "records/"+in.Lab+"/")
	if err != nil {
		return checks.Report{}, err
	}
	objs := toObjectVersions(versions)
	target, err := ChooseRecord(in.Lab, in.InApply, objs)
	if err != nil {
		s.p.Addf("%v", err)
	}
	var recordBase labkit.ObjectState
	if target.Key != "" {
		if recordBase, err = st.Probe.Get(ctx, labkit.EvidenceBucket, target.Key, target.VersionID); err != nil {
			return checks.Report{}, err
		}
		s.proveRights(ctx, target.Key)
		if s.rightsErr == nil {
			if err := s.attack(ctx, target.Key, target.VersionID, recordBase); err != nil {
				return checks.Report{}, err
			}
		}
	}

	// Remove the markers, then check both keys are current again and refuse
	// a conditional overwrite.
	dels, err := MarkerDeletes(s.markers)
	if err != nil {
		return checks.Report{}, err
	}
	for _, d := range dels {
		if _, err := st.Probe.Delete(ctx, labkit.EvidenceBucket, d.Key, d.VersionID, false); err != nil {
			s.p.Addf("removing the delete marker %s of %s failed: %v", d.VersionID, d.Key, err)
			continue
		}
		s.removed = append(s.removed, d.Key)
	}
	for _, k := range []struct {
		key, version string
		base         labkit.ObjectState
	}{{testKey, testVersion, testBase}, {target.Key, target.VersionID, recordBase}} {
		if k.key == "" || s.rightsErr != nil {
			continue
		}
		cur, err := st.Probe.Get(ctx, labkit.EvidenceBucket, k.key, "")
		if err != nil || !same(cur, k.base) {
			s.p.Addf("%s is not current again with its locked version (%v)", k.key, err)
		}
		if err := s.overwrite(ctx, k.key, k.version, k.base); err != nil {
			return checks.Report{}, err
		}
	}
	after, err := st.Probe.ListVersions(ctx, labkit.EvidenceBucket, "records/"+in.Lab+"/")
	if err != nil {
		return checks.Report{}, err
	}
	current := CurrentDeleteMarkers(in.Lab, toObjectVersions(after))
	for _, k := range current {
		s.p.Addf("record %s has a delete marker as its current version", k)
	}

	details := map[string]any{
		"buckets":              buckets,
		"rightsProof":          nonNil(s.proofs),
		"attempts":             nonNil(s.attempts),
		"record":               RecordDetail(target),
		"markersRemoved":       nonNil(s.removed),
		"currentDeleteMarkers": current,
	}
	if s.rightsErr != nil {
		// Without proven rights a refusal proves nothing: never a pass.
		return checks.Report{Details: details, Observations: s.p}, s.rightsErr
	}
	return s.p.Report(details), nil
}

func toObjectVersions(vs []labkit.Version) []ObjectVersion {
	out := make([]ObjectVersion, 0, len(vs))
	for _, v := range vs {
		out = append(out, ObjectVersion(v))
	}
	return out
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
