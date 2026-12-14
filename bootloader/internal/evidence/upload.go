// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

// WriterRole is the object store role that writes evidence records.
const WriterRole = "evidence-writer"

// Bucket is the evidence bucket.
const Bucket = "officina-evidence"

// Uploader stores records in the evidence bucket, once each, with a
// COMPLIANCE retention; a record that cannot be stored is kept as a
// pending-upload file on the state volume.
type Uploader struct {
	Endpoint      string
	Bucket        string
	Credentials   s3sts.CredentialSource
	StateDir      string
	RetentionDays int
	HTTPClient    *http.Client
	Now           func() time.Time
	// Notify, when set, is told about each pending record UploadPending
	// handles: state uploading-late, stored-late (where is the key) or
	// pending-late (where is the file).
	Notify func(runID, state, where string)
}

func (u *Uploader) notify(runID, state, where string) {
	if u.Notify != nil {
		u.Notify(runID, state, where)
	}
}

// ErrAlreadyStored is returned when the record's key already holds an object.
var ErrAlreadyStored = errors.New("evidence record already stored; records are written once")

func (u *Uploader) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Uploader) client() *s3sts.Client {
	return &s3sts.Client{Endpoint: u.Endpoint, Credentials: u.Credentials, HTTPClient: u.HTTPClient, Now: u.Now}
}

// put writes one record body under its key, never overwriting.
func (u *Uploader) put(ctx context.Context, key string, body []byte) error {
	if u.RetentionDays <= 0 {
		return errors.New("evidence upload: retention days not set")
	}
	h := s3sts.LockHeaders(u.now().AddDate(0, 0, u.RetentionDays))
	h.Set("If-None-Match", "*")
	sum := sha256.Sum256(body)
	h.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(sum[:]))
	h.Set("Content-Type", "application/json")
	_, err := u.client().PutObject(ctx, u.bucket(), key, body, h)
	var se *s3sts.Error
	if errors.As(err, &se) && se.Status == http.StatusPreconditionFailed {
		return fmt.Errorf("%s: %w", key, ErrAlreadyStored)
	}
	return err
}

func (u *Uploader) bucket() string {
	if u.Bucket != "" {
		return u.Bucket
	}
	return Bucket
}

// Reachable checks with a read (a one-key listing of records/) that the
// bucket accepts the run's credentials, so that no write is attempted on an
// unreachable store.
func (u *Uploader) Reachable(ctx context.Context) error {
	_, err := u.client().Do(ctx, http.MethodGet, u.bucket(), "", url.Values{"list-type": {"2"}, "max-keys": {"1"}, "prefix": {"records/"}}, nil, nil)
	return err
}

// Store uploads a record. When the bucket cannot be reached, the record is
// written to the state volume and a *PendingError (exit 6) is returned; a
// record whose key already exists is refused, never overwritten.
func (u *Uploader) Store(ctx context.Context, r *Record) error {
	data, err := r.JSON()
	if err != nil {
		return err
	}
	return u.StoreRaw(ctx, r.RunID(), r.ObjectKey(), data)
}

// StoreRaw uploads a record document the deployer built itself (the
// aborted record of apply) under its key, with the same rules as Store.
func (u *Uploader) StoreRaw(ctx context.Context, runID, key string, data []byte) error {
	err := u.Reachable(ctx)
	if err == nil {
		err = u.put(ctx, key, data)
	}
	switch {
	case err == nil:
		_ = removePending(u.StateDir, runID)
		return nil
	case errors.Is(err, ErrAlreadyStored):
		return err
	}
	path, werr := writePending(u.StateDir, runID, data)
	if werr != nil {
		return fmt.Errorf("evidence record not stored (%w) and not kept: %w", err, werr)
	}
	return &PendingError{Path: path, Err: err}
}

// ObjectKey returns records/<lab>/<YYYY>/<MM>/<runId>.json for a run that
// started at startedAt.
func ObjectKey(lab, runID string, startedAt time.Time) string {
	t := startedAt.UTC()
	return fmt.Sprintf("records/%s/%04d/%02d/%s.json", lab, t.Year(), int(t.Month()), runID)
}
