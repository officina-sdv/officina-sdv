// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

// Bucket is the audit bucket.
const Bucket = "officina-audit"

// DeployerPrefix holds the deployer's batches in the audit bucket.
const DeployerPrefix = "audit/deployer/"

// Writer stores batches of deployer events in the audit bucket through the
// evidence-writer role, each object with Content-MD5 and its own
// COMPLIANCE retention; a batch that cannot be stored goes to the spool.
type Writer struct {
	Endpoint      string
	Bucket        string
	Credentials   s3sts.CredentialSource
	StateDir      string
	RetentionDays int
	HTTPClient    *http.Client
	Now           func() time.Time
}

func (w *Writer) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Writer) bucket() string {
	if w.Bucket != "" {
		return w.Bucket
	}
	return Bucket
}

// BatchKey returns audit/deployer/<YYYY>/<MM>/<DD>/<batchId>.ndjson, dated by
// the batch ID's timestamp.
func BatchKey(id string, fallback time.Time) string {
	t := fallback
	if u, err := ulid.ParseStrict(id); err == nil {
		t = ulid.Time(u.Time())
	}
	t = t.UTC()
	return fmt.Sprintf("%s%04d/%02d/%02d/%s%s", DeployerPrefix, t.Year(), int(t.Month()), t.Day(), id, batchSuffix)
}

func (w *Writer) put(ctx context.Context, id string, data []byte) error {
	if w.RetentionDays <= 0 {
		return errors.New("audit upload: retention days not set")
	}
	c := &s3sts.Client{Endpoint: w.Endpoint, Credentials: w.Credentials, HTTPClient: w.HTTPClient, Now: w.Now}
	h := s3sts.LockHeaders(w.now().AddDate(0, 0, w.RetentionDays))
	h.Set("Content-Type", "application/x-ndjson")
	_, err := c.PutObject(ctx, w.bucket(), BatchKey(id, w.now()), data, h)
	return err
}

// Write stores events as one batch. A batch that is not stored is kept in
// the spool and a *SpooledError is returned.
func (w *Writer) Write(ctx context.Context, events []Event) error {
	if len(events) == 0 {
		return nil
	}
	data, err := EncodeBatch(events)
	if err != nil {
		return err
	}
	id := NewID(w.now())
	if err := w.put(ctx, id, data); err != nil {
		b, serr := Spool(w.StateDir, events, w.now())
		if serr != nil {
			return fmt.Errorf("audit events not stored (%w) and not spooled: %w", err, serr)
		}
		return &SpooledError{Path: b.Path, Err: err}
	}
	return nil
}

// Flush stores the spooled batches, oldest first, each unchanged, and
// removes each stored batch. It stops at the first batch the bucket does
// not accept; the rest stay spooled.
func (w *Writer) Flush(ctx context.Context) (int, error) {
	batches, err := Spooled(w.StateDir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, b := range batches {
		if err := w.put(ctx, b.ID, b.Data); err != nil {
			return n, &SpooledError{Path: b.Path, Err: err}
		}
		if err := b.Remove(); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
