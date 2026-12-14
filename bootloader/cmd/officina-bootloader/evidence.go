// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

// s3Source turns the deployer's evidence-writer credentials into a
// credential source for the object store clients.
type s3Source struct {
	get func(context.Context) (s3Credentials, error)
	now func() time.Time
}

func (s s3Source) Retrieve(ctx context.Context) (s3sts.Credentials, error) {
	c, err := s.get(ctx)
	if err != nil {
		return s3sts.Credentials{}, err
	}
	return s3sts.Credentials{AccessKeyID: c.AccessKey, SecretAccessKey: c.SecretKey, SessionToken: c.SessionToken,
		Expiration: s.now().Add(s3sts.MaxDuration)}, nil
}

// objectStore reports whether the run can reach the object store as
// evidence-writer.
func (s *session) objectStore() (s3sts.CredentialSource, bool) {
	if s.d.s3Endpoint == "" || s.d.s3Credentials == nil {
		return nil, false
	}
	return s3Source{get: s.d.s3Credentials, now: s.d.now}, true
}

// evidenceUploader returns the uploader of the evidence bucket, or nil when
// the run has no object store access.
func (s *session) evidenceUploader() *evidence.Uploader {
	src, ok := s.objectStore()
	if !ok {
		return nil
	}
	return &evidence.Uploader{
		Endpoint:      s.d.s3Endpoint,
		Bucket:        evidence.Bucket,
		Credentials:   src,
		HTTPClient:    s.d.s3HTTP,
		StateDir:      s.d.stateDir,
		RetentionDays: s.cfg.Evidence.RetentionDays,
		Now:           s.d.now,
		Notify: func(runID, state, where string) {
			s.evidenceLine(runID, state, where)
		},
	}
}

// evidenceLine prints one evidence-record line on standard error.
func (s *session) evidenceLine(runID, state, where string) {
	_, _ = fmt.Fprintf(s.d.stderr, "evidence record %s %s %s\n", runID, state, where)
}

// uploadLateRecords stores the pending records of earlier runs, marked as
// uploaded late. Only apply and destroy call it; a bucket that cannot be
// reached leaves them pending.
func (s *session) uploadLateRecords(ctx context.Context) {
	up := s.evidenceUploader()
	if up == nil || s.fresh() {
		return
	}
	if _, err := up.UploadPending(ctx); err != nil {
		var pe *evidence.PendingError
		if !errors.As(err, &pe) {
			_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: pending evidence records not uploaded: %v\n", err)
		}
	}
}

// storeRecord stores this run's record, or keeps it pending; it prints the
// evidence-record lines and returns a *evidence.PendingError when the
// record stays pending.
func (s *session) storeRecord(ctx context.Context, key string, data []byte) error {
	up := s.evidenceUploader()
	s.evidenceLine(s.runID, "uploading", key)
	var err error
	if up == nil {
		up = &evidence.Uploader{StateDir: s.d.stateDir, RetentionDays: s.cfg.Evidence.RetentionDays, Credentials: unavailableSource{}, Endpoint: "http://127.0.0.1:0"}
	}
	err = up.StoreRaw(ctx, s.runID, key, data)
	var pe *evidence.PendingError
	switch {
	case err == nil:
		s.evidenceLine(s.runID, "stored", key)
		s.evidence = &evidenceDoc{RunID: s.runID, State: "stored", Key: key}
	case errors.As(err, &pe):
		s.evidenceLine(s.runID, "pending", pe.Path)
		s.evidence = &evidenceDoc{RunID: s.runID, State: "pending", Key: key, PendingPath: pe.Path}
	}
	return err
}

// unavailableSource is the credential source of a run without object store
// access: every record it handles stays pending.
type unavailableSource struct{}

func (unavailableSource) Retrieve(context.Context) (s3sts.Credentials, error) {
	return s3sts.Credentials{}, errors.New("no object store access for this run")
}
