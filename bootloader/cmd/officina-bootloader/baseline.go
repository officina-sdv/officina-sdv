// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

// latestInstallation returns the configuration hash and Git revision of the
// newest completed installation record of the lab in the evidence bucket.
// Record keys sort by time (records/<lab>/<YYYY>/<MM>/<runId>.json with
// time-ordered run IDs), so the listing is read from its end. An aborted run
// is not an installation and is passed over. Without a stored record, on a
// fresh lab, or when the bucket cannot be read, there is no baseline and
// plan reclassifies nothing. Only reads are made.
func (s *session) latestInstallation(ctx context.Context) *planner.Baseline {
	src, ok := s.objectStore()
	if !ok || s.fresh() {
		return nil
	}
	c := &s3sts.Client{Endpoint: s.d.s3Endpoint, Credentials: src, HTTPClient: s.d.s3HTTP, Now: s.d.now}
	keys, err := c.List(ctx, evidence.Bucket, "records/"+s.cfg.Lab.Name+"/")
	if err != nil {
		s.baselineUnavailable(err)
		return nil
	}
	for i := len(keys) - 1; i >= 0; i-- {
		data, err := c.GetObject(ctx, evidence.Bucket, keys[i])
		if err != nil {
			s.baselineUnavailable(err)
			return nil
		}
		var doc struct {
			Header struct {
				ConfigHash  string `json:"configHash"`
				GitRevision string `json:"gitRevision"`
			} `json:"header"`
			Outcome struct {
				Result string `json:"result"`
			} `json:"outcome"`
		}
		if json.Unmarshal(data, &doc) != nil || doc.Outcome.Result != evidence.ResultCompleted {
			continue
		}
		return &planner.Baseline{ConfigHash: doc.Header.ConfigHash, GitRevision: doc.Header.GitRevision}
	}
	return nil
}

func (s *session) baselineUnavailable(err error) {
	_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: the latest installation record could not be read, drift is not decided against it: %v\n", err)
}
