// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"fmt"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

// buckets returns the buckets of the lab: evidence and audit with object
// lock and a default COMPLIANCE retention, workflow artefacts versioned
// without lock.
func buckets(retentionDays int) []Bucket {
	locked := func(name string) Bucket {
		return Bucket{Name: name, Versioning: true, ObjectLock: true,
			DefaultRetention: &Retention{Mode: "COMPLIANCE", Days: retentionDays}}
	}
	return []Bucket{
		locked(EvidenceBucket),
		locked(AuditBucket),
		{Name: ArtifactsBucket, Versioning: true},
	}
}

// ensureBuckets creates every missing bucket. An existing bucket is left as
// it is: object lock cannot be added or removed later, and its retention can
// only be extended by its owner.
func ensureBuckets(ctx context.Context, cfg Config, rgw RGW, _ Store, res *Result) error {
	for _, b := range buckets(cfg.RetentionDays) {
		cur, err := rgw.GetBucket(ctx, b.Name)
		if err != nil {
			return fmt.Errorf("bucket %s: %w", b.Name, err)
		}
		if cur != nil {
			if b.ObjectLock && !cur.ObjectLock {
				return fmt.Errorf("bucket %s exists without object lock; it cannot hold write-once records", b.Name)
			}
			continue
		}
		if err := rgw.CreateBucket(ctx, b); err != nil {
			return fmt.Errorf("create bucket %s: %w", b.Name, err)
		}
		res.add(summary.Bucket, b.Name, summary.Created)
	}
	return nil
}
