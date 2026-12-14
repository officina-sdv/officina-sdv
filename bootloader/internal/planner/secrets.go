// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// MetadataReader reads custom_metadata.rotatedAt of a secret store entry,
// with the deployer's metadata-only policy: never a value. ok is false when
// the entry or its rotatedAt does not exist.
type MetadataReader interface {
	RotatedAt(ctx context.Context, path string) (time.Time, bool, error)
}

// rotatable reports whether the platform renews an inventory entry by age.
func rotatable(rotation string) bool {
	return rotation == "keycloak-grace" || rotation == "dual-key" || rotation == "regenerate-and-roll"
}

// OverdueSecrets returns one stage-4 change per rotatable managed secret
// older than maxAgeDays, sorted by name. An entry without rotatedAt has no
// known age and counts as overdue; after-use and none entries are never read.
func OverdueSecrets(ctx context.Context, inventory []openbao.ManagedSecret, meta MetadataReader, maxAgeDays int, now time.Time) ([]InfraChange, error) {
	limit := time.Duration(maxAgeDays) * 24 * time.Hour
	var out []InfraChange
	for _, e := range inventory {
		if !rotatable(e.Rotation) || e.Path == "" {
			continue
		}
		at, ok, err := meta.RotatedAt(ctx, e.Path)
		if err != nil {
			return nil, fmt.Errorf("age of %s: %w", e.Name, err)
		}
		if ok && now.Sub(at) <= limit {
			continue
		}
		out = append(out, InfraChange{Stage: "stage4", Resource: "secret/" + e.Name, Action: "update", Reason: "max age exceeded"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Resource < out[j].Resource })
	return out, nil
}
