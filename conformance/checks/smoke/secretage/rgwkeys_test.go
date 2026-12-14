// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secretage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeKeys is the object store's key count per user.
type fakeKeys map[string]int

func (f fakeKeys) KeyCount(_ context.Context, uid string) (int, error) {
	n, ok := f[uid]
	if !ok {
		return 0, errors.New("user " + uid + " not found")
	}
	return n, nil
}

// The key count of the object store users with static keys comes from the
// object store's administration API, read with the same key smoke.sts lists
// the key holders with (a read of the user only). Without that key, or on a
// refused read, the part is unavailable with the reason.
func TestLabSourceCountsTheObjectStoreKeys(t *testing.T) {
	ctx := context.Background()
	s := &LabSource{Keys: fakeKeys{"officina-audit-collector": 2}, Clock: func() time.Time { return now }}
	if n, err := s.RGWKeyCount(ctx, "officina-audit-collector"); err != nil || n != 2 {
		t.Errorf("key count %d, %v; want 2", n, err)
	}
	if _, err := s.RGWKeyCount(ctx, "officina-rgw-admin"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "officina-rgw-admin") {
		t.Errorf("refused read: %v, want unavailable naming the user", err)
	}
	s = &LabSource{KeysErr: errors.New("secret rook-ceph/x: not found"), Clock: func() time.Time { return now }}
	if _, err := s.RGWKeyCount(ctx, "officina-audit-collector"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "not found") {
		t.Errorf("without the admin key: %v, want unavailable with the reason", err)
	}
}
