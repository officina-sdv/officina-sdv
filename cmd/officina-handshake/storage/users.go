// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

// staticUser is a static user of the S3 store whose key is kept in the
// secret store.
type staticUser struct {
	user User
	// path is the secret store entry of its current key.
	path string
}

// staticUsers returns the static users the job creates. The object store's
// own administration user is created by its operator, not by this job.
func staticUsers() []staticUser {
	return []staticUser{{
		user: User{
			UID:         "officina-audit-collector",
			DisplayName: "Audit collector of the lab",
			Policy:      policy(allow([]string{"s3:PutObject"}, obj(AuditBucket, "*"))),
		},
		path: "kv/officina/rgw/audit-collector",
	}}
}

// ensureUsers creates each missing static user, writes the inline policy of
// an existing user when it is missing or differs, and creates the user's
// first key only when the user, or its key in the secret store, is missing.
// A user whose policy could not be read or written fails the run before any
// key is issued for it. An existing key is never rotated or replaced: the
// secret rotation workflow is the only owner of rotation.
func ensureUsers(ctx context.Context, cfg Config, rgw RGW, store Store, res *Result) error {
	for _, s := range staticUsers() {
		u, err := rgw.GetUser(ctx, s.user.UID)
		if err != nil {
			return fmt.Errorf("user %s: %w", s.user.UID, err)
		}
		if u == nil {
			if err := rgw.CreateUser(ctx, s.user); err != nil {
				return fmt.Errorf("create user %s: %w", s.user.UID, err)
			}
			res.add(summary.User, s.user.UID, summary.Created)
		} else {
			if !reflect.DeepEqual(u.Policy, s.user.Policy) {
				if err := rgw.PutUserPolicy(ctx, s.user); err != nil {
					return fmt.Errorf("policy of user %s: %w", s.user.UID, err)
				}
				res.add(summary.User, s.user.UID, summary.Updated)
			}
			sec, err := store.Read(ctx, s.path)
			if err != nil {
				return fmt.Errorf("read %s: %w", s.path, err)
			}
			if sec != nil && sec.Data["accessKeyId"] != "" {
				continue
			}
		}
		k, err := rgw.CreateKey(ctx, s.user.UID)
		if err != nil {
			return fmt.Errorf("first key of %s: %w", s.user.UID, err)
		}
		err = store.Write(ctx, s.path, Secret{
			Data:     map[string]string{"accessKeyId": k.AccessKeyID, "secretAccessKey": k.SecretKey},
			Metadata: map[string]string{"rotatedAt": cfg.Now().UTC().Format(time.RFC3339)},
		})
		if err != nil {
			// The key would be unknown to everyone: remove it again.
			_ = rgw.RemoveKey(ctx, s.user.UID, k.AccessKeyID)
			return fmt.Errorf("write the first key of %s to %s: %w", s.user.UID, s.path, err)
		}
		res.add(summary.Key, s.path, summary.Created)
	}
	return nil
}
