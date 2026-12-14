// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package storage is the storage job of officina-handshake: it creates the
// object-lock buckets, the OIDC provider and STS roles, and the static users
// of the lab's S3 store, and changes nothing on a second run.
package storage
