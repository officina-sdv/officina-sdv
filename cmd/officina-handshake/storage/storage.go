// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

// The buckets of the lab's S3 store.
const (
	EvidenceBucket  = "officina-evidence"
	AuditBucket     = "officina-audit"
	ArtifactsBucket = "argo-artifacts" //nolint:misspell // fixed bucket name
)

// Audience is the audience of the service-account tokens that the S3 store's
// STS accepts.
const Audience = "sts.rgw.officina"

// Retention is a bucket's default object-lock retention.
type Retention struct {
	Mode string
	Days int
}

// Bucket is a bucket and its settings.
type Bucket struct {
	Name       string
	Versioning bool
	ObjectLock bool
	// DefaultRetention is set only on object-lock buckets.
	DefaultRetention *Retention
}

// OIDCProvider is an identity provider whose tokens the STS accepts.
type OIDCProvider struct {
	// ARN names a registered provider; empty in a request to create one.
	ARN         string
	URL         string
	ClientIDs   []string
	Thumbprints []string
}

// Statement is one statement of an IAM policy document.
type Statement struct {
	Effect    string
	Principal map[string][]string            `json:",omitempty"`
	Action    []string                       `json:",omitempty"`
	Resource  []string                       `json:",omitempty"`
	Condition map[string]map[string][]string `json:",omitempty"`
}

// PolicyDocument is an IAM policy document.
type PolicyDocument struct {
	Version   string
	Statement []Statement
}

// Role is an STS role: who may assume it, what it may do, and for how long.
type Role struct {
	Name  string
	Trust PolicyDocument
	// Policy is the role's single inline permission policy.
	Policy             PolicyDocument
	MaxSessionDuration int
}

// User is a static user of the S3 store with its inline policy.
type User struct {
	UID         string
	DisplayName string
	Policy      PolicyDocument
}

// AccessKey is an access key of a static user.
type AccessKey struct {
	AccessKeyID string
	SecretKey   string
}

// Secret is a secret store entry with its custom metadata.
type Secret struct {
	Data     map[string]string
	Metadata map[string]string
}

// Fingerprint identifies a secret value without revealing it: the
// hexadecimal SHA-256 of the value. Tools whose API never returns a secret
// are compared through it.
func Fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// The secret store's limits on the custom metadata of one entry. It refuses
// a write beyond them (400 Bad Request).
const (
	MaxMetadataKeys        = 64
	MaxMetadataKeyLength   = 128
	MaxMetadataValueLength = 512
)

// CheckMetadata reports custom metadata the secret store would refuse for
// the entry at path. The error names the entry, the key and the limit,
// never a value.
func CheckMetadata(path string, md map[string]string) error {
	if len(md) > MaxMetadataKeys {
		return fmt.Errorf("custom metadata of %s: %d keys, the secret store accepts %d", path, len(md), MaxMetadataKeys)
	}
	keys := make([]string, 0, len(md))
	for k := range md {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(k) > MaxMetadataKeyLength {
			return fmt.Errorf("custom metadata of %s: a key of %d bytes, the secret store accepts %d", path, len(k), MaxMetadataKeyLength)
		}
		if len(md[k]) > MaxMetadataValueLength {
			return fmt.Errorf("custom metadata of %s: the value of %s has %d bytes, the secret store accepts %d", path, k, len(md[k]), MaxMetadataValueLength)
		}
	}
	return nil
}

// MetadataWriter replaces the custom metadata of an existing entry without
// writing a new version of its value.
type MetadataWriter interface {
	WriteMetadata(ctx context.Context, path string, md map[string]string) error
}

// MarkApplied records in the custom metadata of the secret at path that the
// tool behind key holds its current value: the fingerprint of the value.
// Only the metadata changes; no new version of the secret is written. A
// later write of a new value carries no matching marker, so the tool is
// updated again.
func MarkApplied(ctx context.Context, store MetadataWriter, path, key string, s Secret, value string) error {
	md := make(map[string]string, len(s.Metadata)+1)
	for k, v := range s.Metadata {
		md[k] = v
	}
	md[key] = Fingerprint(value)
	return store.WriteMetadata(ctx, path, md)
}

// RGW is the part of the S3 store's S3, IAM and admin APIs the job uses. A
// Get of a missing object returns nil and no error.
type RGW interface {
	GetBucket(ctx context.Context, name string) (*Bucket, error)
	CreateBucket(ctx context.Context, b Bucket) error
	ListOIDCProviders(ctx context.Context) ([]OIDCProvider, error)
	CreateOIDCProvider(ctx context.Context, p OIDCProvider) error
	GetRole(ctx context.Context, name string) (*Role, error)
	CreateRole(ctx context.Context, r Role) error
	UpdateRole(ctx context.Context, r Role) error
	GetUser(ctx context.Context, uid string) (*User, error)
	CreateUser(ctx context.Context, u User) error
	// PutUserPolicy writes the inline policy of an existing user.
	PutUserPolicy(ctx context.Context, u User) error
	ListKeys(ctx context.Context, uid string) ([]string, error)
	CreateKey(ctx context.Context, uid string) (AccessKey, error)
	RemoveKey(ctx context.Context, uid, accessKeyID string) error
}

// Store is the secret store (OpenBao KV). A Read of a missing entry returns
// nil and no error.
type Store interface {
	Read(ctx context.Context, path string) (*Secret, error)
	Write(ctx context.Context, path string, s Secret) error
}

// Config is the input of one run.
type Config struct {
	// IssuerURL is the Kubernetes service-account issuer.
	IssuerURL string
	// IssuerThumbprints are the SHA-1 fingerprints of the CA certificates of
	// the issuer's TLS endpoint, which the STS requires.
	IssuerThumbprints []string
	// RetentionDays is the default COMPLIANCE retention of the object-lock
	// buckets (evidence.retentionDays).
	RetentionDays int
	// MaxAgeDays is secrets.maxAgeDays. The job never rotates a key; the
	// value is passed for the record only.
	MaxAgeDays int
	// ConformanceEnabled adds the conformance-writer role (test labs).
	ConformanceEnabled bool
	// KeycloakZone, when set, is the lab's DNS zone: evidence-writer and
	// export-reader then also trust access tokens of realm officina at
	// keycloak.<zone> whose groups claim holds officina-admin, which is how
	// the deployer assumes them with the signed-in operator's token.
	KeycloakZone string
	Now          func() time.Time
}

// Result is the outcome of one run.
type Result struct {
	// Changes counts the objects created or updated.
	Changes int
	// Summary lists them by stable name.
	Summary summary.Summary
}

func (r *Result) add(kind, name, action string) {
	r.Changes++
	r.Summary.Add(kind, name, action)
}

// Run creates what is missing: the buckets, the OIDC provider of the
// service-account issuer, the STS roles (updated when they differ), and the
// static users with their inline policy (written again when it is missing
// or differs) and their first key. A second run changes nothing, and an
// existing key is never rotated or replaced, whatever its age.
func Run(ctx context.Context, cfg Config, rgw RGW, store Store) (Result, error) {
	if cfg.IssuerURL == "" {
		return Result{}, errors.New("storage: no service-account issuer")
	}
	if cfg.RetentionDays <= 0 {
		return Result{}, errors.New("storage: the evidence retention must be at least one day")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var res Result
	for _, step := range []func(context.Context, Config, RGW, Store, *Result) error{
		ensureBuckets, ensureOIDCProvider, ensureRoles, ensureUsers,
	} {
		if err := step(ctx, cfg, rgw, store, &res); err != nil {
			return res, err
		}
	}
	return res, nil
}
