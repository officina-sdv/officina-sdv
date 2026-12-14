// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Buckets of the lab.
const (
	EvidenceBucket  = "officina-evidence"
	AuditBucket     = "officina-audit"
	ArtifactsBucket = "argo-artifacts" //nolint:misspell // fixed bucket name
)

// Account is a Kubernetes service account.
type Account struct {
	Namespace string
	Name      string
}

func (a Account) String() string { return a.Namespace + "/" + a.Name }

// RoleAccounts maps each workload STS role to a service account its trust
// condition accepts.
var RoleAccounts = map[string]Account{
	"argo-artifacts-rw":  {Namespace: "officina-workflows", Name: "default"}, //nolint:misspell // fixed role name
	"evidence-writer":    {Namespace: "officina-system", Name: "officina-bootloader"},
	"export-reader":      {Namespace: "officina-system", Name: "officina-bootloader"},
	"worm-probe":         {Namespace: "officina-system", Name: "officina-bootloader"},
	"conformance-writer": {Namespace: "officina-conformance", Name: "officina-conformance"},
}

// ServiceAccountToken requests a short-lived projected token for a service
// account with the given audience.
func ServiceAccountToken(ctx context.Context, k *Kube, a Account, audience string, ttl time.Duration) (string, error) {
	secs := int64(ttl.Seconds())
	tr, err := k.Core.CoreV1().ServiceAccounts(a.Namespace).CreateToken(ctx, a.Name, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: &secs},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("token for %s: %w", a, err)
	}
	return tr.Status.Token, nil
}

// S3Endpoint returns the lab's object store endpoint.
func S3Endpoint(env *checks.Env) string {
	if env.S3.URL != "" {
		return env.S3.URL
	}
	if env.Lab.DNSZone != "" {
		return "https://s3." + env.Lab.DNSZone
	}
	return ""
}

// RoleS3 returns an object store client acting as a workload STS role,
// with credentials obtained from a projected token of the role's service
// account.
func RoleS3(ctx context.Context, env *checks.Env, k *Kube, role string, ttl time.Duration) (*S3, error) {
	endpoint := S3Endpoint(env)
	if endpoint == "" {
		return nil, checks.Unreachable("object store", errors.New("no object store endpoint for this run"))
	}
	acct, ok := RoleAccounts[role]
	if !ok {
		return nil, fmt.Errorf("unknown role %s", role)
	}
	token, err := ServiceAccountToken(ctx, k, acct, STSAudience, 10*time.Minute)
	if err != nil {
		return nil, err
	}
	creds, err := AssumeRoleWithWebIdentity(ctx, env.HTTPClient(), endpoint, role, token, ttl)
	if err != nil {
		return nil, err
	}
	return &S3{Endpoint: endpoint, Creds: creds, HTTP: env.HTTPClient()}, nil
}

// NewestRecordKey returns the newest current installation record key of a
// lab from a versioned listing (keys sort by month and run ULID).
func NewestRecordKey(lab string, versions []Version) string {
	var keys []string
	for _, v := range versions {
		if v.IsLatest && !v.DeleteMarker && strings.HasPrefix(v.Key, "records/"+lab+"/") && strings.HasSuffix(v.Key, ".json") {
			keys = append(keys, v.Key)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	return keys[len(keys)-1]
}

// EvidenceRecord is the part of an installation evidence record the smoke
// checks read.
type EvidenceRecord struct {
	RecordID string `json:"recordId"`
	Header   struct {
		LabName               string    `json:"labName"`
		StartedAt             time.Time `json:"startedAt"`
		SigningPublicKey      string    `json:"signingPublicKey"`
		SigningKeyFingerprint string    `json:"signingKeyFingerprint"`
	} `json:"header"`
	Timings struct {
		FirstPlanAt *time.Time       `json:"firstPlanAt"`
		Hardware    []map[string]any `json:"hardware"`
		// Stages are the stages the run reached; startedAt is RFC 3339.
		Stages []struct {
			Name      string `json:"name"`
			StartedAt string `json:"startedAt"`
		} `json:"stages"`
	} `json:"timings"`
}

// NewestRecord reads the newest stored installation record of a lab, or
// returns nil with an empty key when none is stored.
func NewestRecord(ctx context.Context, s3 *S3, lab string) (string, *EvidenceRecord, error) {
	versions, err := s3.ListVersions(ctx, EvidenceBucket, "records/"+lab+"/")
	if err != nil {
		return "", nil, err
	}
	key := NewestRecordKey(lab, versions)
	if key == "" {
		return "", nil, nil
	}
	obj, err := s3.Get(ctx, EvidenceBucket, key, "")
	if err != nil {
		return key, nil, err
	}
	var rec EvidenceRecord
	if err := json.Unmarshal(obj.Body, &rec); err != nil {
		return key, nil, fmt.Errorf("record %s: %w", key, err)
	}
	return key, &rec, nil
}

// HTTPStatus performs a request without following redirects and returns its
// status and Location header.
func HTTPStatus(ctx context.Context, client *http.Client, method, url string) (int, string, error) {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location"), nil
}
