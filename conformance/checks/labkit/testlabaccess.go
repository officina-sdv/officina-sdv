// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// FirstAdmin is the first administrator as the identity provider has it.
type FirstAdmin struct {
	ID              string   `json:"id"`
	Username        string   `json:"username"`
	Email           string   `json:"email"`
	RequiredActions []string `json:"requiredActions"`
}

// firstAdminQuery finds the user with the first-administrator attribute.
const firstAdminQuery = "officina-first-admin:true"

// FirstAdmin reads the first administrator; on a test lab the runner's
// client may view this one user only.
func (a *SmokeAdmin) FirstAdmin(ctx context.Context) (FirstAdmin, error) {
	var users []FirstAdmin
	if _, err := a.request(ctx, http.MethodGet, "/users?q="+url.QueryEscape(firstAdminQuery), nil, &users); err != nil {
		return FirstAdmin{}, err
	}
	if len(users) != 1 {
		return FirstAdmin{}, fmt.Errorf("%d users carry the first-administrator attribute, want one", len(users))
	}
	return users[0], nil
}

// ClientCount returns the number of clients of realm officina.
func (a *SmokeAdmin) ClientCount(ctx context.Context) (int, error) {
	var clients []map[string]any
	if _, err := a.request(ctx, http.MethodGet, "/clients?briefRepresentation=true", nil, &clients); err != nil {
		return 0, err
	}
	return len(clients), nil
}

// s3KeyRoot is the only tree whose metadata the runner may change.
const s3KeyRoot = "kv/officina/rgw/"

// SetRotatedAt sets custom_metadata.rotatedAt of an S3 store key's entry,
// keeping its other custom metadata; the runner's role may do this under
// kv/officina/rgw/ only and never reads a value.
func (m *SecretMetadata) SetRotatedAt(ctx context.Context, p string, at time.Time) error {
	if !strings.HasPrefix(p, s3KeyRoot) {
		return fmt.Errorf("refused: %s is not under %s", p, s3KeyRoot)
	}
	rel := strings.TrimPrefix(p, "kv/")
	var r struct {
		Data struct {
			CustomMetadata map[string]string `json:"custom_metadata"`
		} `json:"data"`
	}
	status, err := m.get(ctx, http.MethodGet, rel, &r)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		return fmt.Errorf("%s does not exist", p)
	}
	cm := r.Data.CustomMetadata
	if cm == nil {
		cm = map[string]string{}
	}
	cm["rotatedAt"] = at.UTC().Format(time.RFC3339)
	body, err := json.Marshal(map[string]any{"custom_metadata": cm})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.base+"/v1/kv/metadata/"+rel, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", m.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.http.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("POST kv/metadata/%s: status %d", rel, resp.StatusCode)
	}
	return nil
}

// AccessKeys lists the access key IDs of an S3 store user, sorted; secret
// keys are dropped at once.
func (a *Admin) AccessKeys(ctx context.Context, uid string) ([]string, error) {
	r, err := a.S3.Do(ctx, http.MethodGet, "admin", "user", url.Values{"uid": {uid}, "format": {"json"}}, nil, nil)
	if err != nil {
		return nil, err
	}
	var u struct {
		Keys []struct {
			AccessKey string `json:"access_key"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(r.Body, &u); err != nil {
		return nil, fmt.Errorf("user %s: %w", uid, err)
	}
	out := make([]string, 0, len(u.Keys))
	for _, k := range u.Keys {
		out = append(out, k.AccessKey)
	}
	sort.Strings(out)
	return out, nil
}

// CountActions counts the audit events of an action in NDJSON batches;
// lines that are not events are skipped.
func CountActions(batches [][]byte, action string) int {
	n := 0
	for _, b := range batches {
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			var ev struct {
				Action string `json:"action"`
			}
			if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Action == action {
				n++
			}
		}
	}
	return n
}
