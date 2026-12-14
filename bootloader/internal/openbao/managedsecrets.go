// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// ManagedSecret is one entry of the inventory of generated secrets.
type ManagedSecret struct {
	Name      string     `json:"name"`
	Path      string     `json:"path,omitempty"`
	Location  string     `json:"location,omitempty"`
	Recovery  string     `json:"recovery,omitempty"`
	Rotation  string     `json:"rotation"`
	Reason    string     `json:"reason,omitempty"`
	Consumers []Consumer `json:"consumers,omitempty"`
}

// Consumer is a workload that reads a managed secret.
type Consumer struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// DeployerOwned are the inventory entries the deployer writes to OpenBao.
var DeployerOwned = []string{"harbor-internal", "harbor-secret-key", "argocd-server-key", "keycloak-db", "harbor-admin"}

// requiredKeys are the keys each deployer-owned entry must hold.
var requiredKeys = map[string][]string{
	"harbor-internal": {
		"coreSecret", "jobserviceSecret", "registrySecret", "registryCredentialsPassword",
		"xsrfKey", "tokenSigningKey", "databasePassword", "valkeyPassword",
	},
	"harbor-secret-key": {"secretKey"},
	"argocd-server-key": {"server.secretkey"},
	"keycloak-db":       {"keycloak_a", "keycloak_b"},
	"harbor-admin":      {"password"},
}

// DefaultDeployerSecrets are the deployer-owned entries with their paths, used
// while the inventory is not part of the deployer's revision yet.
func DefaultDeployerSecrets() []ManagedSecret {
	return []ManagedSecret{
		{Name: "harbor-internal", Path: "kv/officina/harbor/internal", Rotation: "regenerate-and-roll"},
		{Name: "harbor-secret-key", Path: "kv/officina/harbor/secret-key", Rotation: "none"},
		{Name: "argocd-server-key", Path: "kv/officina/argocd/server-key", Rotation: "regenerate-and-roll"},
		{Name: "keycloak-db", Path: "kv/officina/keycloak/db", Rotation: "dual-key"},
		{Name: "harbor-admin", Path: "kv/" + harborAdminPath, Rotation: "after-use"},
	}
}

// LoadManagedSecrets reads and validates the inventory of generated secrets.
func LoadManagedSecrets(path string) ([]ManagedSecret, error) {
	data, err := os.ReadFile(path) //nolint:gosec // inventory file named by the caller
	if err != nil {
		return nil, err
	}
	if err := schemas.ValidateYAML("managed-secrets", data); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var doc struct {
		Secrets []ManagedSecret `json:"secrets"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc.Secrets, nil
}

// ManagedWriter writes the deployer-owned managed secrets to OpenBao with the
// deployer's own token.
type ManagedWriter struct {
	Client  *Client
	Secrets []ManagedSecret
	Now     func() time.Time
	Log     io.Writer
}

// Sync writes every deployer-owned entry that is not in OpenBao yet, with
// custom_metadata.rotatedAt, and returns the names it wrote. An entry already
// present is left as it is; presence comes from KV metadata, so no value is
// ever read (the deployer may not read harbor-admin). values maps entry name → key → value; a missing
// entry or key is an error naming it. No value is logged or returned.
func (w *ManagedWriter) Sync(ctx context.Context, values map[string]map[string]string) ([]string, error) {
	paths := map[string]string{}
	for _, s := range w.Secrets {
		paths[s.Name] = s.Path
	}
	var missing []string
	for _, name := range DeployerOwned {
		if paths[name] == "" {
			missing = append(missing, name+" (no path in the inventory)")
			continue
		}
		v, ok := values[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		for _, k := range requiredKeys[name] {
			if v[k] == "" {
				missing = append(missing, name+"."+k)
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("managed secrets without a value: %s", strings.Join(missing, ", "))
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	var written []string
	for _, name := range DeployerOwned {
		path := paths[name]
		exists, err := w.Client.KVExists(ctx, path)
		if err != nil {
			return written, err
		}
		if exists {
			continue
		}
		data := map[string]any{}
		for k, v := range values[name] {
			data[k] = v
		}
		if err := w.Client.CreateKV(ctx, path, data); err != nil {
			return written, fmt.Errorf("write %s: %w", path, err)
		}
		if err := w.Client.SetKVCustomMetadata(ctx, path, map[string]string{"rotatedAt": now().UTC().Format(time.RFC3339)}); err != nil {
			return written, fmt.Errorf("set rotatedAt of %s: %w", path, err)
		}
		if w.Log != nil {
			fmt.Fprintf(w.Log, "openbao: managed secret %s written to %s\n", name, path)
		}
		written = append(written, name)
	}
	return written, nil
}
