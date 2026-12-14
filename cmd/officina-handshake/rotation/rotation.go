// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package rotation is the secret rotation workflow (officina-handshake
// rotate-secrets): it renews the managed secrets of the inventory that are
// due, overdue or all of them, each by its method, so that every consumer
// keeps working: identity-provider client secrets with a grace period,
// dual credentials switched before the old one is revoked, and regenerated
// values rolled out one consumer at a time. A failure leaves the old value
// active. No secret value reaches the output, the log or an error.
package rotation

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"maps"
	"math/big"
	"os"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// Scopes of a run.
const (
	ScopeDue     = "due"
	ScopeOverdue = "overdue"
	ScopeAll     = "all"
)

// Rotation methods.
const (
	methodGrace      = "keycloak-grace"
	methodDualKey    = "dual-key"
	methodRegenerate = "regenerate-and-roll"
	keycloakDB       = "keycloak-db"
	letters          = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// rgwUsers are the S3 store users of the dual-key entries.
var rgwUsers = map[string]string{"rgw-audit-collector": "officina-audit-collector", "rgw-admin": "officina-rgw-admin"}

// Consumer is a workload that uses a managed secret.
type Consumer struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// Entry is one inventory entry.
type Entry struct {
	Name      string     `json:"name"`
	Path      string     `json:"path,omitempty"`
	Rotation  string     `json:"rotation"`
	Consumers []Consumer `json:"consumers,omitempty"`
	// ConformanceOnly entries exist only on test labs.
	ConformanceOnly bool `json:"conformanceOnly,omitempty"`
}

func rotatable(e Entry) bool {
	return e.Path != "" && (e.Rotation == methodGrace || e.Rotation == methodDualKey || e.Rotation == methodRegenerate)
}

// LoadInventory reads the inventory of managed secrets.
func LoadInventory(path string) ([]Entry, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the inventory file of the chart
	if err != nil {
		return nil, err
	}
	var doc struct {
		Secrets []Entry `json:"secrets"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc.Secrets, nil
}

// Select returns the rotatable entries of a scope: due once their age
// reaches maxAgeDays − 2 days, overdue once it passes maxAgeDays, or all. An
// entry without rotatedAt has no known age and is selected by every scope.
func Select(entries []Entry, scope string, maxAgeDays int, rotatedAt map[string]time.Time, now time.Time) ([]Entry, error) {
	day := 24 * time.Hour
	var pick func(age time.Duration) bool
	switch scope {
	case ScopeDue:
		pick = func(age time.Duration) bool { return age >= time.Duration(maxAgeDays-2)*day }
	case ScopeOverdue:
		pick = func(age time.Duration) bool { return age > time.Duration(maxAgeDays)*day }
	case ScopeAll:
		pick = func(time.Duration) bool { return true }
	default:
		return nil, fmt.Errorf("unknown scope %q; want due, overdue or all", scope)
	}
	var out []Entry
	for _, e := range entries {
		if !rotatable(e) {
			continue
		}
		at, ok := rotatedAt[e.Name]
		if !ok || pick(now.Sub(at)) {
			out = append(out, e)
		}
	}
	return out, nil
}

// Store is the secret store.
type Store interface {
	Read(ctx context.Context, path string) (*storage.Secret, error)
	Write(ctx context.Context, path string, s storage.Secret) error
}

// Keycloak rotates a confidential client's secret; the previous secret stays
// valid until the returned time.
type Keycloak interface {
	RotateClientSecret(ctx context.Context, realm, clientID string) (string, time.Time, error)
}

// Tools updates the tools that take a client secret through their API. The
// secret store is not one of them: the handshake's role in it may not
// change its sign-on, which takes the client secret from its entry.
type Tools interface {
	SetHarborClientSecret(ctx context.Context, secret string) error
}

// RGW manages the S3 store users' access keys.
type RGW interface {
	ListKeys(ctx context.Context, uid string) ([]string, error)
	CreateKey(ctx context.Context, uid string) (storage.AccessKey, error)
	RemoveKey(ctx context.Context, uid, accessKeyID string) error
}

// Database manages the identity provider's two database login roles.
type Database interface {
	// SetRolePassword gives the role a new password and lets it log in.
	SetRolePassword(ctx context.Context, role, password string) error
	// DisableRole sets the role NOLOGIN and removes its password; it never
	// sets an empty password.
	DisableRole(ctx context.Context, role string) error
}

// Cluster waits for External Secrets, restarts consumers and writes the
// Secrets that consumers read directly.
type Cluster interface {
	// WaitDelivered waits until the consumer's Secret holds the value of key.
	WaitDelivered(ctx context.Context, e Entry, key, value string) error
	RolloutRestart(ctx context.Context, c Consumer) error
	WaitRollout(ctx context.Context, c Consumer) error
	// PutSecret sets the data of a Secret, which it creates when missing.
	PutSecret(ctx context.Context, ns, name string, data map[string]string) error
}

// Deps are the APIs the rotation reaches.
type Deps struct {
	Store    Store
	Keycloak Keycloak
	Tools    Tools
	RGW      RGW
	Database Database
	Cluster  Cluster
	Now      func() time.Time
	Log      io.Writer
}

// Config is the input of one run.
type Config struct {
	Scope      string
	MaxAgeDays int
	Inventory  []Entry
	// Conformance includes the entries that exist only on test labs.
	Conformance bool
}

// Result lists the rotated secrets by name.
type Result struct {
	Changes int
	Rotated []string
}

func (d Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d Deps) logf(format string, args ...any) {
	if d.Log != nil {
		_, _ = fmt.Fprintf(d.Log, format+"\n", args...)
	}
}

func (d Deps) stamp() map[string]string {
	return map[string]string{"rotatedAt": d.now().UTC().Format(time.RFC3339)}
}

func newValue(n int) (string, error) {
	b := make([]byte, n)
	max := big.NewInt(int64(len(letters)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = letters[v.Int64()]
	}
	return string(b), nil
}

// Run renews the selected secrets one after the other and stops at the
// first failure, naming the secret.
func Run(ctx context.Context, cfg Config, d Deps) (Result, error) {
	var res Result
	var inventory []Entry
	for _, e := range cfg.Inventory {
		if !e.ConformanceOnly || cfg.Conformance {
			inventory = append(inventory, e)
		}
	}
	cfg.Inventory = inventory
	ages := map[string]time.Time{}
	for _, e := range cfg.Inventory {
		if !rotatable(e) {
			continue
		}
		s, err := d.Store.Read(ctx, e.Path)
		if err != nil {
			return res, fmt.Errorf("%s: %w", e.Name, err)
		}
		if s == nil {
			continue
		}
		if at, err := time.Parse(time.RFC3339, s.Metadata["rotatedAt"]); err == nil {
			ages[e.Name] = at
		}
	}
	selected, err := Select(cfg.Inventory, cfg.Scope, cfg.MaxAgeDays, ages, d.now())
	if err != nil {
		return res, err
	}
	for _, e := range selected {
		var err error
		switch {
		case e.Rotation == methodGrace:
			err = grace(ctx, d, e)
		case e.Rotation == methodDualKey && e.Name == keycloakDB:
			err = databaseRoles(ctx, d, e)
		case e.Rotation == methodDualKey:
			err = dualKey(ctx, d, e)
		case e.Rotation == methodRegenerate:
			err = regenerate(ctx, d, e)
		}
		if err != nil {
			return res, fmt.Errorf("rotation of %s failed, its previous value stays active: %w", e.Name, err)
		}
		res.Rotated = append(res.Rotated, e.Name)
		res.Changes++
		d.logf("rotate-secrets: %s rotated", e.Name)
	}
	d.logf("rotate-secrets: changes: %d", res.Changes)
	return res, nil
}

func current(ctx context.Context, d Deps, e Entry) (map[string]string, error) {
	s, err := d.Store.Read(ctx, e.Path)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return map[string]string{}, nil
	}
	return maps.Clone(s.Data), nil
}

// restartAll restarts the consumers one at a time, waiting for each.
func restartAll(ctx context.Context, d Deps, cs []Consumer) error {
	for _, c := range cs {
		if err := d.Cluster.RolloutRestart(ctx, c); err != nil {
			return err
		}
		if err := d.Cluster.WaitRollout(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

func restartable(cs []Consumer) []Consumer {
	var out []Consumer
	for _, c := range cs {
		switch c.Kind {
		case "Deployment", "StatefulSet", "Keycloak":
			out = append(out, c)
		}
	}
	return out
}

// grace rotates a client secret; the previous one stays valid for the
// client policy's grace period while the consumers switch.
func grace(ctx context.Context, d Deps, e Entry) error {
	realm, client := "officina", strings.TrimPrefix(e.Name, "sso-")
	if e.Name == "keycloak-handshake-client" {
		realm, client = "master", "officina-handshake"
	}
	data, err := current(ctx, d, e)
	if err != nil {
		return err
	}
	secret, _, err := d.Keycloak.RotateClientSecret(ctx, realm, client)
	if err != nil {
		return err
	}
	data["clientSecret"] = secret
	if err := d.Store.Write(ctx, e.Path, storage.Secret{Data: data, Metadata: d.stamp()}); err != nil {
		return err
	}
	// A consumer that reads the client credentials from its own Secret,
	// which no ExternalSecret delivers, gets them written there.
	for _, c := range e.Consumers {
		if c.Kind == "Secret" {
			if err := d.Cluster.PutSecret(ctx, c.Namespace, c.Name, map[string]string{"clientId": client, "clientSecret": secret}); err != nil {
				return err
			}
		}
	}
	if e.Name == "sso-harbor" {
		return d.Tools.SetHarborClientSecret(ctx, secret)
	}
	if rs := restartable(e.Consumers); len(rs) > 0 {
		if err := d.Cluster.WaitDelivered(ctx, e, "clientSecret", secret); err != nil {
			return err
		}
		return restartAll(ctx, d, rs)
	}
	return nil
}

// dualKey adds a second access key, switches the consumers to it and then
// removes every other key of the user.
func dualKey(ctx context.Context, d Deps, e Entry) error {
	uid, ok := rgwUsers[e.Name]
	if !ok {
		return fmt.Errorf("no S3 store user for %s", e.Name)
	}
	before, err := d.RGW.ListKeys(ctx, uid)
	if err != nil {
		return err
	}
	k, err := d.RGW.CreateKey(ctx, uid)
	if err != nil {
		return err
	}
	if err := d.Store.Write(ctx, e.Path, storage.Secret{
		Data: map[string]string{"accessKeyId": k.AccessKeyID, "secretAccessKey": k.SecretKey}, Metadata: d.stamp(),
	}); err != nil {
		return err
	}
	if err := d.Cluster.WaitDelivered(ctx, e, "accessKeyId", k.AccessKeyID); err != nil {
		return err
	}
	if err := restartAll(ctx, d, restartable(e.Consumers)); err != nil {
		return err
	}
	for _, id := range before {
		if id == k.AccessKeyID {
			continue
		}
		if err := d.RGW.RemoveKey(ctx, uid, id); err != nil {
			return err
		}
	}
	return nil
}

// databaseRoles renews the inactive login role, switches Keycloak to it
// replica by replica and disables the previous role: NOLOGIN with its
// password removed. Its password leaves the secret store entry only after
// the role no longer reads it, so the replicas still on the previous role
// keep working until they restart.
func databaseRoles(ctx context.Context, d Deps, e Entry) error {
	data, err := current(ctx, d, e)
	if err != nil {
		return err
	}
	active := data["activeRole"]
	if active == "" {
		active = "keycloak_a"
	}
	next := "keycloak_b"
	if active == "keycloak_b" {
		next = "keycloak_a"
	}
	pw, err := newValue(32)
	if err != nil {
		return err
	}
	if err := d.Database.SetRolePassword(ctx, next, pw); err != nil {
		return err
	}
	data[next], data["activeRole"] = pw, next
	stamp := d.stamp()
	if err := d.Store.Write(ctx, e.Path, storage.Secret{Data: data, Metadata: stamp}); err != nil {
		return err
	}
	if err := d.Cluster.WaitDelivered(ctx, e, "activeRole", next); err != nil {
		return err
	}
	if err := restartAll(ctx, d, restartable(e.Consumers)); err != nil {
		return err
	}
	if err := d.Database.DisableRole(ctx, active); err != nil {
		return err
	}
	delete(data, active)
	return d.Store.Write(ctx, e.Path, storage.Secret{Data: data, Metadata: stamp})
}

// regenerated are the keys renewed per regenerated entry, each with its
// length in letters and digits; every other key of the entry keeps its
// value. The Harbor chart demands 16 characters for its core and job service
// secrets and 32 for its XSRF key. Harbor's token-signing key is paired with
// a certificate that only Harbor's Secret holds, its internal database keeps
// the password it was created with, and its registry checks a password hash
// that only Harbor's Secret holds: those keys are kept.
var regenerated = map[string]map[string]int{
	"harbor-internal":   {"coreSecret": 16, "jobserviceSecret": 16, "registrySecret": 32, "xsrfKey": 32, "valkeyPassword": 32},
	"argocd-server-key": {"server.secretkey": 48},
}

// regenerate writes new values for the renewable keys of the entry and
// restarts the consumers one at a time once External Secrets delivered them.
func regenerate(ctx context.Context, d Deps, e Entry) error {
	lengths, ok := regenerated[e.Name]
	if !ok {
		return fmt.Errorf("no renewable key known for %s", e.Name)
	}
	data, err := current(ctx, d, e)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("%s holds no value to regenerate", e.Path)
	}
	keys := slices.Sorted(maps.Keys(lengths))
	for _, k := range keys {
		if data[k], err = newValue(lengths[k]); err != nil {
			return err
		}
	}
	if err := d.Store.Write(ctx, e.Path, storage.Secret{Data: data, Metadata: d.stamp()}); err != nil {
		return err
	}
	if err := d.Cluster.WaitDelivered(ctx, e, keys[0], data[keys[0]]); err != nil {
		return err
	}
	return restartAll(ctx, d, restartable(e.Consumers))
}
