// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package sso is the handshake's configuration of the identity provider:
// realm officina with the eight platform roles and their groups, the
// clients of the platform tools and the deployer, the secret-rotation
// client policy, the first administrator and, in realm master, the
// handshake's own service-account client and the break-glass user. The
// operator's temporary administrator is used once, to create the
// handshake's client, and is then deleted. Every run is idempotent.
package sso

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// Names of the identity provider's objects and secret store paths.
const (
	RealmName             = "officina"
	MasterRealm           = "master"
	HandshakeClient       = "officina-handshake"
	ConformanceClient     = "officina-conformance"
	BootloaderClient      = "officina-bootloader"
	BreakGlassUser        = "break-glass"
	SmokeGroup            = "smoke"
	FirstAdminAttribute   = "officina-first-admin"
	BreakGlassPath        = "kv/officina/keycloak/break-glass"      //nolint:gosec // a secret store path
	HandshakeClientPath   = "kv/officina/keycloak/handshake-client" //nolint:gosec // a secret store path
	FirstAdminPath        = "kv/officina/handover/first-admin"      //nolint:gosec // a secret store path
	ConformanceClientPath = "kv/officina/sso/officina-conformance"  //nolint:gosec // a secret store path
	// SmokeUsersPath holds the stable smoke users' passwords on test labs,
	// one key per user name.
	SmokeUsersPath = "kv/officina/sso/smoke-users" //nolint:gosec // a secret store path
	// SmokeUserPrefix starts the name of every smoke user.
	SmokeUserPrefix = "smoke-"

	adminGroup         = "officina-admin"
	groupsScope        = "groups"
	kubernetesScope    = "kubernetes"
	rotationPolicy     = "officina-secret-rotation"
	conformanceNS      = "officina-conformance"
	conformanceSecret  = "officina-conformance-keycloak" //nolint:gosec // a Secret name
	smokeUsersSecret   = "officina-conformance-smoke-users"
	noRoleUser         = SmokeUserPrefix + "norole"
	deviceTokenSeconds = 300
	passwordLength     = 64
	letters            = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// ErrExists reports a create-only write of an entry that already exists.
var ErrExists = errors.New("the entry exists")

// PlatformRoles are the eight platform roles.
var PlatformRoles = []string{
	"officina-admin", "officina-tenant-admin", "officina-integrator", "officina-developer",
	"officina-sim-engineer", "officina-viewer", "officina-auditor", "officina-ci",
}

// Realm is a realm's settings.
type Realm struct {
	Name                                        string
	Enabled                                     bool
	Roles                                       []string
	LoginEvents, AdminEvents, AdminEventDetails bool
	Scopes                                      []ClientScope
	ClientPolicies                              []ClientPolicy
	// AdminPermissionsEnabled turns on fine-grained admin permissions.
	AdminPermissionsEnabled bool
}

// ClientScope is a realm's client scope.
type ClientScope struct {
	Name                                             string
	GroupsClaim, FullGroupPath, IDToken, AccessToken bool
	// Audience adds this audience to access tokens.
	Audience string
	// ClientIDClaim sets the client_id claim of access tokens to this value.
	ClientIDClaim string
}

// STSClients are the clients whose access tokens the S3 store's STS accepts:
// the deployer's (the operator's evidence roles, auditor-read) and the
// conformance runner's (the smoke check of the STS roles on test labs).
var STSClients = []string{BootloaderClient, ConformanceClient}

// STSScope is the client scope that names a client in its own access
// tokens, in aud and in client_id. The STS matches either claim against the
// client IDs registered for the realm; Keycloak's own audience of an access
// token is "account", which matches none.
func STSScope(clientID string) string { return "sts-" + clientID }

func stsScope(clientID string) ClientScope {
	return ClientScope{Name: STSScope(clientID), Audience: clientID, ClientIDClaim: clientID, AccessToken: true}
}

// ClientPolicy is a client policy with its conditions and executors.
type ClientPolicy struct {
	Name       string
	Conditions []string
	Executors  []Executor
}

// Executor is one executor of a client policy.
type Executor struct {
	Provider string
	Config   map[string]string
}

// Group is a realm group with its role mappings.
type Group struct {
	Name        string
	RealmRoles  []string
	ClientRoles map[string][]string
}

// Client is an OIDC client.
type Client struct {
	ClientID                                                                    string
	Public, PKCE, StandardFlow, DeviceGrant, ServiceAccount, DirectAccessGrants bool
	RedirectURIs                                                                []string
	AccessTokenLifespan                                                         int
	DefaultScopes                                                               []string
	ServiceAccountRealmRoles                                                    []string
	ServiceAccountClientRoles                                                   map[string][]string
}

// User is a realm user.
type User struct {
	ID, Username, Email, DisplayName string
	Enabled                          bool
	Attributes                       map[string]string
	RequiredActions                  []string
	Groups                           []string
}

// AdminPermission is a fine-grained admin permission of a client's service
// account on resources of one type.
type AdminPermission struct {
	Name             string
	ResourceType     string
	Resources        []string
	Scopes           []string
	ServiceAccountOf string
}

// Admin is the part of the identity provider's admin API the job uses.
type Admin interface {
	Realm(ctx context.Context, name string) (*Realm, error)
	PutRealm(ctx context.Context, r Realm) error
	Group(ctx context.Context, realm, name string) (*Group, error)
	Groups(ctx context.Context, realm string) ([]Group, error)
	PutGroup(ctx context.Context, realm string, g Group) error
	DeleteGroup(ctx context.Context, realm, name string) error
	Client(ctx context.Context, realm, clientID string) (*Client, error)
	PutClient(ctx context.Context, realm string, c Client) error
	DeleteClient(ctx context.Context, realm, clientID string) error
	ClientSecret(ctx context.Context, realm, clientID string) (string, error)
	RegenerateClientSecret(ctx context.Context, realm, clientID string) (string, error)
	AdminPermissions(ctx context.Context, realm string) ([]AdminPermission, error)
	PutAdminPermission(ctx context.Context, realm string, p AdminPermission) error
	DeleteAdminPermission(ctx context.Context, realm, name string) error
	UserByUsername(ctx context.Context, realm, username string) (*User, error)
	UsersByAttribute(ctx context.Context, realm, key, value string) ([]User, error)
	PutUser(ctx context.Context, realm string, u User) (User, error)
	DeleteUser(ctx context.Context, realm, id string) error
	SetPassword(ctx context.Context, realm, userID, password string, temporary bool) error
	LastLogin(ctx context.Context, realm, userID string) (time.Time, error)
}

// Connector logs in to the identity provider's realm master.
type Connector interface {
	AsUser(ctx context.Context, username, password string) (Admin, error)
	AsClient(ctx context.Context, clientID, secret string) (Admin, error)
}

// Store is the secret store.
type Store interface {
	Read(ctx context.Context, path string) (*storage.Secret, error)
	Write(ctx context.Context, path string, s storage.Secret) error
	// Create writes only when no version exists and returns ErrExists
	// otherwise.
	Create(ctx context.Context, path string, s storage.Secret) error
}

// SecretTarget is the Kubernetes Secrets the job writes on test labs.
type SecretTarget interface {
	PutSecret(ctx context.Context, namespace, name string, data map[string]string) error
	Secret(ctx context.Context, namespace, name string) (map[string]string, error)
	DeleteSecret(ctx context.Context, namespace, name string) error
}

// Config is the input of one run.
type Config struct {
	Zone, AdminEmail, AdminName string
	// TempAdminUser and TempAdminPassword are the operator's temporary
	// administrator, used only while the handshake's client does not exist.
	TempAdminUser, TempAdminPassword string
	// Conformance adds the conformance runner's client and the group smoke
	// (test labs); false removes them.
	Conformance bool
	Secrets     SecretTarget
	Now         func() time.Time
	Log         io.Writer
}

// Result is the outcome of one run: the number of changes, each change as
// text, and the changed objects by stable name.
type Result struct {
	Changes int
	Changed []string
	Summary summary.Summary
}

func (r *Result) add(kind, name, action string) {
	r.Changes++
	r.Changed = append(r.Changed, summary.Object{Kind: kind, Name: name, Action: action}.String())
	r.Summary.Add(kind, name, action)
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c Config) logf(format string, args ...any) {
	if c.Log != nil {
		_, _ = fmt.Fprintf(c.Log, format+"\n", args...)
	}
}

func (c Config) stamp() map[string]string {
	return map[string]string{"rotatedAt": c.now().UTC().Format(time.RFC3339)}
}

func password(n int) (string, error) {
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

// clientAdmin logs in with the handshake's own client.
func clientAdmin(ctx context.Context, kc Connector, store Store) (Admin, error) {
	s, err := store.Read(ctx, HandshakeClientPath)
	if err != nil {
		return nil, err
	}
	if s == nil || s.Data["clientSecret"] == "" {
		return nil, fmt.Errorf("no client secret at %s", HandshakeClientPath)
	}
	return kc.AsClient(ctx, HandshakeClient, s.Data["clientSecret"])
}

// connect returns an admin session as the handshake's client; while that
// client does not exist it bootstraps it with the temporary administrator.
func connect(ctx context.Context, cfg Config, kc Connector, store Store, res *Result) (Admin, error) {
	if a, err := clientAdmin(ctx, kc, store); err == nil {
		return a, nil
	}
	if cfg.TempAdminUser == "" {
		return nil, errors.New("the handshake's client cannot log in and no temporary administrator is given")
	}
	tmp, err := kc.AsUser(ctx, cfg.TempAdminUser, cfg.TempAdminPassword)
	if err != nil {
		return nil, fmt.Errorf("temporary administrator: %w", err)
	}
	if err := putClient(ctx, tmp, MasterRealm, handshakeClient(), res); err != nil {
		return nil, err
	}
	secret, err := tmp.RegenerateClientSecret(ctx, MasterRealm, HandshakeClient)
	if err != nil {
		return nil, err
	}
	if err := store.Write(ctx, HandshakeClientPath, storage.Secret{Data: map[string]string{"clientId": HandshakeClient, "clientSecret": secret}, Metadata: cfg.stamp()}); err != nil {
		return nil, err
	}
	res.add(summary.Secret, HandshakeClientPath, summary.Created)
	if err := ensureBreakGlass(ctx, cfg, tmp, store, res); err != nil {
		return nil, err
	}
	u, err := tmp.UserByUsername(ctx, MasterRealm, cfg.TempAdminUser)
	if err != nil {
		return nil, err
	}
	if u != nil {
		if err := tmp.DeleteUser(ctx, MasterRealm, u.ID); err != nil {
			return nil, err
		}
		res.add(summary.User, MasterRealm+"/"+cfg.TempAdminUser, summary.Deleted)
	}
	cfg.logf("sso: bootstrap done with the temporary administrator, which is deleted")
	return kc.AsClient(ctx, HandshakeClient, secret)
}

func handshakeClient() Client {
	return Client{ClientID: HandshakeClient, ServiceAccount: true, ServiceAccountRealmRoles: []string{"admin"}}
}

func secretRotation() ClientPolicy {
	return ClientPolicy{Name: rotationPolicy, Conditions: []string{"client-access-type:confidential"},
		Executors: []Executor{{Provider: "secret-rotation", Config: map[string]string{
			"expiration-period": "2592000", "rotated-expiration-period": "86400", "remaining-rotation-period": "172800",
		}}}}
}

func putClient(ctx context.Context, a Admin, realm string, want Client, res *Result) error {
	got, err := a.Client(ctx, realm, want.ClientID)
	if err != nil {
		return err
	}
	if got != nil && sameClient(*got, want) {
		return nil
	}
	if err := a.PutClient(ctx, realm, want); err != nil {
		return err
	}
	res.add(summary.Client, realm+"/"+want.ClientID, summary.Updated)
	return nil
}

func putRealm(ctx context.Context, a Admin, want Realm, res *Result) error {
	got, err := a.Realm(ctx, want.Name)
	if err != nil {
		return err
	}
	if got != nil && sameRealm(*got, want) {
		return nil
	}
	if err := a.PutRealm(ctx, want); err != nil {
		return err
	}
	res.add(summary.Realm, want.Name, summary.Updated)
	return nil
}

func putGroup(ctx context.Context, a Admin, want Group, res *Result) error {
	got, err := a.Group(ctx, RealmName, want.Name)
	if err != nil {
		return err
	}
	if got != nil && sameGroup(*got, want) {
		return nil
	}
	if err := a.PutGroup(ctx, RealmName, want); err != nil {
		return err
	}
	res.add(summary.Group, "/"+want.Name, summary.Updated)
	return nil
}

func ensureBreakGlass(ctx context.Context, cfg Config, a Admin, store Store, res *Result) error {
	u, err := a.UserByUsername(ctx, MasterRealm, BreakGlassUser)
	if err != nil || u != nil {
		return err
	}
	created, err := a.PutUser(ctx, MasterRealm, User{Username: BreakGlassUser, Enabled: true})
	if err != nil {
		return err
	}
	return setBreakGlass(ctx, cfg, a, store, created.ID, nil, res)
}

func setBreakGlass(ctx context.Context, cfg Config, a Admin, store Store, userID string, handover io.Writer, res *Result) error {
	pw, err := password(passwordLength)
	if err != nil {
		return err
	}
	if err := a.SetPassword(ctx, MasterRealm, userID, pw, false); err != nil {
		return err
	}
	if err := store.Write(ctx, BreakGlassPath, storage.Secret{Data: map[string]string{"password": pw}, Metadata: cfg.stamp()}); err != nil {
		return err
	}
	if handover != nil {
		if _, err := fmt.Fprintln(handover, pw); err != nil {
			return err
		}
	}
	res.add(summary.Secret, BreakGlassPath, summary.Rotated)
	return nil
}

func (c Config) clients() []Client {
	z := c.Zone
	out := []Client{
		{ClientID: "argocd", Public: true, PKCE: true, StandardFlow: true, DefaultScopes: []string{groupsScope},
			RedirectURIs: []string{"https://argocd." + z + "/auth/callback", "http://localhost:8085/auth/callback"}},
		{ClientID: "argo-workflows", StandardFlow: true, DefaultScopes: []string{groupsScope},
			RedirectURIs: []string{"https://workflows." + z + "/oauth2/callback"}},
		{ClientID: "harbor", StandardFlow: true, DefaultScopes: []string{groupsScope},
			RedirectURIs: []string{"https://harbor." + z + "/c/oidc/callback"}},
		{ClientID: "openbao", StandardFlow: true, DefaultScopes: []string{groupsScope},
			RedirectURIs: []string{"https://bao." + z + "/ui/vault/auth/oidc/oidc/callback", "http://localhost:8250/oidc/callback"}},
		{ClientID: BootloaderClient, Public: true, DeviceGrant: true, AccessTokenLifespan: deviceTokenSeconds,
			DefaultScopes: []string{groupsScope, kubernetesScope, STSScope(BootloaderClient)}},
	}
	if c.Conformance {
		// The password grant lets smoke.sso sign in as the smoke users,
		// whose passwords only this job and the runner hold.
		out = append(out, Client{ClientID: ConformanceClient, ServiceAccount: true, DirectAccessGrants: true,
			DefaultScopes: []string{groupsScope, STSScope(ConformanceClient)}})
	}
	return out
}

// Run configures the identity provider. It never logs a secret value.
func Run(ctx context.Context, cfg Config, kc Connector, store Store) (Result, error) {
	var res Result
	a, err := connect(ctx, cfg, kc, store, &res)
	if err != nil {
		return res, err
	}
	if err := ensureBreakGlass(ctx, cfg, a, store, &res); err != nil {
		return res, err
	}
	if err := putClient(ctx, a, MasterRealm, handshakeClient(), &res); err != nil {
		return res, err
	}
	if err := realms(ctx, cfg, a, &res); err != nil {
		return res, err
	}
	if err := groups(ctx, cfg, a, &res); err != nil {
		return res, err
	}
	for _, c := range cfg.clients() {
		if err := putClient(ctx, a, RealmName, c, &res); err != nil {
			return res, err
		}
	}
	if err := clientSecrets(ctx, cfg, a, store, &res); err != nil {
		return res, err
	}
	// The first administrator exists before the conformance permissions,
	// one of which names it.
	if err := firstAdmin(ctx, cfg, a, store, &res); err != nil {
		return res, err
	}
	if err := conformance(ctx, cfg, a, &res); err != nil {
		return res, err
	}
	if err := smokeUsers(ctx, cfg, a, store, &res); err != nil {
		return res, err
	}
	cfg.logf("sso: %d change(s)", res.Changes)
	return res, nil
}

func realms(ctx context.Context, cfg Config, a Admin, res *Result) error {
	master, err := a.Realm(ctx, MasterRealm)
	if err != nil {
		return err
	}
	m := Realm{Name: MasterRealm, Enabled: true}
	if master != nil {
		m = *master
	}
	m.LoginEvents, m.AdminEvents, m.AdminEventDetails = true, true, true
	m.ClientPolicies = []ClientPolicy{secretRotation()}
	if err := putRealm(ctx, a, m, res); err != nil {
		return err
	}
	o := Realm{
		Name: RealmName, Enabled: true, Roles: slices.Clone(PlatformRoles),
		LoginEvents: true, AdminEvents: true, AdminEventDetails: true,
		Scopes: []ClientScope{
			{Name: groupsScope, GroupsClaim: true, IDToken: true, AccessToken: true},
			{Name: kubernetesScope, Audience: "kubernetes", AccessToken: true},
			stsScope(BootloaderClient),
			stsScope(ConformanceClient),
		},
		ClientPolicies:          []ClientPolicy{secretRotation()},
		AdminPermissionsEnabled: cfg.Conformance,
	}
	existing, err := a.Realm(ctx, RealmName)
	if err != nil {
		return err
	}
	if !cfg.Conformance && existing != nil {
		// Leftover permissions go before fine-grained permissions are off.
		if err := deletePermissions(ctx, a, nil, res); err != nil {
			return err
		}
	}
	return putRealm(ctx, a, o, res)
}

func groups(ctx context.Context, cfg Config, a Admin, res *Result) error {
	for _, role := range PlatformRoles {
		g := Group{Name: role, RealmRoles: []string{role}}
		if role == adminGroup {
			g.ClientRoles = map[string][]string{"realm-management": {"realm-admin"}}
		}
		if err := putGroup(ctx, a, g, res); err != nil {
			return err
		}
	}
	if cfg.Conformance {
		return putGroup(ctx, a, Group{Name: SmokeGroup}, res)
	}
	got, err := a.Group(ctx, RealmName, SmokeGroup)
	if err != nil || got == nil {
		return err
	}
	if err := a.DeleteGroup(ctx, RealmName, SmokeGroup); err != nil {
		return err
	}
	res.add(summary.Group, "/"+SmokeGroup, summary.Deleted)
	return nil
}

func secretPath(clientID string) string { return "kv/officina/sso/" + clientID }

// clientSecrets regenerates a confidential client's secret only when the
// copy in the secret store is missing or differs, and stores it with
// rotatedAt.
func clientSecrets(ctx context.Context, cfg Config, a Admin, store Store, res *Result) error {
	ids := []string{"argo-workflows", "harbor", "openbao"}
	if cfg.Conformance {
		ids = append(ids, ConformanceClient)
	}
	for _, id := range ids {
		current, err := a.ClientSecret(ctx, RealmName, id)
		if err != nil {
			return err
		}
		stored, err := store.Read(ctx, secretPath(id))
		if err != nil {
			return err
		}
		if stored != nil && current != "" && stored.Data["clientSecret"] == current {
			continue
		}
		secret, err := a.RegenerateClientSecret(ctx, RealmName, id)
		if err != nil {
			return err
		}
		data := map[string]string{"clientSecret": secret}
		if id == ConformanceClient {
			data["clientId"] = id
		}
		if err := store.Write(ctx, secretPath(id), storage.Secret{Data: data, Metadata: cfg.stamp()}); err != nil {
			return err
		}
		res.add(summary.Secret, secretPath(id), summary.Updated)
	}
	return nil
}

func (c Config) permissions() []AdminPermission {
	// Nothing on the platform groups, which hold real administrators: the
	// smoke users are in their groups from their creation by this job.
	out := []AdminPermission{{Name: ConformanceClient + "-" + SmokeGroup, ResourceType: "Groups", Resources: []string{SmokeGroup},
		Scopes: []string{"manage-members", "manage-membership", "view-members"}, ServiceAccountOf: ConformanceClient}}
	// The re-run scenario counts the clients: view on clients, nothing more.
	out = append(out, AdminPermission{Name: ConformanceClient + "-clients", ResourceType: "Clients",
		Scopes: []string{"view"}, ServiceAccountOf: ConformanceClient})
	return out
}

// deletePermissions deletes the conformance client's permissions that are
// not wanted.
func deletePermissions(ctx context.Context, a Admin, keep map[string]bool, res *Result) error {
	have, err := a.AdminPermissions(ctx, RealmName)
	if err != nil {
		return err
	}
	sort.Slice(have, func(i, j int) bool { return have[i].Name < have[j].Name })
	for _, p := range have {
		if p.ServiceAccountOf != ConformanceClient || keep[p.Name] {
			continue
		}
		if err := a.DeleteAdminPermission(ctx, RealmName, p.Name); err != nil {
			return err
		}
		res.add(summary.Permission, p.Name, summary.Deleted)
	}
	return nil
}

// conformance keeps the conformance runner's group permissions and the
// Secret it reads on test labs, and removes the client, its permissions and
// the Secret elsewhere.
func conformance(ctx context.Context, cfg Config, a Admin, res *Result) error {
	if !cfg.Conformance {
		c, err := a.Client(ctx, RealmName, ConformanceClient)
		if err != nil {
			return err
		}
		if c != nil {
			if err := a.DeleteClient(ctx, RealmName, ConformanceClient); err != nil {
				return err
			}
			res.add(summary.Client, RealmName+"/"+ConformanceClient, summary.Deleted)
		}
		if cfg.Secrets != nil {
			s, err := cfg.Secrets.Secret(ctx, conformanceNS, conformanceSecret)
			if err != nil {
				return err
			}
			if s != nil {
				if err := cfg.Secrets.DeleteSecret(ctx, conformanceNS, conformanceSecret); err != nil {
					return err
				}
				res.add(summary.Secret, conformanceNS+"/"+conformanceSecret, summary.Deleted)
			}
		}
		return nil
	}
	want := cfg.permissions()
	admins, err := a.UsersByAttribute(ctx, RealmName, FirstAdminAttribute, "true")
	if err != nil {
		return err
	}
	if len(admins) == 1 {
		// The idempotency scenario reads the first administrator: view on
		// this one user only.
		want = append(want, AdminPermission{Name: ConformanceClient + "-first-admin", ResourceType: "Users",
			Resources: []string{admins[0].ID}, Scopes: []string{"view"}, ServiceAccountOf: ConformanceClient})
	}
	have, err := a.AdminPermissions(ctx, RealmName)
	if err != nil {
		return err
	}
	byName := map[string]AdminPermission{}
	for _, p := range have {
		byName[p.Name] = p
	}
	keep := map[string]bool{}
	for _, p := range want {
		keep[p.Name] = true
		if got, ok := byName[p.Name]; ok && reflect.DeepEqual(got, p) {
			continue
		}
		if err := a.PutAdminPermission(ctx, RealmName, p); err != nil {
			return err
		}
		res.add(summary.Permission, p.Name, summary.Updated)
	}
	if err := deletePermissions(ctx, a, keep, res); err != nil {
		return err
	}
	if cfg.Secrets == nil {
		return errors.New("a test lab needs the Kubernetes Secret target")
	}
	secret, err := a.ClientSecret(ctx, RealmName, ConformanceClient)
	if err != nil {
		return err
	}
	data := map[string]string{"clientId": ConformanceClient, "clientSecret": secret}
	got, err := cfg.Secrets.Secret(ctx, conformanceNS, conformanceSecret)
	if err != nil {
		return err
	}
	if reflect.DeepEqual(got, data) {
		return nil
	}
	if err := cfg.Secrets.PutSecret(ctx, conformanceNS, conformanceSecret, data); err != nil {
		return err
	}
	res.add(summary.Secret, conformanceNS+"/"+conformanceSecret, summary.Updated)
	return nil
}

// smokeUserGroups are the stable smoke users of a test lab with their
// groups: one per platform role, in its group, and one without a role.
func smokeUserGroups() map[string][]string {
	out := map[string][]string{noRoleUser: {SmokeGroup}}
	for _, role := range PlatformRoles {
		out[SmokeUserPrefix+role] = []string{SmokeGroup, role}
	}
	return out
}

// smokeProfile is a smoke user's email address and display name. The
// identity provider's default user profile requires an email address, a
// first and a last name; a user without them is refused at sign-in until
// the profile is complete. The address is under the lab's own zone and is
// marked verified, so no mail is ever sent.
func smokeProfile(zone, name string) (email, display string) {
	return name + "@smoke." + zone, "Smoke " + strings.TrimPrefix(name, "smoke-")
}

// smokeUsers creates the stable smoke users of a test lab once, enabled and
// already in their groups, with generated permanent passwords kept in the
// secret store (with rotatedAt) and in the one Secret the conformance runner
// reads. A password is set again only when the store does not hold it.
// Elsewhere it removes the users and the Secret. It never logs a password.
func smokeUsers(ctx context.Context, cfg Config, a Admin, store Store, res *Result) error {
	groups := smokeUserGroups()
	names := slices.Sorted(maps.Keys(groups))
	if !cfg.Conformance {
		for _, n := range names {
			u, err := a.UserByUsername(ctx, RealmName, n)
			if err != nil {
				return err
			}
			if u == nil {
				continue
			}
			if err := a.DeleteUser(ctx, RealmName, u.ID); err != nil {
				return err
			}
			res.add(summary.User, RealmName+"/"+n, summary.Deleted)
		}
		if cfg.Secrets == nil {
			return nil
		}
		s, err := cfg.Secrets.Secret(ctx, conformanceNS, smokeUsersSecret)
		if err != nil || s == nil {
			return err
		}
		if err := cfg.Secrets.DeleteSecret(ctx, conformanceNS, smokeUsersSecret); err != nil {
			return err
		}
		res.add(summary.Secret, conformanceNS+"/"+smokeUsersSecret, summary.Deleted)
		return nil
	}
	if cfg.Secrets == nil {
		return errors.New("a test lab needs the Kubernetes Secret target")
	}
	stored, err := store.Read(ctx, SmokeUsersPath)
	if err != nil {
		return err
	}
	data := map[string]string{}
	changed := stored == nil
	if stored != nil {
		for k, v := range stored.Data {
			if _, ok := groups[k]; ok && v != "" {
				data[k] = v
			} else {
				changed = true
			}
		}
	}
	for _, n := range names {
		u, err := a.UserByUsername(ctx, RealmName, n)
		if err != nil {
			return err
		}
		email, display := smokeProfile(cfg.Zone, n)
		if u == nil {
			created, err := a.PutUser(ctx, RealmName, User{Username: n, Email: email, DisplayName: display, Enabled: true, Groups: groups[n]})
			if err != nil {
				return err
			}
			u = &created
			res.add(summary.User, RealmName+"/"+n, summary.Created)
			delete(data, n) // a new user gets a new password
		} else if u.Email != email || u.DisplayName != display {
			// A smoke user created without a complete profile cannot sign in.
			u.Email, u.DisplayName = email, display
			if _, err := a.PutUser(ctx, RealmName, *u); err != nil {
				return err
			}
			res.add(summary.User, RealmName+"/"+n, summary.Updated)
		}
		if data[n] != "" {
			continue
		}
		pw, err := password(passwordLength)
		if err != nil {
			return err
		}
		if err := a.SetPassword(ctx, RealmName, u.ID, pw, false); err != nil {
			return err
		}
		data[n] = pw
		changed = true
	}
	if changed {
		if err := store.Write(ctx, SmokeUsersPath, storage.Secret{Data: data, Metadata: cfg.stamp()}); err != nil {
			return err
		}
		res.add(summary.Secret, SmokeUsersPath, summary.Updated)
	}
	got, err := cfg.Secrets.Secret(ctx, conformanceNS, smokeUsersSecret)
	if err != nil {
		return err
	}
	if maps.Equal(got, data) {
		return nil
	}
	if err := cfg.Secrets.PutSecret(ctx, conformanceNS, smokeUsersSecret, data); err != nil {
		return err
	}
	res.add(summary.Secret, conformanceNS+"/"+smokeUsersSecret, summary.Updated)
	return nil
}

// firstAdmin creates the first administrator once, with a one-time password
// written create-only to the hand-over entry, and afterwards only follows a
// changed email or display name.
func firstAdmin(ctx context.Context, cfg Config, a Admin, store Store, res *Result) error {
	users, err := a.UsersByAttribute(ctx, RealmName, FirstAdminAttribute, "true")
	if err != nil {
		return err
	}
	if len(users) > 1 {
		return fmt.Errorf("%d users carry the attribute %s", len(users), FirstAdminAttribute)
	}
	if len(users) == 1 {
		u := users[0]
		if u.Email == cfg.AdminEmail && u.DisplayName == cfg.AdminName {
			return nil
		}
		u.Email, u.DisplayName = cfg.AdminEmail, cfg.AdminName
		if _, err := a.PutUser(ctx, RealmName, u); err != nil {
			return err
		}
		res.add(summary.User, RealmName+"/"+u.Username, summary.Updated)
		return nil
	}
	pw, err := password(24)
	if err != nil {
		return err
	}
	if err := store.Create(ctx, FirstAdminPath, storage.Secret{Data: map[string]string{"password": pw}}); err != nil {
		if errors.Is(err, ErrExists) {
			return fmt.Errorf("%s exists but no first administrator does; the entry is never overwritten", FirstAdminPath)
		}
		return err
	}
	u, err := a.PutUser(ctx, RealmName, User{
		Username: cfg.AdminEmail, Email: cfg.AdminEmail, DisplayName: cfg.AdminName, Enabled: true,
		Attributes: map[string]string{FirstAdminAttribute: "true"}, RequiredActions: []string{"UPDATE_PASSWORD"},
		Groups: []string{adminGroup},
	})
	if err != nil {
		return err
	}
	if err := a.SetPassword(ctx, RealmName, u.ID, pw, true); err != nil {
		return err
	}
	res.add(summary.User, RealmName+"/"+cfg.AdminEmail, summary.Created)
	cfg.logf("sso: first administrator created; the one-time password is in the hand-over entry")
	return nil
}

// IssueBreakGlass sets a fresh password for the break-glass user and hands
// it over once, never to the log.
func IssueBreakGlass(ctx context.Context, cfg Config, kc Connector, store Store, handover io.Writer) error {
	a, err := clientAdmin(ctx, kc, store)
	if err != nil {
		return err
	}
	u, err := a.UserByUsername(ctx, MasterRealm, BreakGlassUser)
	if err != nil {
		return err
	}
	if u == nil {
		return errors.New("no break-glass user in realm master")
	}
	var res Result
	if err := setBreakGlass(ctx, cfg, a, store, u.ID, handover, &res); err != nil {
		return err
	}
	cfg.logf("sso: break-glass password issued")
	return nil
}

// loginLister lists every stored login of a user after a time.
type loginLister interface {
	LoginsSince(ctx context.Context, realm, userID string, since time.Time) ([]time.Time, error)
}

// BreakGlassLogins returns every login of the break-glass user after since
// that realm master's stored login events hold, for the break-glass
// reconciliation.
func BreakGlassLogins(ctx context.Context, kc Connector, store Store, since time.Time) ([]time.Time, error) {
	a, err := clientAdmin(ctx, kc, store)
	if err != nil {
		return nil, err
	}
	u, err := a.UserByUsername(ctx, MasterRealm, BreakGlassUser)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errors.New("no break-glass user in realm master")
	}
	l, ok := a.(loginLister)
	if !ok {
		return nil, errors.New("the identity provider's admin client cannot list login events")
	}
	return l.LoginsSince(ctx, MasterRealm, u.ID, since)
}

// RotateBreakGlass sets a new break-glass password when the account was
// used since its last rotation.
func RotateBreakGlass(ctx context.Context, cfg Config, kc Connector, store Store) (Result, error) {
	var res Result
	a, err := clientAdmin(ctx, kc, store)
	if err != nil {
		return res, err
	}
	u, err := a.UserByUsername(ctx, MasterRealm, BreakGlassUser)
	if err != nil {
		return res, err
	}
	if u == nil {
		return res, errors.New("no break-glass user in realm master")
	}
	last, err := a.LastLogin(ctx, MasterRealm, u.ID)
	if err != nil {
		return res, err
	}
	stored, err := store.Read(ctx, BreakGlassPath)
	if err != nil {
		return res, err
	}
	if stored != nil {
		if at, err := time.Parse(time.RFC3339, stored.Metadata["rotatedAt"]); err == nil && !last.After(at) {
			return res, nil
		}
	}
	if err := setBreakGlass(ctx, cfg, a, store, u.ID, nil, &res); err != nil {
		return res, err
	}
	cfg.logf("sso: break-glass password rotated")
	return res, nil
}
